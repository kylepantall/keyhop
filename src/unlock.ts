/**
 * Timed unlocks: `keyhop unlock 6h` keeps the vault open for a while without
 * Touch ID / Windows Hello on every command.
 *
 * The vault key never goes to disk and never to the agent. After the user
 * approves (dialog, then the biometric prompt), a background unlock agent
 * (unlock-agent.ts) holds the key in memory until the time is up. keyhop
 * commands and the MCP server hand it their request with a token; the unlock
 * agent checks the token and runs the request itself, with the same allowlist
 * and dialogs as always. So a token can do what an unlocked MCP server can:
 * list names and run allowed commands. It cannot read values, change rules or
 * skip a dialog.
 *
 * - `keyhop unlock 6h` prints a token for one agent (KEYHOP_TOKEN).
 * - `keyhop unlock 6h --all` keeps the token in an owner-only file, so every
 *   keyhop command and MCP server running as this user finds it.
 */

import { createHash, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, mkdir, open, readdir, rm } from 'node:fs/promises';
import { connect } from 'node:net';
import { join } from 'node:path';
import type { Paths } from './paths.ts';
import type { RunRequest, RunResult } from './run.ts';

/** The durations offered by name; any other is typed (`45m`, `1h30m`). */
export const PRESET_MS = [30 * 60_000, 6 * 3_600_000, 12 * 3_600_000];
export const MIN_MS = 60_000;
/** Hard limit. Not in config.json, which any process can edit. */
export const MAX_MS = 24 * 3_600_000;

const DURATION = /^(?:(\d{1,3})\s*(?:h|hr|hrs|hour|hours))?\s*(?:(\d{1,4})\s*(?:m|min|mins|minute|minutes))?$/i;

/** `30m`, `6h`, `1h30m`, `90 minutes` → milliseconds, between one minute and 24 hours. */
export function parseDuration(text: string): number {
  const match = DURATION.exec(text.trim());
  if (!match || (match[1] === undefined && match[2] === undefined))
    throw new Error(`"${text}" is not a duration. Use minutes or hours, like 30m, 6h, 12h or 1h30m.`);
  const ms = Number(match[1] ?? 0) * 3_600_000 + Number(match[2] ?? 0) * 60_000;
  if (ms < MIN_MS || ms > MAX_MS) throw new Error('A timed unlock lasts between 1 minute and 24 hours.');
  return ms;
}

export function formatDuration(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  const parts: string[] = [];
  const hours = Math.floor(minutes / 60);
  if (hours) parts.push(`${hours} hour${hours === 1 ? '' : 's'}`);
  if (minutes % 60) parts.push(`${minutes % 60} minute${minutes % 60 === 1 ? '' : 's'}`);
  return parts.join(' ') || 'less than a minute';
}

/** The compact form `parseDuration` reads back, e.g. `6h` or `1h30m`. */
export function durationValue(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  return `${minutes >= 60 ? `${Math.floor(minutes / 60)}h` : ''}${minutes % 60 ? `${minutes % 60}m` : ''}`;
}

/** The local clock time something ends, e.g. `21:04` or `03:04 tomorrow`. */
export function clockTime(at: number, now = Date.now()): string {
  const time = new Date(at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const days = Math.round((new Date(at).setHours(0, 0, 0, 0) - new Date(now).setHours(0, 0, 0, 0)) / 86_400_000);
  return days <= 0 ? time : days === 1 ? `${time} tomorrow` : `${time} in ${days} days`;
}

export type UnlockScope = 'token' | 'all';

/** What anyone may know about a running timed unlock. Never the token or the key. */
export interface UnlockStatus {
  id: string;
  scope: UnlockScope;
  /** The user's own name for it (`--name`). */
  label?: string;
  createdAt: string;
  expiresAt: string;
  /** How the user approved it. */
  via: 'biometric' | 'sudo';
}

const TOKEN = /^khs_([0-9a-f]{16})_([A-Za-z0-9_-]{43})$/;
export const UNLOCK_ID = /^[0-9a-f]{16}$/;

/** A new unlock id and token. Only the hash goes to the unlock agent. */
export function newToken(): { id: string; token: string; hash: string } {
  const id = randomBytes(8).toString('hex');
  const secret = randomBytes(32).toString('base64url');
  return { id, token: `khs_${id}_${secret}`, hash: hashToken(secret) };
}

export function hashToken(secret: string): string {
  return createHash('sha256').update(`keyhop unlock token v1\0${secret}`).digest('hex');
}

export function parseToken(token: string): { id: string; secret: string } | undefined {
  const match = TOKEN.exec(token.trim());
  return match ? { id: match[1]!, secret: match[2]! } : undefined;
}

/** Where the unlock agent listens: a socket in the owner-only unlock folder, or a named pipe on Windows. */
export function endpoint(p: Paths, id: string): string {
  if (!UNLOCK_ID.test(id)) throw new Error('Invalid unlock id.');
  return process.platform === 'win32' ? `\\\\.\\pipe\\keyhop-unlock-${id}` : join(p.unlockDir, `${id}.sock`);
}

export const recordPath = (p: Paths, id: string) => join(p.unlockDir, `${id}.json`);
/** Holds the token of the all-agents unlock, owner-only. Worthless once its unlock agent is gone. */
export const allTokenPath = (p: Paths) => join(p.unlockDir, 'all');

export async function prepareUnlockDir(p: Paths): Promise<void> {
  await mkdir(p.unlockDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') await chmod(p.unlockDir, 0o700);
}

/** The timed unlock is over, was never there, or did not accept the token. */
export class UnlockGoneError extends Error {}

export type UnlockRequest =
  | { op: 'status' }
  | { op: 'close' }
  | { op: 'list'; token: string }
  | { op: 'run'; token: string; request: unknown; client?: string };

type Reply = { ok: true; result: unknown } | { ok: false; error: string; gone?: boolean };

const MAX_REPLY_BYTES = 4 * 1024 * 1024;

/** One request, one reply, as a line of JSON each way. */
export function askAgent<T>(p: Paths, id: string, message: UnlockRequest, timeoutMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const socket = connect(endpoint(p, id));
    const chunks: Buffer[] = [];
    let size = 0;
    let connected = false;
    let settled = false;
    const settle = (work: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      work();
    };
    const timer = setTimeout(
      () => settle(() => reject(connected ? new Error('The timed unlock did not answer in time.') : new UnlockGoneError('The timed unlock is not running.'))),
      timeoutMs
    );
    socket.on('connect', () => {
      connected = true;
      socket.write(JSON.stringify(message) + '\n');
    });
    socket.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_REPLY_BYTES) settle(() => reject(new Error('The timed unlock sent too much.')));
      else chunks.push(chunk);
    });
    socket.on('error', (error) =>
      settle(() => reject(connected ? error : new UnlockGoneError('The timed unlock is not running.')))
    );
    socket.on('close', () =>
      settle(() => {
        let reply: Reply;
        try {
          reply = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Reply;
        } catch {
          return reject(new UnlockGoneError('The timed unlock closed without answering.'));
        }
        if (reply.ok) resolve(reply.result as T);
        else reject(reply.gone ? new UnlockGoneError(reply.error) : new Error(reply.error));
      })
    );
  });
}

/** A token this process may use: its own (KEYHOP_TOKEN) or the all-agents one. */
export interface UnlockAccess {
  id: string;
  token: string;
  from: 'env' | 'all';
}

async function readAllToken(p: Paths): Promise<string | undefined> {
  const flags = process.platform === 'win32' ? constants.O_RDONLY : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  let handle;
  try {
    handle = await open(allTokenPath(p), flags);
  } catch {
    return undefined;
  }
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > 256) return undefined;
    // Someone else's file, or one others can read, is not this user's all-agents unlock.
    if (process.platform !== 'win32' && (info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0)) return undefined;
    return (await handle.readFile('utf8')).trim();
  } finally {
    await handle.close();
  }
}

export async function findAccess(p: Paths, env: NodeJS.ProcessEnv = process.env): Promise<UnlockAccess | undefined> {
  if (env.KEYHOP_TOKEN) {
    const parsed = parseToken(env.KEYHOP_TOKEN);
    if (!parsed) throw new Error('KEYHOP_TOKEN is not a keyhop unlock token. Get one with: keyhop unlock 30m');
    return { id: parsed.id, token: env.KEYHOP_TOKEN.trim(), from: 'env' };
  }
  const token = await readAllToken(p);
  const parsed = token ? parseToken(token) : undefined;
  return parsed ? { id: parsed.id, token: token!, from: 'all' } : undefined;
}

/** Removes what a dead unlock agent left behind. */
export async function forget(p: Paths, id: string): Promise<void> {
  await rm(recordPath(p, id), { force: true });
  if (process.platform !== 'win32') await rm(endpoint(p, id), { force: true });
  const all = await readAllToken(p);
  if (all && parseToken(all)?.id === id) await rm(allTokenPath(p), { force: true });
}

/**
 * Runs `op` through a timed unlock if this process has one. Returns
 * `{ used: false }` when there is none or it has ended, so the caller falls
 * back to the vault's normal unlock; an error from the request itself (a
 * denied dialog, an unknown secret) is thrown as it is.
 */
export async function throughUnlock<T>(
  p: Paths,
  message: (token: string) => UnlockRequest,
  timeoutMs: number,
  env: NodeJS.ProcessEnv = process.env
): Promise<{ used: true; result: T } | { used: false; ended?: UnlockAccess['from'] }> {
  const access = await findAccess(p, env);
  if (!access) return { used: false };
  try {
    return { used: true, result: await askAgent<T>(p, access.id, message(access.token), timeoutMs) };
  } catch (error) {
    if (!(error instanceof UnlockGoneError)) throw error;
    if (access.from === 'all') await forget(p, access.id).catch(() => undefined);
    return { used: false, ended: access.from };
  }
}

/** Every timed unlock still running, soonest to end first. Clears records of ones that are gone. */
export async function listUnlocks(p: Paths): Promise<UnlockStatus[]> {
  let files: string[];
  try {
    files = await readdir(p.unlockDir);
  } catch {
    return [];
  }
  const ids = files.filter((file) => file.endsWith('.json')).map((file) => file.slice(0, -5)).filter((id) => UNLOCK_ID.test(id));
  const found = await Promise.all(
    ids.map(async (id) => {
      try {
        const status = await askAgent<UnlockStatus>(p, id, { op: 'status' }, 3_000);
        return status.id === id ? status : undefined;
      } catch (error) {
        if (error instanceof UnlockGoneError) await forget(p, id).catch(() => undefined);
        return undefined;
      }
    })
  );
  return found.filter((status): status is UnlockStatus => !!status).sort((a, b) => a.expiresAt.localeCompare(b.expiresAt));
}

/** Ends timed unlocks: the one named, or all of them. Returns the ids ended. */
export async function endUnlocks(p: Paths, only?: string): Promise<string[]> {
  const running = await listUnlocks(p);
  const targets = only ? running.filter((status) => status.id === only || status.id.startsWith(only)) : running;
  const ended: string[] = [];
  for (const { id } of targets) {
    try {
      await askAgent(p, id, { op: 'close' }, 5_000);
    } catch (error) {
      if (!(error instanceof UnlockGoneError)) throw error;
    }
    await forget(p, id).catch(() => undefined);
    ended.push(id);
  }
  return ended;
}

/** Longer than any command may run plus the dialogs it may wait on. */
const RUN_REPLY_MS = 20 * 60_000;

/** `request` must name the program and folder by absolute path: the unlock agent has its own PATH and folder. */
export function runThroughUnlock(p: Paths, request: RunRequest & { cwd: string }, client?: string) {
  return throughUnlock<RunResult>(p, (token) => ({ op: 'run', token, request, ...(client === undefined ? {} : { client }) }), RUN_REPLY_MS);
}

export function listThroughUnlock<T>(p: Paths) {
  return throughUnlock<T>(p, (token) => ({ op: 'list', token }), 30_000);
}

/** What a caller is told when its own token no longer works and keyhop falls back to the normal unlock. */
export const ENDED_NOTICE = 'keyhop: the timed unlock for KEYHOP_TOKEN has ended, so this uses the normal unlock.';
