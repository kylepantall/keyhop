/**
 * The unlock agent: the background process behind a timed unlock (see
 * unlock.ts). It holds the vault key in memory until the unlock ends, then
 * wipes it and exits. It never hands the key or a secret value to a caller: a
 * request with the right token is run here, by the same code and with the
 * same allowlist and dialogs as `keyhop run` and the MCP server.
 *
 * Anyone running as this user may ask it when it ends (`status`) or tell it
 * to end now (`close`); both are safe without the token.
 */

import { timingSafeEqual } from 'node:crypto';
import { chmod, rm } from 'node:fs/promises';
import { createServer, type Server } from 'node:net';
import { isAbsolute } from 'node:path';
import { z } from 'zod';
import { AccessGate, approverFor, clientLabel, platformDialog } from './approve.ts';
import { platformAuthenticator } from './auth.ts';
import { loadConfig, NAME_PATTERN } from './config.ts';
import { paths, writePrivate, type Paths } from './paths.ts';
import { runWithSecrets } from './run.ts';
import { summarize } from './secrets.ts';
import { VaultStore } from './store.ts';
import { testDialog, testSeamEnabled } from './testauth.ts';
import {
  endpoint,
  forget,
  hashToken,
  MAX_MS,
  parseToken,
  prepareUnlockDir,
  recordPath,
  UNLOCK_ID,
  type UnlockRequest,
  type UnlockStatus,
} from './unlock.ts';

const MAX_REQUEST_BYTES = 1024 * 1024;
/** Timers stop while the computer sleeps, so the clock is checked often and on every request. */
const CLOCK_CHECK_MS = 5_000;

const secretName = z.string().max(128).regex(NAME_PATTERN);
const absolute = z.string().min(1).max(4096).refine(isAbsolute, 'must be an absolute path');

/** What a caller may ask to run. The program and folder are absolute: this process has its own PATH and folder. */
const RunInput = z.strictObject({
  command: absolute,
  args: z.array(z.string().max(65_536)).max(256).default([]),
  secrets: z.array(secretName).max(64).default([]),
  stdin: secretName.optional(),
  cwd: absolute,
  timeoutSeconds: z.number().int().min(1).max(600).optional(),
  bypassGuard: z.boolean().optional(),
  reason: z.string().max(300).optional(),
});

/** What `keyhop unlock` writes to the unlock agent's standard input. */
export const AgentInit = z.strictObject({
  id: z.string().regex(UNLOCK_ID),
  /** SHA-256 of the token's secret half; the token itself stays with the caller. */
  tokenHash: z.string().regex(/^[0-9a-f]{64}$/),
  scope: z.enum(['token', 'all']),
  label: z.string().max(60).optional(),
  via: z.enum(['biometric', 'sudo']),
  expiresAt: z.number().int().positive(),
  /** The vault key, base64. */
  key: z.string().min(1).max(64),
});
export type AgentInit = z.infer<typeof AgentInit>;

export interface UnlockAgent {
  status: UnlockStatus;
  /** Resolves once the key is wiped and the socket is gone. */
  closed: Promise<void>;
  close(): Promise<void>;
}

/** Starts serving one timed unlock from `store`, which must already hold the key. */
export async function startUnlockAgent(
  store: VaultStore,
  init: Omit<AgentInit, 'key'>,
  options: { gate?: AccessGate; now?: () => number } = {}
): Promise<UnlockAgent> {
  const p = store.paths;
  const now = options.now ?? Date.now;
  if (!store.unlocked) throw new Error('The vault is locked.');
  if (init.expiresAt <= now() || init.expiresAt - now() > MAX_MS + 60_000) throw new Error('Invalid unlock time.');
  const expected = Buffer.from(init.tokenHash, 'hex');
  const status: UnlockStatus = {
    id: init.id,
    scope: init.scope,
    ...(init.label ? { label: init.label } : {}),
    createdAt: new Date(now()).toISOString(),
    expiresAt: new Date(init.expiresAt).toISOString(),
    via: init.via,
  };

  let done: Promise<void> | undefined;
  let finished!: () => void;
  const closed = new Promise<void>((resolve) => (finished = resolve));
  let server: Server | undefined;
  let clock: ReturnType<typeof setInterval> | undefined;

  const close = (): Promise<void> =>
    (done ??= (async () => {
      store.retire();
      clearInterval(clock);
      // New callers are turned away at once; a command already running may finish.
      const stopped = new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
      await forget(p, init.id).catch(() => undefined);
      await stopped;
      finished();
    })());

  const live = () => !done && store.unlocked && now() < init.expiresAt;

  const authorized = (token: unknown): boolean => {
    const parsed = typeof token === 'string' ? parseToken(token) : undefined;
    if (!parsed || parsed.id !== init.id) return false;
    return timingSafeEqual(Buffer.from(hashToken(parsed.secret), 'hex'), expected);
  };

  const gone = (error: string) => ({ ok: false as const, gone: true, error });

  async function answer(message: UnlockRequest) {
    if (!live()) {
      void close();
      return gone('The timed unlock has ended.');
    }
    if (message.op === 'status') return { ok: true as const, result: status };
    if (message.op === 'close') {
      // The key is wiped before the caller is told.
      store.retire();
      return { ok: true as const, result: { closed: true } };
    }
    if (message.op !== 'list' && message.op !== 'run') return { ok: false as const, error: 'Unknown request.' };
    if (!authorized(message.token)) return gone('This token is not for a running timed unlock.');
    try {
      if (message.op === 'list') return { ok: true as const, result: await summarize(store) };
      const request = RunInput.parse(message.request);
      const client = typeof message.client === 'string' ? clientLabel(message.client) : clientLabel(undefined);
      return { ok: true as const, result: await runWithSecrets(store, request, { gate: options.gate, client }) };
    } catch (error) {
      return { ok: false as const, error: (error as Error).message };
    }
  }

  server = createServer({ allowHalfOpen: true }, (socket) => {
    let buffered = '';
    let handled = false;
    socket.setEncoding('utf8');
    socket.on('error', () => undefined);
    socket.on('data', (chunk: string) => {
      if (handled) return;
      buffered += chunk;
      if (Buffer.byteLength(buffered) > MAX_REQUEST_BYTES) {
        handled = true;
        socket.destroy();
        return;
      }
      const end = buffered.indexOf('\n');
      if (end === -1) return;
      handled = true;
      let message: UnlockRequest;
      try {
        message = JSON.parse(buffered.slice(0, end)) as UnlockRequest;
        if (!message || typeof message !== 'object') throw new Error('not an object');
      } catch {
        socket.end(JSON.stringify({ ok: false, error: 'Invalid request.' }));
        return;
      }
      void answer(message).then((reply) => {
        socket.end(JSON.stringify(reply));
        if (!live()) void close();
      });
    });
  });

  await prepareUnlockDir(p);
  const address = endpoint(p, init.id);
  await new Promise<void>((resolve, reject) => {
    server!.once('error', reject);
    server!.listen(address, () => resolve());
  });
  if (process.platform !== 'win32') await chmod(address, 0o600);
  await writePrivate(recordPath(p, init.id), JSON.stringify(status, null, 2) + '\n');
  clock = setInterval(() => {
    if (!live()) void close();
  }, CLOCK_CHECK_MS);

  return { status, closed, close };
}

async function readAll(stream: NodeJS.ReadableStream): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > 16 * 1024) throw new Error('Input is too large.');
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * `keyhop unlock-agent`, started detached by `keyhop unlock`: reads the
 * approved unlock from standard input, prints `ready`, and serves it until it ends.
 */
export async function runUnlockAgent(p: Paths = paths()): Promise<number> {
  const init = AgentInit.parse(JSON.parse(await readAll(process.stdin)));
  const store = new VaultStore(p, platformAuthenticator(), 0);
  const key = Buffer.from(init.key, 'base64');
  try {
    await store.adopt(key);
  } finally {
    key.fill(0);
  }
  const config = await loadConfig(p);
  const dialog = config.askForAccess === false ? null : testSeamEnabled() ? testDialog() : platformDialog();
  const { key: _key, ...rest } = init;
  const agent = await startUnlockAgent(store, rest, { gate: dialog ? new AccessGate(approverFor(dialog)) : undefined });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(signal, () => void agent.close());
  process.stdout.write('ready\n');
  await agent.closed;
  // Belt and braces: nothing of this unlock outlives the process.
  await rm(recordPath(p, init.id), { force: true }).catch(() => undefined);
  return 0;
}
