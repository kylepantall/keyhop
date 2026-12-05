/** `keyhop unlock` and `keyhop lock`: start, list and end timed unlocks (see unlock.ts). */

import * as ui from '@clack/prompts';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { inert, platformChoiceDialog, type ChoiceDialog, type Prompt } from './approve.ts';
import { AuthCancelledError, platformAuthenticator, readKeyFile } from './auth.ts';
import { appRoot, compiled, paths, writePrivate, type Paths } from './paths.ts';
import { workingDirectory } from './run.ts';
import { VaultStore } from './store.ts';
import { readSudoKey, removeSudoKey, storeSudoKey, sudoKeyPath, supportsSudoUnlock, systemSudo, type SudoRunner } from './sudo-key.ts';
import { testChoiceDialog, testSeamEnabled } from './testauth.ts';
import {
  allTokenPath,
  clockTime,
  durationValue,
  endUnlocks,
  findAccess,
  formatDuration,
  listUnlocks,
  newToken,
  parseDuration,
  prepareUnlockDir,
  PRESET_MS,
  type UnlockScope,
  type UnlockStatus,
} from './unlock.ts';
import type { AgentInit } from './unlock-agent.ts';

const USAGE = `Usage: keyhop unlock [30m|6h|12h|DURATION] [--all] [--name LABEL] [--sudo]
       keyhop unlock --status [--json]
       keyhop unlock --enable-sudo | --disable-sudo
       keyhop lock [ID]`;

const LABEL = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/;
const READY_MS = 20_000;

/** The approval dialog: what the unlock allows, with a picker for how long it lasts. */
export function unlockPrompt(
  ms: number,
  scope: UnlockScope,
  label: string | undefined,
  folder: string,
  now = Date.now()
): Prompt & { choices: NonNullable<Prompt['choices']> } {
  const lengths = [...new Set([...PRESET_MS, ms])].sort((a, b) => a - b);
  const who = scope === 'all' ? 'every keyhop command and MCP server running as you' : 'a command or MCP server holding its token';
  return {
    title: 'keyhop: timed unlock',
    headline:
      scope === 'all'
        ? 'Keep your keyhop vault unlocked for every agent?'
        : 'Keep your keyhop vault unlocked for one agent?',
    message:
      `Until it ends, ${who} can run the programs you have allowed with your secrets, without Touch ID or ` +
      "Windows Hello. It can't read their values or change which programs are allowed.",
    details: [
      ...(label ? [['Name', `"${inert(label, 60)}"`] as [string, string]] : []),
      ['Started from', `"${inert(folder, 300)}"`],
    ],
    warnings:
      scope === 'all'
        ? ['Any program running under your account can use this unlock, not only the agent you have in mind.']
        : [],
    secrets: [],
    choices: {
      label: 'Unlock for',
      options: lengths.map((length) => ({
        label: `${formatDuration(length)} (until ${clockTime(now + length, now)})`,
        value: durationValue(length),
        selected: length === ms,
      })),
    },
    footer: 'Allow starts it after Touch ID or Windows Hello. Only allow this if you asked for it. End it early with: keyhop lock',
    buttons: 'once',
  };
}

/** Starts the detached unlock agent and waits until it is serving. */
export async function launchAgent(init: AgentInit): Promise<void> {
  const [command, ...args] = compiled
    ? [process.execPath, 'unlock-agent']
    : [process.execPath, join(appRoot, 'src', 'index.ts'), 'unlock-agent'];
  const env = { ...process.env };
  delete env.KEYHOP_TOKEN;
  // Like the launcher: start in the app folder, so Bun never loads a project's bunfig.toml or .env.
  const child = spawn(command!, args, { cwd: appRoot, env, detached: true, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
  try {
    await new Promise<void>((resolve, reject) => {
      let out = '';
      const timer = setTimeout(() => reject(new Error('The timed unlock did not start.')), READY_MS);
      const settle = (error?: Error) => {
        clearTimeout(timer);
        error ? reject(error) : resolve();
      };
      child.once('error', settle);
      child.once('exit', (code) => settle(new Error(out.replace(/^error: /, '').trim() || `The timed unlock did not start (exit ${code}).`)));
      child.stdout!.on('data', (chunk: Buffer) => {
        out += chunk.toString('utf8');
        if (/^ready$/m.test(out)) settle();
      });
      child.stdin!.on('error', () => undefined);
      // The key goes over the pipe, never the command line or a file.
      child.stdin!.end(JSON.stringify(init));
    });
  } catch (error) {
    child.kill();
    throw error;
  }
  child.removeAllListeners('exit');
  child.stdout!.destroy();
  child.unref();
}

function flag(args: string[], name: string): boolean {
  const index = args.indexOf(name);
  if (index === -1) return false;
  args.splice(index, 1);
  return true;
}

function value(args: string[], name: string): string | undefined {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  const found = args[index + 1];
  if (!found || found.startsWith('--')) throw new Error(`${name} needs a value.`);
  args.splice(index, 2);
  return found;
}

function describe(status: UnlockStatus, now = Date.now()): string {
  const ends = Date.parse(status.expiresAt);
  return (
    `  ${status.id}  ${status.scope === 'all' ? 'every agent' : 'one agent'}` +
    (status.label ? ` "${inert(status.label, 60)}"` : '') +
    `  ends ${clockTime(ends, now)} (in ${formatDuration(Math.max(ends - now, 0))})` +
    (status.via === 'sudo' ? '  started with sudo' : '')
  );
}

async function pickDuration(): Promise<number> {
  const picked = await ui.select({
    message: 'Unlock the vault for how long?',
    options: [
      ...PRESET_MS.map((ms) => ({ value: durationValue(ms), label: `${formatDuration(ms)} (until ${clockTime(Date.now() + ms)})` })),
      { value: 'other', label: 'Another length' },
    ],
  });
  if (ui.isCancel(picked)) throw new Error('Cancelled.');
  if (picked !== 'other') return parseDuration(picked);
  const typed = await ui.text({
    message: 'How long? (like 45m, 2h or 1h30m; at most 24h)',
    validate: (text) => {
      try {
        parseDuration(text ?? '');
      } catch (error) {
        return (error as Error).message;
      }
      return undefined;
    },
  });
  if (ui.isCancel(typed)) throw new Error('Cancelled.');
  return parseDuration(typed);
}

export interface UnlockIo {
  stdout(text: string): void;
  stderr(text: string): void;
  interactive: boolean;
  dialog?: ChoiceDialog | null;
  sudo?: SudoRunner;
}

function defaultIo(): UnlockIo {
  return {
    stdout: (text) => void process.stdout.write(text),
    stderr: (text) => void process.stderr.write(text),
    interactive: !!process.stdin.isTTY && !!process.stderr.isTTY,
  };
}

export async function runUnlock(args: string[], p: Paths = paths(), io: UnlockIo = defaultIo()): Promise<number> {
  args = [...args];
  if (process.getuid?.() === 0 && process.env.SUDO_UID)
    throw new Error(
      'Run keyhop unlock as yourself, not with sudo. To use your sudo password instead of Touch ID: keyhop unlock 12h --sudo'
    );

  if (flag(args, '--status')) {
    const json = flag(args, '--json');
    if (args.length) throw new Error(USAGE);
    const running = await listUnlocks(p);
    if (json) io.stdout(JSON.stringify(running, null, 2) + '\n');
    else if (!running.length) io.stdout('No timed unlock is running.\n');
    else io.stdout(`Timed unlocks:\n${running.map((status) => describe(status)).join('\n')}\nEnd them with: keyhop lock\n`);
    return 0;
  }

  const store = new VaultStore(p, platformAuthenticator(), 0);
  if (!store.initialized) throw new Error('No vault yet. Run: keyhop setup');
  const key = await readKeyFile(p.key);
  if (key.auth === 'auto')
    throw new Error('This vault unlocks automatically, so there is no Touch ID or Windows Hello prompt for a timed unlock to skip.');

  const enable = flag(args, '--enable-sudo');
  if (enable || flag(args, '--disable-sudo')) {
    if (args.length) throw new Error(USAGE);
    if (!supportsSudoUnlock()) throw new Error('sudo unlock is available on macOS only.');
    const sudo = io.sudo ?? systemSudo();
    const path = sudoKeyPath(key, process.getuid!());
    if (!enable) {
      await removeSudoKey(sudo, path);
      io.stderr('sudo unlock is off. The root-only key copy is deleted, and keyhop unlock asks for Touch ID again.\n');
      return 0;
    }
    io.stderr(
      'This stores a copy of your vault key that only root can read, so keyhop unlock --sudo can skip Touch ID.\n' +
        'After this, anything that gets root on this Mac can open the vault. Touch ID first, then your sudo password.\n'
    );
    const kek = await exportKey(store, 'sudo');
    try {
      await storeSudoKey(sudo, path, kek);
    } finally {
      kek.fill(0);
    }
    io.stderr('sudo unlock is on. Use it with: keyhop unlock 12h --sudo   Switch it off with: keyhop unlock --disable-sudo\n');
    return 0;
  }

  const scope: UnlockScope = flag(args, '--all') ? 'all' : 'token';
  const viaSudo = flag(args, '--sudo');
  const label = value(args, '--name');
  if (label !== undefined && !LABEL.test(label)) throw new Error('--name takes up to 40 letters, digits, spaces, dots, dashes or underscores.');
  if (args.length > 1 || args[0]?.startsWith('--')) throw new Error(USAGE);
  if (!args.length && !io.interactive) throw new Error(`Say how long: keyhop unlock 30m, 6h, 12h or another length.\n${USAGE}`);
  let ms = args.length ? parseDuration(args[0]!) : await pickDuration();

  let kek: Buffer;
  if (viaSudo) {
    if (!supportsSudoUnlock()) throw new Error('sudo unlock is available on macOS only.');
    kek = await readSudoKey(io.sudo ?? systemSudo(), sudoKeyPath(key, process.getuid!()));
  } else {
    const dialog = io.dialog !== undefined ? io.dialog : testSeamEnabled() ? testChoiceDialog() : platformChoiceDialog();
    if (!dialog) throw new Error('A timed unlock is approved in a dialog, which is available on macOS and Windows.');
    // The user may change the length in the dialog; what they picked there is what counts.
    const picked = await dialog(unlockPrompt(ms, scope, label, workingDirectory()));
    if (picked === null) throw new Error('The timed unlock was denied.');
    ms = parseDuration(picked);
    kek = await exportKey(store, 'session');
  }

  const { id, token, hash } = newToken();
  const expiresAt = Date.now() + ms;
  try {
    await prepareUnlockDir(p);
    if (scope === 'all') {
      // One all-agents unlock at a time: a new one replaces the old.
      const previous = await findAccess(p, {});
      if (previous) await endUnlocks(p, previous.id);
    }
    await launchAgent({
      id,
      tokenHash: hash,
      scope,
      ...(label ? { label } : {}),
      via: viaSudo ? 'sudo' : 'biometric',
      expiresAt,
      key: kek.toString('base64'),
    });
  } finally {
    kek.fill(0);
  }

  const until = `for ${formatDuration(ms)}, until ${clockTime(expiresAt)}`;
  if (scope === 'all') {
    await writePrivate(allTokenPath(p), token + '\n');
    io.stderr(
      `Vault unlocked for every keyhop command and MCP server running as you ${until}.\n` +
        'Allowed commands run without Touch ID or Windows Hello. End it early with: keyhop lock\n'
    );
    return 0;
  }
  io.stderr(
    `Vault unlocked for one agent ${until}.\n` +
      'Give the agent the token below as KEYHOP_TOKEN (for keyhop run, keyhop list or keyhop serve). It is shown once.\n' +
      `End it early with: keyhop lock ${id}\n`
  );
  io.stdout(token + '\n');
  return 0;
}

async function exportKey(store: VaultStore, action: 'session' | 'sudo'): Promise<Buffer> {
  try {
    return await store.exportKey(action);
  } catch (error) {
    if (error instanceof AuthCancelledError) throw new Error('Authentication was cancelled, so nothing was unlocked.');
    throw error;
  }
}

export async function runLock(args: string[], p: Paths = paths(), io: UnlockIo = defaultIo()): Promise<number> {
  if (args.length > 1 || args[0]?.startsWith('--')) throw new Error(USAGE);
  if (args[0] !== undefined && !/^[0-9a-f]{4,16}$/.test(args[0])) throw new Error('Give the unlock id that keyhop unlock --status shows.');
  const ended = await endUnlocks(p, args[0]);
  io.stdout(ended.length ? `Ended ${ended.length} timed unlock${ended.length === 1 ? '' : 's'}.\n` : 'No timed unlock is running.\n');
  return 0;
}
