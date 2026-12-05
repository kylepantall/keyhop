/**
 * Opt-in: a copy of the vault key that only root can read, so
 * `keyhop unlock 12h --sudo` can start a timed unlock with the sudo password
 * instead of Touch ID (over SSH, or with the lid closed).
 *
 * Root cannot use the Secure Enclave key, so this needs its own copy. Once it
 * exists, anything that gets root on this Mac can open the vault at any time.
 *
 * None of keyhop runs as root. keyhop itself runs `sudo` for three fixed
 * system commands (sh/cat to store, cat to read, rm to remove), in a
 * root-owned folder no user can write to.
 */

import { createHash } from 'node:crypto';
import { runProcess, type ProcessResult } from './process.ts';
import type { KeyFile } from './types.ts';

/** Root-owned, mode 700. Users can't plant or swap files here. */
export const SUDO_KEY_DIR = '/var/db/keyhop';
const SUDO = '/usr/bin/sudo';
const PROMPT = '[keyhop] sudo password for %p: ';

/** Runs fixed arguments as root. sudo asks for the password on the terminal itself. */
export type SudoRunner = (argv: string[], input?: string) => Promise<ProcessResult>;

export function systemSudo(): SudoRunner {
  return (argv, input) => runProcess(SUDO, ['-p', PROMPT, '--', ...argv], { input, timeoutMs: 120_000 });
}

export function supportsSudoUnlock(): boolean {
  return process.platform === 'darwin';
}

/** One file per user and vault: the vault is named by a hash of its salt. */
export function sudoKeyPath(key: KeyFile, uid: number, dir = SUDO_KEY_DIR): string {
  if (!Number.isInteger(uid) || uid < 0) throw new Error('Unknown user id.');
  const vault = createHash('sha256').update(`keyhop sudo key v1\0${key.salt}`).digest('hex').slice(0, 16);
  return `${dir}/${uid}-${vault}.key`;
}

function check(result: ProcessResult, what: string): void {
  if (result.timedOut) throw new Error(`sudo did not finish, so ${what}.`);
  if (result.code !== 0) throw new Error(`sudo failed, so ${what}. ${result.stderr.trim()}`.trim());
}

// The path is passed as $0 and $1, never pasted into the script.
const STORE_SCRIPT = 'mkdir -p "$1" && chown 0 "$1" && chmod 700 "$1" && umask 077 && cat > "$0"';

export async function storeSudoKey(sudo: SudoRunner, path: string, kek: Buffer): Promise<void> {
  const dir = path.slice(0, path.lastIndexOf('/'));
  const contents = JSON.stringify({ version: 1, key: kek.toString('base64') }) + '\n';
  check(await sudo(['/bin/sh', '-c', STORE_SCRIPT, path, dir], contents), 'the key copy was not stored');
}

/** The vault key from the root-only copy. The caller checks it opens the vault, and wipes it. */
export async function readSudoKey(sudo: SudoRunner, path: string): Promise<Buffer> {
  const result = await sudo(['/bin/cat', path]);
  if (result.code !== 0 && /No such file/i.test(result.stderr))
    throw new Error('sudo unlock is not switched on for this vault. Switch it on with: keyhop unlock --enable-sudo');
  check(result, 'the vault was not unlocked');
  let parsed: { version?: number; key?: string };
  try {
    parsed = JSON.parse(result.stdout);
  } catch {
    throw new Error('The root-only key copy is not valid. Store it again with: keyhop unlock --enable-sudo');
  }
  const kek = Buffer.from(typeof parsed.key === 'string' ? parsed.key : '', 'base64');
  if (parsed.version !== 1 || kek.length !== 32)
    throw new Error('The root-only key copy is not valid. Store it again with: keyhop unlock --enable-sudo');
  return kek;
}

export async function removeSudoKey(sudo: SudoRunner, path: string): Promise<void> {
  check(await sudo(['/bin/rm', '-f', path]), 'the key copy was not removed');
}
