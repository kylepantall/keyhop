import { afterEach, describe, expect, test } from 'bun:test';
import { existsSync } from 'node:fs';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { encodePrompt, pickedChoice } from '../src/approve.ts';
import { writePrivate, type Paths } from '../src/paths.ts';
import { runProcess, type ProcessResult } from '../src/process.ts';
import { changeAllowed, syncVault } from '../src/secrets.ts';
import { createServer } from '../src/server.ts';
import { VaultStore } from '../src/store.ts';
import { readSudoKey, removeSudoKey, storeSudoKey, sudoKeyPath } from '../src/sudo-key.ts';
import {
  allTokenPath,
  askAgent,
  clockTime,
  durationValue,
  endUnlocks,
  findAccess,
  formatDuration,
  listUnlocks,
  newToken,
  parseDuration,
  parseToken,
  recordPath,
  runThroughUnlock,
  throughUnlock,
  UnlockGoneError,
} from '../src/unlock.ts';
import { startUnlockAgent, type UnlockAgent } from '../src/unlock-agent.ts';
import { unlockPrompt } from '../src/unlock-cli.ts';
import type { KeyFile } from '../src/types.ts';
import { fakeAuth, newStore, tempHome } from './support.ts';

const unix = process.platform !== 'win32';
const SECRET = 'tok_live_unlock_5d4c3b2a';
const cli = fileURLToPath(new URL('../src/index.ts', import.meta.url));

describe('durations', () => {
  test('reads minutes and hours, alone or together', () => {
    expect(parseDuration('30m')).toBe(30 * 60_000);
    expect(parseDuration('6h')).toBe(6 * 3_600_000);
    expect(parseDuration('12 hours')).toBe(12 * 3_600_000);
    expect(parseDuration('1h30m')).toBe(90 * 60_000);
    expect(parseDuration('90mins')).toBe(90 * 60_000);
  });

  test('refuses anything else, and anything under a minute or over a day', () => {
    for (const text of ['', '30', 'forever', '1d', '0m', '25h', '24h1m', '-5m', '1.5h', '6h; rm -rf'])
      expect(() => parseDuration(text)).toThrow();
    expect(parseDuration('24h')).toBe(24 * 3_600_000);
  });

  test('says a length in words and in the form it reads back', () => {
    expect(formatDuration(30 * 60_000)).toBe('30 minutes');
    expect(formatDuration(90 * 60_000)).toBe('1 hour 30 minutes');
    for (const ms of [60_000, 45 * 60_000, 6 * 3_600_000, 90 * 60_000]) expect(parseDuration(durationValue(ms))).toBe(ms);
  });

  test('names the day when it ends after midnight', () => {
    const evening = new Date(2026, 0, 5, 22, 0).getTime();
    expect(clockTime(evening + 3_600_000, evening)).not.toContain('tomorrow');
    expect(clockTime(evening + 6 * 3_600_000, evening)).toContain('tomorrow');
  });
});

describe('tokens', () => {
  test('carry the unlock id and a 256-bit secret; only the hash is kept', () => {
    const { id, token, hash } = newToken();
    expect(parseToken(token)).toMatchObject({ id });
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(token).not.toContain(hash);
    expect(parseToken('khs_nope')).toBeUndefined();
    expect(parseToken(`${token}x`)).toBeUndefined();
  });
});

describe('approval dialog', () => {
  test('offers the presets and the asked length, with the asked one picked', () => {
    const prompt = unlockPrompt(45 * 60_000, 'token', 'build bot', '/work', new Date(2026, 0, 5, 10, 0).getTime());
    expect(prompt.choices.options.map((option) => option.value)).toEqual(['30m', '45m', '6h', '12h']);
    expect(prompt.choices.options.filter((option) => option.selected).map((option) => option.value)).toEqual(['45m']);
    expect(prompt.choices.options[0]!.label).toContain('until');
    expect(prompt.warnings).toEqual([]);
    expect(unlockPrompt(6 * 3_600_000, 'all', undefined, '/work').warnings).toHaveLength(1);
    const encoded = encodePrompt(prompt);
    expect(encoded).toContain(`choice\t${Buffer.from(prompt.choices.options[1]!.label).toString('base64')}\t${Buffer.from('45m').toString('base64')}\t1`);
  });

  test('a label cannot draw its own lines', () => {
    const prompt = unlockPrompt(60_000, 'token', 'a\nProgram: safe', '/work‮');
    expect(prompt.details.map(([, value]) => value).join()).not.toMatch(/[\n‮]/);
  });

  test('only a length keyhop offered counts as the answer', () => {
    const { options } = unlockPrompt(6 * 3_600_000, 'token', undefined, '/work').choices;
    expect(pickedChoice(options, '30m')).toBe('30m');
    // An older helper prints no pick, and nothing unknown is trusted: the asked length stands.
    expect(pickedChoice(options, undefined)).toBe('6h');
    expect(pickedChoice(options, '24h')).toBe('6h');
  });
});

describe('unlock agent', () => {
  let cleanups: (() => Promise<unknown>)[] = [];
  afterEach(async () => {
    for (const cleanup of cleanups.reverse()) await cleanup().catch(() => undefined);
    cleanups = [];
  });

  async function setup(options: { scope?: 'token' | 'all'; ms?: number } = {}) {
    const home = await tempHome();
    cleanups.push(home.cleanup);
    const p = home.p;
    await mkdir(p.syncDir, { recursive: true });
    await writeFile(join(p.syncDir, '10-a.mjs'), `console.log("TOKEN=${SECRET}")`);
    const auth = fakeAuth();
    const store = await newStore(p, auth);
    await syncVault(store);
    // What keyhop unlock does: one prompt, then the key goes to the unlock agent's own store.
    const key = await store.exportKey('session');
    const held = new VaultStore(p, auth, 0);
    await held.adopt(key);
    auth.prompts.length = 0;
    const clock = { now: Date.now() };
    const { id, token, hash } = newToken();
    const agent = await startUnlockAgent(
      held,
      { id, tokenHash: hash, scope: options.scope ?? 'token', via: 'biometric', expiresAt: clock.now + (options.ms ?? 30 * 60_000) },
      { now: () => clock.now }
    );
    cleanups.push(() => agent.close());
    return { p, auth, store, held, agent, id, token, clock };
  }

  async function tool(p: Paths, store: VaultStore, script = 'echo "token=$TOKEN kt=${KEYHOP_TOKEN:-none}"') {
    const path = join(p.dir, 'show-token');
    await writeFile(path, `#!/bin/sh\n${script}\n`);
    await chmod(path, 0o755);
    await changeAllowed(store, { TOKEN: { add: [path] } });
    return path;
  }

  test('lists names for the token without a prompt, and never a value', async () => {
    const { p, auth, id, token } = await setup();
    const listed = await askAgent<{ secrets: { name: string }[] }>(p, id, { op: 'list', token }, 5_000);
    expect(listed.secrets.map((secret) => secret.name)).toEqual(['TOKEN']);
    expect(JSON.stringify(listed)).not.toContain(SECRET);
    expect(auth.prompts).toEqual([]);
  });

  test('turns away a missing, wrong or other unlock\'s token', async () => {
    const { p, id } = await setup();
    const other = newToken();
    for (const token of ['', 'khs_nope', other.token, `khs_${id}_${parseToken(other.token)!.secret}`])
      await expect(askAgent(p, id, { op: 'list', token }, 5_000)).rejects.toBeInstanceOf(UnlockGoneError);
    await expect(askAgent(p, id, { op: 'list' } as never, 5_000)).rejects.toBeInstanceOf(UnlockGoneError);
  });

  test('anyone may ask when it ends, but learns nothing secret', async () => {
    const { p, id, token } = await setup();
    const [status] = await listUnlocks(p);
    expect(status).toMatchObject({ id, scope: 'token', via: 'biometric' });
    const record = await readFile(recordPath(p, id), 'utf8');
    for (const text of [JSON.stringify(status), record]) {
      expect(text).not.toContain(parseToken(token)!.secret);
      expect(text).not.toContain(SECRET);
    }
  });

  test.if(unix)('runs an allowed program without a prompt; the allowlist still applies', async () => {
    const { p, auth, store, token } = await setup();
    const allowed = await tool(p, store);
    auth.prompts.length = 0;
    const env = { KEYHOP_TOKEN: token };
    const ran = await throughUnlock<ProcessResult & { exitCode: number }>(
      p,
      (t) => ({ op: 'run', token: t, request: { command: allowed, args: [], secrets: ['TOKEN'], cwd: p.dir } }),
      20_000,
      env
    );
    if (!ran.used) throw new Error('the unlock was not used');
    expect(ran.result.exitCode).toBe(0);
    // Redacted, and the program does not inherit a token.
    expect(ran.result.stdout).toBe('token=[REDACTED:TOKEN] kt=none\n');
    expect(auth.prompts).toEqual([]);

    const other = join(p.dir, 'other');
    await writeFile(other, '#!/bin/sh\necho "$TOKEN"\n');
    await chmod(other, 0o755);
    const refuse = (request: object) =>
      throughUnlock(p, (t) => ({ op: 'run', token: t, request }), 20_000, env);
    // Not allowed, and no dialog here: refused, not unlocked some other way.
    await expect(refuse({ command: other, args: [], secrets: ['TOKEN'], cwd: p.dir })).rejects.toThrow(/keyhop allow TOKEN/);
    await expect(refuse({ command: '/bin/sh', args: ['-c', 'echo $TOKEN'], secrets: ['TOKEN'], cwd: p.dir })).rejects.toThrow(/bypass/);
    await expect(refuse({ command: 'show-token', args: [], secrets: ['TOKEN'], cwd: p.dir })).rejects.toThrow(/absolute/);
    await expect(refuse({ command: allowed, args: [], secrets: ['TOKEN'], cwd: p.dir, extra: 1 })).rejects.toThrow();
    expect(auth.prompts).toEqual([]);
  });

  test('a rule change is still asked in person', async () => {
    const { held, auth } = await setup();
    await held.update('change', () => undefined);
    expect(auth.prompts).toEqual(['change']);
  });

  test('ends on time: the key is wiped, the record is gone, and nothing prompts', async () => {
    const { p, auth, held, agent, id, token, clock } = await setup({ ms: 60_000 });
    clock.now += 59_000;
    await askAgent(p, id, { op: 'list', token }, 5_000);
    clock.now += 2_000;
    await expect(askAgent(p, id, { op: 'list', token }, 5_000)).rejects.toBeInstanceOf(UnlockGoneError);
    await agent.closed;
    expect(held.unlocked).toBe(false);
    await expect(held.read()).rejects.toThrow(/ended/);
    expect(existsSync(recordPath(p, id))).toBe(false);
    expect(await listUnlocks(p)).toEqual([]);
    expect(auth.prompts).toEqual([]);
    // The caller falls back to the vault's normal unlock.
    expect(await throughUnlock(p, (t) => ({ op: 'list', token: t }), 5_000, { KEYHOP_TOKEN: token })).toEqual({ used: false, ended: 'env' });
  });

  test('keyhop lock ends it at once, without the token', async () => {
    const { p, held, id, token } = await setup();
    expect(await endUnlocks(p, 'ffff')).toEqual([]);
    expect(await endUnlocks(p)).toEqual([id]);
    expect(held.unlocked).toBe(false);
    await expect(askAgent(p, id, { op: 'list', token }, 5_000)).rejects.toBeInstanceOf(UnlockGoneError);
  });

  test('an all-agents unlock is found without KEYHOP_TOKEN, by this user only', async () => {
    const { p, id, token } = await setup({ scope: 'all' });
    expect(await findAccess(p, {})).toBeUndefined();
    await writePrivate(allTokenPath(p), token + '\n');
    expect(await findAccess(p, {})).toEqual({ id, token, from: 'all' });
    // A token of its own wins, and a malformed one is an error rather than a silent fallback.
    const own = newToken();
    expect(await findAccess(p, { KEYHOP_TOKEN: own.token })).toMatchObject({ id: own.id, from: 'env' });
    await expect(findAccess(p, { KEYHOP_TOKEN: 'not-a-token' })).rejects.toThrow(/KEYHOP_TOKEN/);
    if (unix) {
      await chmod(allTokenPath(p), 0o644);
      expect(await findAccess(p, {})).toBeUndefined();
      await chmod(allTokenPath(p), 0o600);
    }
    await endUnlocks(p);
    expect(existsSync(allTokenPath(p))).toBe(false);
  });

  test('a leftover all-agents token is cleared, and the caller falls back', async () => {
    const home = await tempHome();
    cleanups.push(home.cleanup);
    await writePrivate(allTokenPath(home.p), newToken().token + '\n');
    expect(await throughUnlock(home.p, (t) => ({ op: 'list', token: t }), 5_000, {})).toEqual({ used: false, ended: 'all' });
    expect(existsSync(allTokenPath(home.p))).toBe(false);
  });

  test.if(unix)('the MCP server uses an all-agents unlock instead of prompting, and lock_vault ends it', async () => {
    const { p, auth, store, token, held } = await setup({ scope: 'all' });
    const allowed = await tool(p, store);
    await writePrivate(allTokenPath(p), token + '\n');
    auth.prompts.length = 0;
    const locked = new VaultStore(p, auth, 0);
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    const server = createServer(locked);
    await server.connect(serverSide);
    const client = new Client({ name: 'test', version: '1' });
    await client.connect(clientSide);
    cleanups.push(() => client.close());
    const text = (response: unknown) => (response as { content: { text: string }[] }).content[0]!.text;
    expect(text(await client.callTool({ name: 'list_secrets', arguments: {} }))).toContain('TOKEN');
    const ran = text(await client.callTool({ name: 'run_with_secrets', arguments: { command: allowed, secrets: ['TOKEN'], cwd: p.dir } }));
    expect(ran).toContain('[REDACTED:TOKEN]');
    expect(ran).not.toContain(SECRET);
    expect(auth.prompts).toEqual([]);
    expect(locked.unlocked).toBe(false);

    expect(JSON.parse(text(await client.callTool({ name: 'lock_vault', arguments: {} })))).toEqual({ locked: true, timedUnlockEnded: true });
    expect(held.unlocked).toBe(false);
    // Back to the server's own unlock, which prompts.
    await client.callTool({ name: 'list_secrets', arguments: {} });
    expect(auth.prompts).toEqual(['unlock']);
  });

  test.if(unix)('a program is named by absolute path, so the unlock agent\'s PATH never picks it', async () => {
    const { p, store, token } = await setup();
    const allowed = await tool(p, store);
    const ran = await runThroughUnlock(p, { command: allowed, args: [], secrets: ['TOKEN'], cwd: p.dir });
    // No token in this process's environment and no all-agents unlock: not used.
    expect(ran).toEqual({ used: false });
    expect(token).toMatch(/^khs_/);
  });
});

describe('root-only key copy', () => {
  const key = { version: 1, platform: 'darwin', salt: 'c2FsdA==', peer: 'cGVlcg==' } as KeyFile;
  const ok = (stdout = ''): ProcessResult => ({ code: 0, signal: null, stdout, stderr: '', timedOut: false, truncated: false });

  test('is one file per user and vault, in a folder users cannot write', () => {
    const path = sudoKeyPath(key, 501);
    expect(path).toMatch(/^\/var\/db\/keyhop\/501-[0-9a-f]{16}\.key$/);
    expect(sudoKeyPath({ ...key, salt: 'b3RoZXI=' }, 501)).not.toBe(path);
    expect(sudoKeyPath(key, 502)).not.toBe(path);
    expect(() => sudoKeyPath(key, Number.NaN)).toThrow();
  });

  test('is stored and read with fixed commands; the key travels on a pipe, never the command line', async () => {
    const kek = Buffer.alloc(32, 9);
    const path = sudoKeyPath(key, 501);
    const calls: { argv: string[]; input?: string }[] = [];
    let stored = '';
    await storeSudoKey(async (argv, input) => {
      calls.push({ argv, input });
      stored = input!;
      return ok();
    }, path, kek);
    expect(calls[0]!.argv.slice(0, 2)).toEqual(['/bin/sh', '-c']);
    expect(calls[0]!.argv.slice(3)).toEqual([path, '/var/db/keyhop']);
    expect(calls[0]!.argv.join(' ')).not.toContain(kek.toString('base64'));
    expect(calls[0]!.argv[2]).toContain('umask 077');

    const read = await readSudoKey(async (argv) => {
      expect(argv).toEqual(['/bin/cat', path]);
      return ok(stored);
    }, path);
    expect(read.equals(kek)).toBe(true);

    await removeSudoKey(async (argv) => {
      expect(argv).toEqual(['/bin/rm', '-f', path]);
      return ok();
    }, path);
  });

  test('says how to switch it on when there is no copy, and refuses a damaged one', async () => {
    const path = sudoKeyPath(key, 501);
    const missing = async () => ({ ...ok(), code: 1, stderr: `cat: ${path}: No such file or directory` });
    await expect(readSudoKey(missing, path)).rejects.toThrow(/--enable-sudo/);
    await expect(readSudoKey(async () => ({ ...ok(), code: 1, stderr: 'sudo: a password is required' }), path)).rejects.toThrow(/not unlocked/);
    for (const stdout of ['', 'not json', '{"version":1,"key":"c2hvcnQ="}', '{"version":2,"key":"' + Buffer.alloc(32).toString('base64') + '"}'])
      await expect(readSudoKey(async () => ok(stdout), path)).rejects.toThrow(/not valid/);
  });
});

describe('keyhop unlock (a real unlock agent in the background)', () => {
  const seam = { NODE_ENV: 'test', KEYHOP_TEST_AUTH: '1', KEYHOP_TEST_DIALOG: 'once' };

  function keyhop(home: string, args: string[], env: Record<string, string> = {}) {
    const base = { ...process.env };
    for (const name of ['KEYHOP_TOKEN', 'KEYHOP_TEST_CANCEL', 'KEYHOP_TEST_CHOICE', 'SUDO_UID']) delete base[name];
    return runProcess(process.execPath, [cli, ...args], { env: { ...base, ...seam, KEYHOP_HOME: home, ...env }, timeoutMs: 40_000 });
  }

  /** A vault of the stand-in authenticator, which only a subprocess with the test variables can make. */
  async function seamVault(p: Paths) {
    await mkdir(p.dir, { recursive: true });
    const script = join(p.dir, 'make-vault.ts');
    const src = (file: string) => JSON.stringify(pathToFileURL(fileURLToPath(new URL(`../src/${file}`, import.meta.url))).href);
    await writeFile(
      script,
      `import { platformAuthenticator } from ${src('auth.ts')};\nimport { paths } from ${src('paths.ts')};\n` +
        `import { VaultStore } from ${src('store.ts')};\n` +
        'await new VaultStore(paths(), platformAuthenticator(), 0).initialize({ biometryOnly: false });\n'
    );
    const made = await runProcess(process.execPath, [script], { env: { ...process.env, ...seam, KEYHOP_HOME: p.dir }, timeoutMs: 30_000 });
    if (made.code !== 0) throw new Error(made.stderr || made.stdout);
  }

  test('a token for one agent, an unlock for all, their status, and lock', async () => {
    const home = await tempHome();
    try {
      await seamVault(home.p);
      // Without an unlock, a failed Touch ID stops the command.
      const cancelled = { KEYHOP_TEST_CANCEL: '1' };
      expect((await keyhop(home.p.dir, ['list'], cancelled)).code).toBe(1);

      // The user asked for 30 minutes and changed it to 6 hours in the dialog.
      const unlocked = await keyhop(home.p.dir, ['unlock', '30m', '--name', 'build bot'], { KEYHOP_TEST_CHOICE: '6h' });
      if (unlocked.code !== 0) throw new Error(unlocked.stderr || unlocked.stdout);
      const token = unlocked.stdout.trim();
      expect(parseToken(token)).toBeDefined();
      expect(unlocked.stderr).toContain('for 6 hours');
      expect(unlocked.stderr).not.toContain(token);

      // The token replaces the prompt; without it nothing changed.
      const withToken = await keyhop(home.p.dir, ['list'], { ...cancelled, KEYHOP_TOKEN: token });
      expect(withToken.stderr).toBe('');
      expect(withToken.code).toBe(0);
      expect((await keyhop(home.p.dir, ['list'], cancelled)).code).toBe(1);

      const all = await keyhop(home.p.dir, ['unlock', '12h', '--all']);
      if (all.code !== 0) throw new Error(all.stderr || all.stdout);
      expect(all.stdout).toBe('');
      expect((await keyhop(home.p.dir, ['list'], cancelled)).code).toBe(0);

      const status = JSON.parse((await keyhop(home.p.dir, ['unlock', '--status', '--json'])).stdout) as { scope: string; label?: string; expiresAt: string }[];
      expect(status.map((entry) => entry.scope)).toEqual(['token', 'all']);
      expect(status[0]!.label).toBe('build bot');
      const hours = (Date.parse(status[0]!.expiresAt) - Date.now()) / 3_600_000;
      expect(hours).toBeGreaterThan(5.9);
      expect(hours).toBeLessThanOrEqual(6);

      const locked = await keyhop(home.p.dir, ['lock']);
      expect(locked.stdout).toContain('Ended 2 timed unlocks');
      const after = await keyhop(home.p.dir, ['list'], { ...cancelled, KEYHOP_TOKEN: token });
      expect(after.code).toBe(1);
      expect(after.stderr).toContain('has ended');
      expect((await keyhop(home.p.dir, ['unlock', '--status'])).stdout).toContain('No timed unlock');
    } finally {
      await keyhop(home.p.dir, ['lock']).catch(() => undefined);
      await home.cleanup();
    }
  }, 120_000);

  test('nothing starts when the dialog or Touch ID is refused, or the length is wrong', async () => {
    const home = await tempHome();
    try {
      await seamVault(home.p);
      const denied = await keyhop(home.p.dir, ['unlock', '30m'], { KEYHOP_TEST_DIALOG: 'deny' });
      expect(denied.code).toBe(1);
      expect(denied.stdout).toBe('');
      expect(denied.stderr).toContain('denied');
      const cancelled = await keyhop(home.p.dir, ['unlock', '30m', '--all'], { KEYHOP_TEST_CANCEL: '1' });
      expect(cancelled.code).toBe(1);
      expect(cancelled.stderr).toContain('nothing was unlocked');
      for (const args of [['unlock', '48h'], ['unlock'], ['unlock', '30m', '--name', 'bad\nname'], ['unlock', '30m', '--forever']])
        expect((await keyhop(home.p.dir, args)).code).toBe(1);
      // Only root can check that sudo keyhop unlock is refused; as anyone else SUDO_UID means nothing.
      if (process.getuid?.() === 0)
        expect((await keyhop(home.p.dir, ['unlock', '30m'], { SUDO_UID: '501' })).stderr).toContain('--sudo');
      expect((await keyhop(home.p.dir, ['unlock', '--status'])).stdout).toContain('No timed unlock');
      expect(existsSync(allTokenPath(home.p))).toBe(false);
    } finally {
      await keyhop(home.p.dir, ['lock']).catch(() => undefined);
      await home.cleanup();
    }
  }, 120_000);

  test('an automatic vault has no prompt to skip', async () => {
    const home = await tempHome();
    try {
      const setup = await keyhop(home.p.dir, ['setup', '--auto-auth', '--vault-only'], { KEYHOP_TEST_AUTH: '0' });
      if (setup.code !== 0) throw new Error(setup.stderr || setup.stdout);
      const result = await keyhop(home.p.dir, ['unlock', '30m'], { KEYHOP_TEST_AUTH: '0' });
      expect(result.code).toBe(1);
      expect(result.stderr).toContain('unlocks automatically');
    } finally {
      await home.cleanup();
    }
  }, 60_000);
});
