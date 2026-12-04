import { afterEach, describe, expect, test } from 'bun:test';
import { chmod, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { itemsToSecrets, opJson, parseJsonObjects, readVaults, type OpItem } from '../src/onepassword.ts';
import { saveConfig } from '../src/config.ts';
import { syncedSecrets, syncVault } from '../src/secrets.ts';
import { collectSecrets, planSteps } from '../src/sync.ts';
import { PROVIDERS, signInHintFor } from '../src/providers.ts';
import { newStore, tempHome } from './support.ts';

const unix = process.platform !== 'win32';

test('opJson retries a desktop connection timeout once and only returns successful output', async () => {
  const { p, cleanup } = await tempHome();
  try {
    const script = join(p.dir, 'fake-op.mjs');
    await writeFile(script, `
      import { existsSync, writeFileSync } from 'node:fs';
      const marker = process.argv[2];
      if (!existsSync(marker)) {
        writeFileSync(marker, 'attempted');
        console.log('incomplete output');
        console.error('connecting to desktop app timed out');
        process.exit(1);
      }
      console.log('[]');
    `);
    expect((await opJson(process.execPath, [script, join(p.dir, 'marker')], {}, 5000)).trim()).toBe('[]');
  } finally {
    await cleanup();
  }
});

const items: OpItem[] = [
  {
    id: 'i2',
    title: 'GitHub',
    fields: [
      { id: 'username', type: 'STRING', purpose: 'USERNAME', label: 'username', value: 'kyle' },
      { id: 'password', type: 'CONCEALED', purpose: 'PASSWORD', label: 'password', value: 'gh-pass' },
      { id: 'totp', type: 'OTP', label: 'one-time password', value: 'otpauth://x' },
      { id: 'tok', type: 'CONCEALED', label: 'token', value: 'gh-token', section: { id: 'api' } },
    ],
  },
  { id: 'i1', title: 'GitHub', fields: [{ id: 'password', type: 'CONCEALED', label: 'password', value: 'other' }] },
  { id: 'i3', title: 'Keyhop', fields: [{ id: 'x', type: 'CONCEALED', label: 'home', value: 'v' }] },
  { id: 'i4', title: 'Notes', fields: [{ id: 'notesPlain', type: 'STRING', purpose: 'NOTES', label: 'notesPlain', value: 'n' }] },
  { id: 'i5', title: 'Empty', fields: [{ id: 'password', type: 'CONCEALED', label: 'password', value: '' }] },
];

describe('parseJsonObjects', () => {
  test('reads back-to-back objects, including braces inside strings', () => {
    const text = '{"id":"a","v":"}{\\""}\n{"id":"b"}\n';
    expect(parseJsonObjects(text).map((o) => (o as { id: string }).id)).toEqual(['a', 'b']);
  });

  test('reads an array', () => {
    expect(parseJsonObjects('[{"id":"a"}]')).toHaveLength(1);
  });

  test('rejects truncated output', () => {
    expect(() => parseJsonObjects('{"id":"a"')).toThrow();
  });
});

describe('itemsToSecrets', () => {
  test('hidden fields only by default; clashes get a suffix in a stable order', () => {
    const out = itemsToSecrets(items, 'v1', undefined, new Set());
    expect(Object.keys(out).sort()).toEqual(['GITHUB_PASSWORD', 'GITHUB_PASSWORD_2', 'GITHUB_TOKEN']);
    expect(out.GITHUB_PASSWORD!.origin).toBe('op://v1/i1/password');
    expect(out.GITHUB_TOKEN!.origin).toBe('op://v1/i2/api/tok');
  });

  test('all fields adds usernames and notes but never one-time codes', () => {
    const out = itemsToSecrets(items, 'v1', 'all', new Set());
    expect(out.GITHUB_USERNAME?.value).toBe('kyle');
    expect(out.NOTES_NOTES?.value).toBe('n');
    expect(Object.values(out).some((s) => s.value.startsWith('otpauth'))).toBe(false);
  });

  test('names already taken are not overwritten', () => {
    const out = itemsToSecrets(items, 'v1', undefined, new Set(['GITHUB_PASSWORD']));
    expect(out.GITHUB_PASSWORD).toBeUndefined();
    expect(out.GITHUB_PASSWORD_2).toBeDefined();
  });

  test('reserved names are skipped', () => {
    const out = itemsToSecrets(items, 'v1', undefined, new Set());
    expect(Object.keys(out).some((n) => n.startsWith('KEYHOP'))).toBe(false);
  });
});

describe.if(unix)('readVaults through op', () => {
  const originalPath = process.env.PATH;
  const cleanups: (() => Promise<void>)[] = [];
  afterEach(async () => {
    process.env.PATH = originalPath;
    await Promise.all(cleanups.splice(0).map((c) => c()));
  });

  test('fetches every listed item and keeps linked names', async () => {
    const { p, cleanup } = await tempHome();
    cleanups.push(cleanup);
    const bin = join(p.dir, 'bin');
    await mkdir(bin);
    // Fake op: 8 items (more than one batch); like real op, `item get -` is refused.
    await writeFile(
      join(bin, 'op'),
      `#!/bin/sh
case "$1 $2" in
  "item list") echo '[{"id":"i1"},{"id":"i2"},{"id":"i3"},{"id":"i4"},{"id":"i5"},{"id":"i6"},{"id":"i7"},{"id":"i8"}]' ;;
  "item get")
    case "$3" in
      i1) echo '{"id":"i1","title":"Stripe","fields":[{"id":"k","type":"CONCEALED","label":"key","value":"sk_1"}]}' ;;
      i2) echo '{"id":"i2","title":"Linked","fields":[{"id":"k","type":"CONCEALED","label":"key","value":"x"}]}' ;;
      i[3-8]) echo "{\\"id\\":\\"$3\\",\\"title\\":\\"Item $3\\",\\"fields\\":[{\\"id\\":\\"k\\",\\"type\\":\\"CONCEALED\\",\\"label\\":\\"key\\",\\"value\\":\\"v$3\\"}]}" ;;
      *) exit 9 ;;
    esac ;;
  *) exit 1 ;;
esac
`
    );
    await chmod(join(bin, 'op'), 0o755);
    process.env.PATH = `${bin}:${originalPath}`;
    const progress: string[] = [];
    const out = await readVaults({ onePassword: { vaults: [{ id: 'v1' }] } }, 2000, new Set(['LINKED_KEY']), (m) =>
      progress.push(m)
    );
    // One update for the listing, then one per item.
    expect(progress).toHaveLength(9);
    expect(progress.some((m) => /sk_1|vi\d/.test(m))).toBe(false);
    expect(out.STRIPE_KEY).toEqual({ value: 'sk_1', origin: 'op://v1/i1/k' });
    expect(out.ITEM_I8_KEY?.value).toBe('vi8');
    expect(Object.keys(out)).toHaveLength(8);
    expect(out.LINKED_KEY).toBeUndefined();
    expect(out.LINKED_KEY_2).toBeDefined();
  });

  async function opScript(body: string) {
    const { p, cleanup } = await tempHome();
    cleanups.push(cleanup);
    const bin = join(p.dir, 'bin');
    await mkdir(bin);
    await writeFile(join(bin, 'op'), `#!/bin/sh\n${body}`);
    await chmod(join(bin, 'op'), 0o755);
    process.env.PATH = `${bin}:${originalPath}`;
    return p;
  }

  test('an item op cannot read is skipped with a warning, not a failed sync', async () => {
    await opScript(`case "$1 $2" in
  "item list") echo '[{"id":"good","title":"Stripe"},{"id":"bad","title":"Deploy key (shared server)"}]' ;;
  "item get")
    case "$3" in
      good) echo '{"id":"good","title":"Stripe","fields":[{"id":"k","type":"CONCEALED","label":"key","value":"sk_1"}]}' ;;
      bad) echo '[ERROR] 2026/12/04 15:56:40 "private_key" isn'"'"'t a field in the "Deploy key (shared server)" item' >&2; exit 1 ;;
    esac ;;
  *) exit 1 ;;
esac
`);
    const warnings: string[] = [];
    const out = await readVaults(
      { onePassword: { vaults: [{ id: 'v1', name: 'Private' }] } },
      2000,
      new Set(),
      undefined,
      undefined,
      (m) => warnings.push(m)
    );
    expect(out.STRIPE_KEY?.value).toBe('sk_1');
    expect(warnings).toEqual([
      '1Password Private: skipped item "Deploy key (shared server)" (kept the secrets it had): "private_key" isn\'t a field in the "Deploy key (shared server)" item',
    ]);
  });

  test('a skipped item keeps its secrets from the last sync and is fetched again next time', async () => {
    const p = await opScript(`case "$1 $2" in
  "item list") echo '[{"id":"a","title":"Alpha","version":2}]' ;;
  "item get") if [ -f "$FAKE_OP_BROKEN" ]; then echo 'boom' >&2; exit 1; fi
    echo '{"id":"a","title":"Alpha","fields":[{"id":"k","type":"CONCEALED","label":"key","value":"va"}]}' ;;
  *) exit 1 ;;
esac
`);
    const broken = join(p.dir, 'broken');
    process.env.FAKE_OP_BROKEN = broken;
    try {
      const config = { onePassword: { vaults: [{ id: 'v1' }] } };
      const first = { previous: {}, next: {} as import('../src/types.ts').SyncCache };
      await readVaults(config, 2000, new Set(), undefined, first);
      // Pretend the item changed since, and now op can't read it.
      first.next.onePassword!.v1!.items.a!.version = '1@';
      await writeFile(broken, '');
      const warnings: string[] = [];
      const second = { previous: first.next, next: {} as import('../src/types.ts').SyncCache };
      const out = await readVaults(config, 2000, new Set(), undefined, second, (m) => warnings.push(m));
      expect(out.ALPHA_KEY?.value).toBe('va');
      expect(warnings[0]).toContain('kept the secrets it had');
      expect(second.next.onePassword!.v1!.items.a!.version).toBe('');
    } finally {
      delete process.env.FAKE_OP_BROKEN;
    }
  });

  test('a sign-in failure still stops the sync and shows the unlock hint', async () => {
    await opScript(`case "$1 $2" in
  "item list") echo '[{"id":"a","title":"Alpha"}]' ;;
  "item get") echo '[ERROR] 2026/12/04 15:56:40 You are not currently signed in. Please run op signin --help' >&2; exit 1 ;;
  *) exit 1 ;;
esac
`);
    const read = readVaults({ onePassword: { vaults: [{ id: 'v1' }] } }, 2000, new Set(), undefined, undefined, () => {});
    await expect(read).rejects.toThrow(/not currently signed in.*Integrate with 1Password CLI/);
  });

  test('a vault error that is not about sign-in has no unlock hint', async () => {
    await opScript(`echo '[ERROR] 2026/12/04 15:56:40 "Nope" isn'"'"'t a vault in this account' >&2; exit 1
`);
    const read = readVaults({ onePassword: { vaults: [{ id: 'v1' }] } }, 2000, new Set());
    await expect(read).rejects.toThrow(/isn't a vault/);
    await expect(readVaults({ onePassword: { vaults: [{ id: 'v1' }] } }, 2000, new Set())).rejects.not.toThrow(
      /Integrate with 1Password CLI/
    );
  });

  test('a vault alone makes a 00-1password step', async () => {
    const { p, cleanup } = await tempHome();
    cleanups.push(cleanup);
    const steps = await planSteps({ onePassword: { vaults: [{ id: 'v1' }] } }, p.syncDir, 1000);
    expect(steps.map((s) => s.name)).toEqual(['00-1password']);
  });
});

describe.if(unix)('incremental 1Password sync', () => {
  const originalPath = process.env.PATH;
  const cleanups: (() => Promise<void>)[] = [];
  afterEach(async () => {
    process.env.PATH = originalPath;
    await Promise.all(cleanups.splice(0).map((c) => c()));
  });

  /** Fake op backed by files: list.json, items/<id>.json; every `item get` is logged to gets.log. */
  async function fakeOp() {
    const { p, cleanup } = await tempHome();
    cleanups.push(cleanup);
    const dir = p.dir;
    await mkdir(join(dir, 'bin'), { recursive: true });
    await mkdir(join(dir, 'items'), { recursive: true });
    await writeFile(
      join(dir, 'bin', 'op'),
      `#!/bin/sh
case "$1 $2" in
  "item list") cat "${dir}/list.json" ;;
  "item get") echo "$3" >> "${dir}/gets.log"; cat "${dir}/items/$3.json" ;;
  *) exit 1 ;;
esac
`
    );
    await chmod(join(dir, 'bin', 'op'), 0o755);
    process.env.PATH = `${join(dir, 'bin')}:${originalPath}`;
    const put = async (id: string, title: string, version: number, value: string) => {
      const item = {
        id,
        title,
        fields: [
          { id: 'u', type: 'STRING', purpose: 'USERNAME', label: 'username', value: 'kyle' },
          { id: 'k', type: 'CONCEALED', label: 'key', value },
        ],
      };
      await writeFile(join(dir, 'items', `${id}.json`), JSON.stringify(item));
      return { id, version, updated_at: `2026-11-0${version}T00:00:00Z` };
    };
    const list = async (entries: object[]) => writeFile(join(dir, 'list.json'), JSON.stringify(entries));
    const gets = async () => {
      const log = Bun.file(join(dir, 'gets.log'));
      return (await log.exists()) ? (await log.text()).split('\n').filter(Boolean) : [];
    };
    const resetGets = () => writeFile(join(dir, 'gets.log'), '');
    return { put, list, gets, resetGets };
  }

  test('a second sync fetches only new and changed items, and drops deleted ones', async () => {
    const op = await fakeOp();
    const a = await op.put('a', 'Alpha', 1, 'va1');
    const b = await op.put('b', 'Beta', 1, 'vb1');
    const c = await op.put('c', 'Gamma', 1, 'vc1');
    await op.list([a, b, c]);
    const config = { onePassword: { vaults: [{ id: 'v1' }] } };

    const first = { previous: {}, next: {} };
    const out1 = await readVaults(config, 2000, new Set(), undefined, first);
    expect(Object.keys(out1).sort()).toEqual(['ALPHA_KEY', 'BETA_KEY', 'GAMMA_KEY']);
    expect((await op.gets()).sort()).toEqual(['a', 'b', 'c']);

    // Nothing changed: no item is fetched, and the secrets are the same.
    await op.resetGets();
    const second = { previous: first.next, next: {} };
    expect(await readVaults(config, 2000, new Set(), undefined, second)).toEqual(out1);
    expect(await op.gets()).toEqual([]);

    // Beta edited, Gamma deleted, Delta added.
    await op.resetGets();
    const b2 = await op.put('b', 'Beta', 2, 'vb2');
    const d = await op.put('d', 'Delta', 1, 'vd1');
    await op.list([a, b2, d]);
    const third = { previous: second.next, next: {} };
    const out3 = await readVaults(config, 2000, new Set(), undefined, third);
    expect((await op.gets()).sort()).toEqual(['b', 'd']);
    expect(out3.BETA_KEY?.value).toBe('vb2');
    expect(out3.GAMMA_KEY).toBeUndefined();
    expect(Object.keys(out3).sort()).toEqual(['ALPHA_KEY', 'BETA_KEY', 'DELTA_KEY']);
  });

  test('the cache keeps only fields that become secrets', async () => {
    const op = await fakeOp();
    await op.list([await op.put('a', 'Alpha', 1, 'va1')]);
    const state = { previous: {}, next: {} as import('../src/types.ts').SyncCache };
    await readVaults({ onePassword: { vaults: [{ id: 'v1' }] } }, 2000, new Set(), undefined, state);
    const cached = state.next.onePassword!.v1!.items.a!.item;
    expect(cached.fields!.map((f) => f.id)).toEqual(['k']);
  });

  test('changing the field setting refetches everything', async () => {
    const op = await fakeOp();
    await op.list([await op.put('a', 'Alpha', 1, 'va1'), await op.put('b', 'Beta', 1, 'vb1')]);
    const first = { previous: {}, next: {} };
    await readVaults({ onePassword: { vaults: [{ id: 'v1' }] } }, 2000, new Set(), undefined, first);
    await op.resetGets();
    const all = { onePassword: { vaults: [{ id: 'v1', fields: 'all' as const }] } };
    const out = await readVaults(all, 2000, new Set(), undefined, { previous: first.next, next: {} });
    expect((await op.gets()).sort()).toEqual(['a', 'b']);
    expect(out.ALPHA_USERNAME?.value).toBe('kyle');
  });

  test('syncVault keeps the cache in the vault and --full ignores it', async () => {
    const op = await fakeOp();
    await op.list([await op.put('a', 'Alpha', 1, 'va1'), await op.put('b', 'Beta', 1, 'vb1')]);
    const { p, cleanup } = await tempHome();
    cleanups.push(cleanup);
    await saveConfig(p, { onePassword: { vaults: [{ id: 'v1' }] } });
    const store = await newStore(p);

    await syncVault(store);
    expect((await store.read()).cache?.onePassword?.v1).toBeDefined();
    await op.resetGets();
    await syncVault(store);
    expect(await op.gets()).toEqual([]);
    expect(syncedSecrets(await store.read()).ALPHA_KEY).toBe('va1');

    await syncVault(store, undefined, { full: true });
    expect((await op.gets()).sort()).toEqual(['a', 'b']);
  });
});

describe('signInHintFor', () => {
  const op = PROVIDERS.find((p) => p.id === '1password')!;
  test('only for sign-in errors, not for a missing field', () => {
    expect(signInHintFor(op, '"private_key" isn\'t a field in the "Deploy key" item')).toBe('');
    expect(signInHintFor(op, 'You are not currently signed in.')).toBe(op.signInHint);
    expect(signInHintFor(op, 'error initializing client: connecting to desktop app: read: connection reset')).toBe(op.signInHint);
  });

  test('ignores words inside a quoted item name', () => {
    expect(signInHintFor(op, '"password" isn\'t a field in the "Google sign in (locked)" item')).toBe('');
  });

  test('tools without a pattern always get their hint', () => {
    const bw = PROVIDERS.find((p) => p.id === 'bitwarden')!;
    expect(signInHintFor(bw, 'Not found.')).toBe(bw.signInHint);
  });
});

test('collectSecrets keeps step warnings, with secret values redacted', async () => {
  const result = await collectSecrets([
    {
      name: '00-1password',
      kind: 'tool',
      async run(warn) {
        warn?.('skipped "x": value sk_live_1 leaked');
        return { STRIPE_KEY: { value: 'sk_live_1', origin: 'op://v/i/f' } };
      },
    },
  ]);
  expect(result.steps).toEqual([{ step: '00-1password', count: 1, warnings: ['skipped "x": value [REDACTED:STRIPE_KEY] leaked'] }]);
  expect(result.keepOrigins).toEqual([]);
});

describe.if(unix)('syncVault with an unreadable item', () => {
  const originalPath = process.env.PATH;
  afterEach(() => {
    process.env.PATH = originalPath;
    delete process.env.FAKE_OP_BROKEN;
  });

  test('keeps the vault secrets of an item op cannot read, even with no cache', async () => {
    const { p, cleanup } = await tempHome();
    try {
      const bin = join(p.dir, 'bin');
      await mkdir(bin);
      const broken = join(p.dir, 'broken');
      process.env.FAKE_OP_BROKEN = broken;
      await writeFile(
        join(bin, 'op'),
        `#!/bin/sh
case "$1 $2" in
  "item list") echo '[{"id":"a","title":"Alpha"},{"id":"s","title":"Server key"}]' ;;
  "item get")
    if [ "$3" = s ] && [ -f "$FAKE_OP_BROKEN" ]; then echo 'invalid PEM private key passed in' >&2; exit 1; fi
    echo "{\\"id\\":\\"$3\\",\\"title\\":\\"T$3\\",\\"fields\\":[{\\"id\\":\\"k\\",\\"type\\":\\"CONCEALED\\",\\"label\\":\\"key\\",\\"value\\":\\"v$3\\"}]}" ;;
  *) exit 1 ;;
esac
`
      );
      await chmod(join(bin, 'op'), 0o755);
      process.env.PATH = `${bin}:${originalPath}`;
      await saveConfig(p, { onePassword: { vaults: [{ id: 'v1' }] } });
      const store = await newStore(p);
      await syncVault(store);
      expect(syncedSecrets(await store.read()).TS_KEY).toBe('vs');

      await writeFile(broken, '');
      const result = await syncVault(store, undefined, { full: true });
      expect(result.removed).toEqual([]);
      expect(syncedSecrets(await store.read()).TS_KEY).toBe('vs');
      expect(result.steps[0]!.warnings?.[0]).toContain('"Server key"');
    } finally {
      await cleanup();
    }
  });
});
