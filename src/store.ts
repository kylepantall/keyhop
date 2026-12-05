import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { prepareKeyDirectory, readKeyFile } from './auth.ts';
import { writePrivate, type Paths } from './paths.ts';
import { decryptVault, deriveKek, emptyVault, encryptVault } from './vault.ts';
import type { AuthAction, Authenticator, KeyFile, VaultData, VaultSetupOptions } from './types.ts';

const RECENT_PROMPT_MS = 60_000;

export interface VaultLease {
  read(): Promise<VaultData>;
  close(): void;
}

/**
 * The encrypted vault plus the in-memory key. The key is kept for `ttlMs`
 * after a prompt (0: for the life of the process); changes to access rules
 * prompt again unless the user just answered a prompt. Operations run one at a
 * time, so concurrent calls share one prompt and never interleave writes.
 */
export class VaultStore {
  private kek: Buffer | null = null;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private promptedAt = 0;
  private queue: Promise<unknown> = Promise.resolve();
  private retired = false;

  constructor(
    readonly paths: Paths,
    private readonly auth: Authenticator,
    private readonly ttlMs: number
  ) {}

  get initialized(): boolean {
    return existsSync(this.paths.key) && existsSync(this.paths.vault);
  }

  get unlocked(): boolean {
    return this.kek !== null;
  }

  /**
   * Creates the platform key and an empty vault. Refuses while a key file
   * exists, so deleting vault.enc alone can't trick setup into replacing it.
   */
  initialize(options: VaultSetupOptions): Promise<void> {
    return this.exclusive(async () => {
      if (existsSync(this.paths.key) && !options.replace)
        throw new Error(`${this.paths.key} already exists. To start over (losing the vault), run: keyhop setup --reset`);
      if (options.autoAuth) await prepareKeyDirectory(this.paths.key);
      const created = await this.auth.create(options);
      const key: KeyFile = {
        version: 1,
        platform: process.platform,
        salt: randomBytes(32).toString('base64'),
        ...created,
      };
      this.remember(deriveKek(await this.auth.derive(key, 'unlock'), Buffer.from(key.salt, 'base64')));
      await writePrivate(this.paths.key, JSON.stringify(key, null, 2) + '\n');
      await this.write(emptyVault());
    });
  }

  read(action: AuthAction = 'unlock'): Promise<VaultData> {
    return this.exclusive(() => this.readUnlocked(action));
  }

  update<T>(action: AuthAction, change: (vault: VaultData) => T): Promise<T> {
    return this.exclusive(async () => {
      const vault = await this.readUnlocked(action);
      const result = change(vault);
      await this.write(vault);
      return result;
    });
  }

  /** Prompts even while unlocked: the user confirms an access request in person. */
  confirm(action: AuthAction): Promise<void> {
    return this.exclusive(async () => {
      if (!this.initialized) throw new Error('No vault yet. Run: keyhop setup');
      const key = await readKeyFile(this.paths.key);
      this.remember(deriveKek(await this.auth.derive(key, action), Buffer.from(key.salt, 'base64')));
      try {
        decryptVault(await readFile(this.paths.vault, 'utf8'), this.kek!);
      } catch (error) {
        this.lock();
        throw error;
      }
    });
  }

  /** A fresh unlock for one approved plan, independent of the normal unlock cache. */
  lease(): Promise<VaultLease> {
    return this.exclusive(async () => {
      if (!this.initialized) throw new Error('No vault yet. Run: keyhop setup');
      const key = await readKeyFile(this.paths.key);
      const kek = deriveKek(await this.auth.derive(key, 'grant'), Buffer.from(key.salt, 'base64'));
      let closed = false;
      return {
        read: async () => {
          const encrypted = await readFile(this.paths.vault, 'utf8');
          if (closed) throw new Error('The session is closed.');
          return decryptVault(encrypted, kek);
        },
        close: () => {
          closed = true;
          kek.fill(0);
        },
      };
    });
  }

  /**
   * Prompts, then hands back a copy of the vault key for a timed unlock
   * (`keyhop unlock`). The caller passes it to the unlock agent and wipes it.
   */
  exportKey(action: AuthAction): Promise<Buffer> {
    return this.exclusive(async () => {
      if (!this.initialized) throw new Error('No vault yet. Run: keyhop setup');
      const key = await readKeyFile(this.paths.key);
      const kek = deriveKek(await this.auth.derive(key, action), Buffer.from(key.salt, 'base64'));
      try {
        decryptVault(await readFile(this.paths.vault, 'utf8'), kek);
      } catch (error) {
        kek.fill(0);
        throw error;
      }
      return kek;
    });
  }

  /**
   * Starts unlocked with the key of an approved timed unlock. It never counts
   * as a recent prompt, so a rule change still asks the user in person.
   */
  adopt(kek: Buffer): Promise<void> {
    return this.exclusive(async () => {
      if (!this.initialized) throw new Error('No vault yet. Run: keyhop setup');
      if (kek.length !== 32) throw new Error('Invalid vault key.');
      decryptVault(await readFile(this.paths.vault, 'utf8'), kek);
      this.remember(Buffer.from(kek));
      this.promptedAt = 0;
    });
  }

  /**
   * Locks for good: no later call may unlock again. The unlock agent retires
   * its store when the timed unlock ends, so a command still finishing there
   * can't bring up a prompt of its own.
   */
  retire(): void {
    this.retired = true;
    this.lock();
  }

  lock(): void {
    this.kek?.fill(0);
    this.kek = null;
    clearTimeout(this.timer);
  }

  private exclusive<T>(work: () => Promise<T>): Promise<T> {
    const guarded = async () => {
      if (this.retired) throw new Error('The timed unlock has ended.');
      return work();
    };
    const run = this.queue.then(guarded, guarded);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async readUnlocked(action: AuthAction): Promise<VaultData> {
    if (!this.initialized) throw new Error('No vault yet. Run: keyhop setup');
    // A rule change needs a fresh prompt, unless the user just answered one.
    const stale = Date.now() - this.promptedAt > RECENT_PROMPT_MS;
    if (!this.kek || (action === 'change' && stale)) {
      const key = await readKeyFile(this.paths.key);
      this.remember(deriveKek(await this.auth.derive(key, action), Buffer.from(key.salt, 'base64')));
    }
    try {
      return decryptVault(await readFile(this.paths.vault, 'utf8'), this.kek!);
    } catch (error) {
      this.lock();
      throw error;
    }
  }

  private async write(vault: VaultData): Promise<void> {
    if (!this.kek) throw new Error('Vault is locked.');
    await writePrivate(this.paths.vault, encryptVault(vault, this.kek));
  }

  private remember(kek: Buffer): void {
    this.lock();
    if (this.retired) {
      kek.fill(0);
      throw new Error('The timed unlock has ended.');
    }
    this.kek = kek;
    this.promptedAt = Date.now();
    if (this.ttlMs > 0) {
      this.timer = setTimeout(() => this.lock(), this.ttlMs);
      this.timer.unref?.();
    }
  }
}
