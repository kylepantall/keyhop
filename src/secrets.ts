import { assertName, loadConfig } from './config.ts';
import { assertAllowable, GuardedProgramError, pinExecutable, resolveExecutable } from './policy.ts';
import type { VaultStore } from './store.ts';
import { collectSecrets, planSteps } from './sync.ts';
import {
  allowedModes,
  type AllowedExecutable,
  type Delivery,
  type Progress,
  type SyncCacheState,
  type SyncResult,
  type VaultData,
} from './types.ts';

/** Entries a suite client wrote with keyhop client put (source `client:<name>`). */
export function isClientSource(source: string): boolean {
  return source.startsWith('client:');
}

export function syncedSecrets(vault: VaultData): Record<string, string> {
  return Object.fromEntries(Object.entries(vault.secrets).map(([name, entry]) => [name, entry.value]));
}

/**
 * Runs every sync step, then replaces the vault's secrets with the result,
 * keeping entries suite clients wrote (source `client:*`).
 * Access rules survive a name disappearing, but are cleared when a name comes
 * back from a different origin (another ref, or an edited script).
 */
export async function syncVault(
  store: VaultStore,
  onProgress?: Progress,
  options: { full?: boolean } = {}
): Promise<SyncResult> {
  const config = await loadConfig(store.paths);
  const timeoutMs = Math.min(Math.max(Number(config.stepTimeoutSeconds) || 120, 1), 3600) * 1000;
  // Whole 1Password vaults sync incrementally from the cache in the vault, so
  // unlock first to read it (the save at the end reuses this unlock).
  const incremental = !!config.onePassword?.vaults?.length && !options.full;
  const cache: SyncCacheState = { previous: incremental ? ((await store.read()).cache ?? {}) : {}, next: {} };
  const steps = await planSteps(config, store.paths.syncDir, timeoutMs, onProgress, cache);
  const collected = await collectSecrets(steps, onProgress);
  const now = new Date().toISOString();
  onProgress?.(`Saving ${Object.keys(collected.values).length} secret(s) to the vault`);
  const spoofing = Object.values(collected.values).find((entry) => isClientSource(entry.source));
  if (spoofing) throw new Error(`Sync step ${spoofing.source} has a name reserved for suite clients; rename it.`);
  return store.update('unlock', (vault) => {
    // A 1Password item op couldn't read this time keeps the secrets the vault
    // already has from it (matched by origin), unless a step produced that name.
    for (const [name, entry] of Object.entries(vault.secrets)) {
      if (collected.values[name] || isClientSource(entry.source)) continue;
      const keep = collected.keepOrigins.find(({ prefix }) => entry.origin.startsWith(prefix));
      if (keep) collected.values[name] = { value: entry.value, origin: entry.origin, source: entry.source };
    }
    // Suite clients write their own entries (keyhop client put); sync never replaces or removes them.
    const clientOwned = Object.entries(vault.secrets).filter(([, entry]) => isClientSource(entry.source));
    const owned = new Set(clientOwned.map(([name]) => name));
    const removed = Object.keys(vault.secrets).filter((name) => !collected.values[name] && !owned.has(name));
    const rulesCleared: string[] = [];
    for (const [name, { origin }] of Object.entries(collected.values)) {
      if (owned.has(name)) continue;
      const policy = vault.policy[name];
      if (policy?.allow.length && policy.boundTo !== origin) {
        vault.policy[name] = { allow: [] };
        rulesCleared.push(name);
      }
    }
    vault.secrets = Object.fromEntries([
      ...Object.entries(collected.values)
        .filter(([name]) => !owned.has(name))
        .map(([name, { value, source, origin }]) => {
          const previous = vault.secrets[name];
          const unchanged = previous?.value === value && previous.origin === origin;
          return [name, { value, source, origin, updatedAt: unchanged ? previous.updatedAt : now }] as const;
        }),
      ...clientOwned,
    ]);
    vault.syncedAt = now;
    vault.cache = cache.next;
    return { steps: collected.steps, total: Object.keys(vault.secrets).length, removed, rulesCleared };
  });
}

/** Resolves command names to absolute paths, refusing shells and interpreters. */
export function resolveAllowed(commands: string[]): string[] {
  return commands.map((command) => {
    const path = resolveExecutable(command);
    try {
      assertAllowable(path);
    } catch (error) {
      if (error instanceof GuardedProgramError)
        throw new Error(
          `${error.message} It can never be allowed permanently. To run one command with secrets anyway, ` +
            `approve a one-time bypass: keyhop run --bypass --secrets NAME -- ${command} …`
        );
      throw error;
    }
    return path;
  });
}

export interface AllowChange {
  /** Absolute paths to pin and allow, or entries already pinned (when the user approved that exact file). */
  add?: (string | AllowedExecutable)[];
  /** Paths (as allowed, or their real paths) to take away. */
  remove?: string[];
  /** Origin to bind the rules to when the secret is not synced yet (its ref). */
  bindTo?: string;
  /** Delete the secret and its rules. */
  drop?: boolean;
  /** Ways the added programs may receive it (default env); merged with what they already had. */
  as?: Delivery[];
}

/** Adds or removes executables a secret may be injected into. Always prompts. */
export async function changeAllowed(
  store: VaultStore,
  changes: Record<string, AllowChange>
): Promise<Record<string, string[]>> {
  const pinned = new Map<string, AllowedExecutable>();
  for (const [name, change] of Object.entries(changes)) {
    assertName(name);
    for (const entry of change.add ?? []) {
      if (typeof entry !== 'string') pinned.set(entry.path, entry);
      else if (!pinned.has(entry)) pinned.set(entry, await pinExecutable(entry));
    }
  }
  return store.update('change', (vault) => {
    const result: Record<string, string[]> = {};
    for (const [name, change] of Object.entries(changes)) {
      if (change.drop) {
        delete vault.policy[name];
        delete vault.secrets[name];
        continue;
      }
      const origin = change.bindTo ?? vault.secrets[name]?.origin;
      if (change.add?.length && !origin)
        throw new Error(`${name} has not been synced yet. Link it with keyhop add, or run keyhop sync first.`);
      const current = vault.policy[name];
      // Rules granted for another origin don't carry over.
      const kept = current && current.boundTo === origin ? current.allow : [];
      const removing = new Set(change.remove ?? []);
      const adding = (change.add ?? []).map((entry) => {
        const pin = pinned.get(typeof entry === 'string' ? entry : entry.path)!;
        const before = kept.find((e) => e.path === pin.path && e.sha256 === pin.sha256);
        const modes = new Set<Delivery>([...(before ? allowedModes(before) : []), ...(change.as?.length ? change.as : ['env' as const])]);
        return { ...pin, modes: [...modes].sort() };
      });
      const allow = kept.filter(
        (e) => !removing.has(e.path) && !removing.has(e.realPath) && !adding.some((a) => a.path === e.path)
      );
      allow.push(...adding);
      allow.sort((a, b) => a.path.localeCompare(b.path));
      vault.policy[name] = { allow, boundTo: origin };
      result[name] = allow.map((e) => e.path);
    }
    return result;
  });
}

export interface SecretSummary {
  name: string;
  source: string;
  updatedAt: string;
  /** Programs that may receive it, and how (env, stdin, file, arg). */
  allowedCommands: { path: string; as: Delivery[] }[];
  description?: string;
}

/** Everything about the secrets except their values. */
export async function summarize(store: VaultStore): Promise<{ syncedAt: string | null; secrets: SecretSummary[] }> {
  const [vault, config] = await Promise.all([store.read(), loadConfig(store.paths)]);
  return {
    syncedAt: vault.syncedAt,
    secrets: Object.entries(vault.secrets)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, entry]) => {
        const policy = vault.policy[name];
        const bound = policy?.boundTo === entry.origin ? policy : undefined;
        return {
          name,
          source: entry.source,
          updatedAt: entry.updatedAt,
          allowedCommands: bound?.allow.map((e) => ({ path: e.path, as: allowedModes(e) })) ?? [],
          description: config.secrets?.[name]?.description,
        };
      }),
  };
}
