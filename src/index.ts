#!/usr/bin/env bun
import * as ui from '@clack/prompts';
import { AccessGate, approverFor, clientLabel, platformDialog } from './approve.ts';
import { platformAuthenticator } from './auth.ts';
import { runClient } from './clients.ts';
import { assertName, loadConfig, saveConfig } from './config.ts';
import { runDoctor } from './doctor.ts';
import { paths } from './paths.ts';
import { providerFor } from './providers.ts';
import { resolveExecutable } from './policy.ts';
import { runWithSecrets, workingDirectory, type RunRequest } from './run.ts';
import { changeAllowed, resolveAllowed, summarize, syncVault, type SecretSummary } from './secrets.ts';
import { serve } from './server.ts';
import { runSetup } from './setup.ts';
import { VaultStore } from './store.ts';
import { testDialog, testSeamEnabled } from './testauth.ts';
import { DELIVERIES, type Delivery } from './types.ts';
import { ENDED_NOTICE, listThroughUnlock, runThroughUnlock } from './unlock.ts';
import { runUnlockAgent } from './unlock-agent.ts';
import { runLock, runUnlock } from './unlock-cli.ts';
import { runUpdateCommand } from './update.ts';
import { systemInspector } from './verify.ts';
import { VERSION } from './version.ts';

const HELP = `keyhop ${VERSION} — secrets Claude can use but never read

Usage: keyhop <command>

  setup [--auto-auth] [--vault-only] [--reset]
                                Set up the vault and link password tools.
                                --auto-auth: create a vault with automatic unlock for this account
                                --vault-only: skip the password tool and MCP setup wizard
  sync [--full]                 Pull secrets from linked tools and sync.d scripts
                                (1Password vaults fetch only changed items; --full refetches all)
  list                          Show secret names, sources and allowed commands (no values)
  add NAME REF [--allow a,b] [--description text]
                                Link one secret, e.g. keyhop add GH_TOKEN op://Dev/GitHub/token --allow gh
  remove NAME                   Unlink a secret and delete it from the vault
  allow NAME COMMAND... [--as env,stdin,file,arg]
                                Let COMMAND (gh, /usr/local/bin/aws …) receive NAME, by default as an
                                environment variable. arg puts the value in its command line, where
                                the process list shows it
  deny NAME COMMAND...          Take that back
  run [--bypass] [--secrets A,B] [--stdin NAME] [--reason TEXT] [--timeout S] -- COMMAND ARGS...
                                Run COMMAND with secrets (as environment variables, on stdin, or
                                {{file:NAME}} in an argument). Commands not yet allowed ask first.
                                --bypass: a shell or interpreter (python3, node …) for this one run,
                                after a warning dialog and the configured unlock; never remembered. The dialog
                                shows the script it will run. --reason: why, shown in the dialog
  client add NAME --runtime PATH --entry PATH --root DIR [--prefix PREFIX_]
                                Pin a suite client (vpnhop, hopsql …) so it may read and write
                                secrets starting with its prefix (dialog + configured unlock)
  client list [--json]          Show suite clients
  client remove NAME            Unpin a suite client (its secrets stay)
  client get | put              For suite clients: JSON on stdin, JSON on stdout
  unlock [30m|6h|12h|DURATION] [--all] [--name LABEL] [--sudo]
                                Keep the vault unlocked for a while, after a dialog and Touch ID /
                                Windows Hello. Prints a token for one agent to use as KEYHOP_TOKEN.
                                --all: no token; every keyhop command and MCP server running as you
                                --sudo: your sudo password instead of Touch ID (macOS; switch it on
                                once with keyhop unlock --enable-sudo, off with --disable-sudo)
  unlock --status [--json]      Show timed unlocks and when they end
  lock [ID]                     End every timed unlock now, or one
  doctor [--json]               Check authentication, vault, tools, scripts and Claude Code
  update [--check] [--ref R]    Install the latest version from GitHub
  serve                         Run the MCP server (stdio); Claude Code starts this

References: op://… (1Password), bw://… (Bitwarden), lastpass://…, pass://…, keychain://… (macOS)
Sync scripts: put them in the sync.d folder (see keyhop doctor); they run in number order.`;

function store(): VaultStore {
  // CLI processes are short-lived; keep the key for the whole command.
  return new VaultStore(paths(), platformAuthenticator(), 0);
}

/** All of stdin, up to 64 MiB. */
async function readStdin(max = 64 * 1024 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > max) throw new Error('stdin is too large.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function option(args: string[], name: string): string | undefined {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  const value = args[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`${name} needs a value.`);
  args.splice(index, 2);
  return value;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  switch (command) {
    case undefined:
    case 'help':
    case '--help':
    case '-h':
      console.log(HELP);
      return 0;
    case '--version':
    case '-v':
      console.log(VERSION);
      return 0;
    case 'serve':
      await serve();
      return -1;
    case 'setup':
      return runSetup(store(), args);
    case 'unlock':
      return runUnlock(args);
    case 'lock':
      return runLock(args);
    case 'unlock-agent':
      // Started by keyhop unlock, which reads this one line; nothing else is ever printed.
      try {
        return await runUnlockAgent();
      } catch (error) {
        process.stdout.write(`error: ${(error as Error).message}\n`);
        return 1;
      }
    case 'doctor':
      return runDoctor(paths(), args);
    case 'update':
      return runUpdateCommand(args);
    case 'client':
      return runClient(
        args,
        {
          store: store(),
          dialog: testSeamEnabled() ? testDialog() : platformDialog(),
          inspector: systemInspector(),
          // The launcher execs its runtime, so the parent is the calling client.
          ppid: process.ppid,
          platform: process.platform,
        },
        {
          stdin: readStdin,
          stdout: (text) => process.stdout.write(text),
          stderr: (text) => process.stderr.write(text),
        }
      );
    case 'sync': {
      // A spinner only on a terminal; piped output stays plain.
      const spinner = process.stdout.isTTY ? ui.spinner() : null;
      spinner?.start('Syncing (your password tools may ask you to approve)');
      let result;
      try {
        result = await syncVault(store(), spinner ? (message) => spinner.message(message) : undefined, {
          full: args.includes('--full'),
        });
      } catch (error) {
        spinner?.error('Sync failed');
        throw error;
      }
      spinner?.stop('Synced');
      for (const step of result.steps) {
        console.log(`  ${step.step}: ${step.count}`);
        for (const warning of step.warnings ?? []) console.log(`    ! ${warning}`);
      }
      console.log(`Synced ${result.total} secret(s).${result.removed.length ? ` Removed: ${result.removed.join(', ')}` : ''}`);
      if (result.rulesCleared.length)
        console.log(`Their source changed, so these lost their allowed commands: ${result.rulesCleared.join(', ')}. Re-allow with keyhop allow.`);
      return 0;
    }
    case 'list': {
      const unlocked = await listThroughUnlock<{ syncedAt: string | null; secrets: SecretSummary[] }>(paths());
      if (!unlocked.used && unlocked.ended === 'env') console.error(ENDED_NOTICE);
      const { syncedAt, secrets } = unlocked.used ? unlocked.result : await summarize(store());
      console.log(`Last sync: ${syncedAt ?? 'never'}`);
      for (const s of secrets)
        console.log(
          `  ${s.name}  (${s.source})  ` +
            (s.allowedCommands.length
              ? s.allowedCommands.map((c) => `${c.path} [${c.as.join(', ')}]`).join(', ')
              : 'no commands allowed')
        );
      return 0;
    }
    case 'add': {
      const allow = option(args, '--allow');
      const description = option(args, '--description');
      const [name, ref] = args;
      if (!name || !ref || args.length > 2) throw new Error('Usage: keyhop add NAME REF [--allow a,b] [--description text]');
      assertName(name);
      providerFor(ref);
      const allowed = allow ? resolveAllowed(allow.split(',')) : [];
      const p = paths();
      const config = await loadConfig(p);
      config.secrets = { ...config.secrets, [name]: { ref, ...(description ? { description } : {}) } };
      await saveConfig(p, config);
      if (allowed.length) await changeAllowed(store(), { [name]: { add: allowed, bindTo: ref } });
      console.log(`Linked ${name}. Run keyhop sync to pull it.`);
      return 0;
    }
    case 'remove': {
      const [name] = args;
      if (!name || args.length > 1) throw new Error('Usage: keyhop remove NAME');
      const s = store();
      await changeAllowed(s, { [name]: { drop: true } });
      const config = await loadConfig(s.paths);
      if (config.secrets?.[name]) {
        delete config.secrets[name];
        await saveConfig(s.paths, config);
      }
      console.log(`Removed ${name}. A sync.d script that still prints it will add it back on the next sync.`);
      return 0;
    }
    case 'allow':
    case 'deny': {
      const as = command === 'allow' ? option(args, '--as') : undefined;
      const [name, ...commands] = args;
      if (!name || !commands.length) throw new Error(`Usage: keyhop ${command} NAME COMMAND...${command === 'allow' ? ' [--as env,stdin,file,arg]' : ''}`);
      const modes = (as ?? 'env').split(',').map((m) => m.trim());
      const unknown = modes.filter((m) => !DELIVERIES.includes(m as Delivery));
      if (unknown.length) throw new Error(`Unknown --as ${unknown.join(', ')}: use ${DELIVERIES.join(', ')}.`);
      const resolved = command === 'allow' ? resolveAllowed(commands) : commands.map((c) => (Bun.which(c) ?? c));
      const result = await changeAllowed(store(), {
        [name]: command === 'allow' ? { add: resolved, as: modes as Delivery[] } : { remove: resolved },
      });
      console.log(`${name} may be used with: ${result[name]!.join(', ') || 'nothing'}`);
      if (modes.includes('arg')) console.log('As an argument, the value shows in the process list while the program runs.');
      return 0;
    }
    case 'run': {
      const split = args.indexOf('--');
      if (split === -1) throw new Error('Usage: keyhop run [--bypass] [--secrets A,B] [--stdin NAME] [--reason TEXT] [--timeout S] -- COMMAND ARGS...');
      const flags = args.slice(0, split);
      const [program, ...programArgs] = args.slice(split + 1);
      const bypass = flags.includes('--bypass');
      if (bypass) flags.splice(flags.indexOf('--bypass'), 1);
      const secrets = option(flags, '--secrets');
      const stdin = option(flags, '--stdin');
      const timeout = option(flags, '--timeout');
      const reason = option(flags, '--reason');
      if (!program || flags.length) throw new Error(`Usage: keyhop run [--bypass] [--secrets A,B] [--stdin NAME] [--reason TEXT] [--timeout S] -- COMMAND ARGS...${flags.length ? ` (unknown: ${flags.join(' ')})` : ''}`);
      if (timeout && !/^\d+$/.test(timeout)) throw new Error('--timeout needs a number of seconds.');
      const request: RunRequest = {
        command: program,
        args: programArgs,
        secrets: secrets ? secrets.split(',').map((name) => name.trim()) : [],
        stdin,
        timeoutSeconds: timeout ? Number(timeout) : undefined,
        bypassGuard: bypass,
        reason,
      };
      // With a timed unlock, the unlock agent runs it: same allowlist and dialogs, no unlock prompt.
      const unlocked = await runThroughUnlock(paths(), { ...request, command: resolveExecutable(program), cwd: workingDirectory() });
      if (!unlocked.used && unlocked.ended === 'env') console.error(ENDED_NOTICE);
      const dialog = unlocked.used ? null : testSeamEnabled() ? testDialog() : platformDialog();
      const gate = dialog ? new AccessGate(approverFor(dialog)) : undefined;
      const result = unlocked.used
        ? unlocked.result
        : await runWithSecrets(store(), request, { gate, client: clientLabel(undefined) });
      // Redacted like run_with_secrets, since Claude may be the one reading this terminal.
      process.stdout.write(result.stdout);
      process.stderr.write(result.stderr);
      if (result.truncated) console.error('keyhop: output was truncated.');
      if (result.timedOut) console.error('keyhop: the command timed out.');
      return result.exitCode ?? 1;
    }
    default:
      throw new Error(`Unknown command: ${command}. Run keyhop help.`);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exit(code);
  },
  (error: Error) => {
    console.error(`keyhop: ${error.message}`);
    process.exit(1);
  }
);
