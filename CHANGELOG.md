# Changelog

## 0.11.1

- Installs, update checks and links point at the repository's new home, `orimovo/keyhop`. Nothing changes in how keyhop works.

## 0.11.0

- Timed unlocks: `keyhop unlock 30m`, `6h`, `12h` or any length up to 24 hours (`45m`, `1h30m`) keeps the vault unlocked without Touch ID / Windows Hello on every command. A dialog says what the unlock allows and when it ends, with a picker to change the length, then Touch ID or Windows Hello starts it.
- `keyhop unlock 6h` prints a token for one agent (`KEYHOP_TOKEN`, used by `keyhop run`, `keyhop list` and `keyhop serve`). `keyhop unlock 12h --all` unlocks for every keyhop command and MCP server running as you, with no token.
- The vault key stays in the memory of a background unlock agent and is never given to the caller. A token can list names and run allowed programs; anything not allowed yet, bypasses and rule changes still ask.
- `keyhop unlock --status` shows what is running, and `keyhop lock [ID]` ends it. The MCP `lock_vault` tool also ends the timed unlock it was using.
- macOS, opt-in: `keyhop unlock --enable-sudo` stores a root-only copy of the vault key, so `keyhop unlock 12h --sudo` starts an unlock with your sudo password instead of Touch ID. `--disable-sudo` deletes it.
- Touch ID / Windows Hello helpers gain `session` and `sudo` prompts and a picker in the `ask` dialog. The helper is rebuilt by the installer and `keyhop update`.

## 0.10.1

- A 1Password item that `op` can't read no longer stops `keyhop sync`. The item is skipped with a warning that names it, keeps the secrets the last sync read from it, and is tried again next sync. One example is an SSH Key item without its private key field.
- 1Password errors only suggest unlocking the desktop app and enabling CLI integration when the error is about sign-in or unlock.

## 0.10.0

- Approve a plan once to run up to eight secret-backed commands or VPNHop requests in order. Biometric vaults prompt once for the plan. Sessions expire after ten minutes.
- On Linux, macOS, or Windows, opt into automatic unlock with `keyhop setup --auto-auth`. For headless provisioning, add `--vault-only` and use `keyhop allow NAME COMMAND` to authorize individual credentials.
- The Linux installer supports automatic vaults without a biometric helper. Existing biometric vaults keep their configured unlock method.
- Retry transient 1Password desktop connection timeouts during sync.

## 0.9.0

- The access dialog says who is asking and why: "Claude Code would like to run a script. It will have access to your secrets.", plus the caller's own reason (new `reason` on `run_with_secrets`, `--reason` on `keyhop run`), quoted and made inert.
- **Secrets requested** section: the names (never values) and how each is handed over.
- **View script** section (one-time bypass): the code the shell or interpreter will run, syntax highlighted with line numbers, from inline code (`-c`, `-e`, `-Command` …) or the script file. A script file is read once and a read-only copy of exactly those bytes is what runs, so changing the file after approval changes nothing. Invisible and bidi characters are flagged, and when keyhop can't tell which code runs it says so.
- New native dialogs: `keyhop-auth ask` on macOS (AppKit) and `keyhop-hello ask --prompt` on Windows. Deny stays the default, Allow is enabled after a second, and an unanswered dialog denies after 3 minutes. Older helpers fall back to the plain dialog.

## 0.8.0

- One-time bypass for scripts: shells and interpreters (`python3`, `node`, `bash` …) can be given secrets for a single run, after a ⚠️ one-time bypass dialog (Deny / Allow only) and Touch ID / Windows Hello. Nothing is remembered. From the terminal: `keyhop run --bypass --secrets NAME -- python3 script.py`; from Claude: `run_with_secrets` with `bypassGuard: true`.
- New `keyhop run [--bypass] [--secrets A,B] [--stdin NAME] [--timeout S] -- COMMAND …`, which uses the same allowlist, dialog and redaction as `run_with_secrets`.
- A bypass never puts a secret in an argument, and keyhop's own runtime and Windows script files stay refused. `keyhop allow NAME python3` now points at the bypass.
- Touch ID / Windows Hello helpers gain a `bypass` prompt; the Windows dialog can show just Deny / Allow (`keyhop-hello ask --once`).

## 0.7.0

- Suite clients: `keyhop client add|list|remove` pins an app (vpnhop, hopsql …) by its runtime binary (real path + SHA-256), entry file and a hash of its whole install tree, after a dialog and Touch ID. Pins live in the encrypted vault.
- `keyhop client get` / `put` (JSON on stdin and stdout): a pinned client reads or writes secrets starting with its prefix (`VPNHOP_` …) after Touch ID. Other names need a per-client grant (dialog + Touch ID; "Always allow" is bound to the secret's source). Exit codes: 0 ok, 1 error, 2 cancelled, 3 not a verified client, 4 denied, 5 unknown name.
- keyhop verifies its parent process before any prompt: the pinned runtime, argv exactly `<runtime> <entry> …` (read from the kernel, not `ps` text), no `NODE_*`/`BUN_*` variables beyond a short harmless list and no `DYLD_*`/`LD_*`, a working folder inside the client's root, no home `bunfig.toml` for Bun runtimes, and an unchanged tree. macOS and Linux; Windows exits 3.
- `keyhop sync` keeps entries written by clients (source `client:*`).
- Tests: an end-to-end seam (`NODE_ENV=test KEYHOP_TEST_AUTH=1` plus a non-default `KEYHOP_HOME`) that only opens vaults it created itself.

## 0.6.1

- Windows: `keyhop-hello.exe` no longer flashes a console window during Windows Hello prompts or the access dialog.
- Windows: `keyhop-hello selftest` checks the WinRT plumbing without a prompt; CI and releases run it and fail if any `.cmd`, `.bat`, `.ps1` or `.vbs` ships.
- Release notes now come from this changelog.
- The starter sync scripts are built into keyhop, so the Windows release ships no loose `.ps1`/`.sh` files.

## 0.6.0

- `run_with_secrets` can hand a secret over on stdin (`stdin: NAME`), as a file path (`{{file:NAME}}`, a pipe readable once and only by that program, never on disk), or inside an argument (`{{arg:NAME}}`).
- Grants are per way: `keyhop allow NAME gh --as env,stdin,file,arg`. Existing grants are environment only. The access dialog can grant env, stdin and file; `arg` only from the terminal.
- `list_secrets` / `keyhop list` show how each program may receive each secret.

## 0.5.0

- Faster syncs: whole 1Password vaults fetch only items that are new or changed since the last sync (by item version). The cache is kept inside the encrypted vault. `keyhop sync --full` refetches everything.
- ⚠️ With whole vaults linked, sync asks for Touch ID / Windows Hello before talking to 1Password (to read the cache), still once per sync.

## 0.4.0

- Windows now installs from GitHub Releases: a compiled `keyhop.exe` and a C# `keyhop-hello.exe` for Windows Hello and the access dialog. Antivirus flagged the old `.cmd` launcher and PowerShell helpers; no PowerShell runs after install. `keyhop update` downloads and verifies the release itself.
- Security: keyhop never loads `bunfig.toml` or `.env` from the folder it is started in (macOS launcher starts in its own folder; Windows exe built without autoload). keyhop's own runtime can't be allowed for secrets, and `BUN_*` names are reserved.
- Upgrading from 0.3.x on Windows re-points the Claude Code registration from `keyhop.cmd` to `keyhop.exe`.

## 0.3.2

- Fix (Windows): creating the vault failed with `Cannot convert … to type "Windows.Storage.Streams.IBuffer"`. The buffer conversions are now tested on Windows CI.

## 0.3.1

- Fix (Windows): creating the vault failed with `Cannot find an overload for "ToArray"`.
- Setup offers to replace a Windows Hello key left by a setup that didn't finish.

## 0.3.0

- Access requests: when Claude runs a program a secret isn't allowed for, keyhop asks you (Deny / Allow once / Always allow), confirmed with Touch ID / Windows Hello. Off with `"askForAccess": false`.
- Windows: system programs (PowerShell, cmd, taskkill) run by full path, so a copy planted in the working folder is never used.

## 0.2.2

- `keyhop sync` and setup show a spinner with each step and a progress bar per 1Password vault.

## 0.2.1

- Fix: whole-vault sync failed with `"-" isn't an item`; items are now fetched one by one (six at a time).
- `keyhop update` and `doctor` check main's latest commit, so a cached `package.json` can't hide a release.

## 0.2.0

- Sync whole 1Password vaults: every item becomes `ITEM_FIELD` secrets, and new items arrive on each sync. `keyhop setup` offers it first.
- Fix: the installer's setup wizard crashed under `curl | bash` (`EINVAL … kqueue`).

## 0.1.0

- First release: Touch ID / Windows Hello vault, 1Password, Bitwarden, LastPass, pass and Keychain sync, ordered `sync.d` scripts, setup wizard, doctor and update commands.
