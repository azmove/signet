# Agent Setup Contract (`Signet`)

If a user asked you (Antigravity, Claude Code, Codex, Cursor, or another coding agent) to install or configure `Signet` on their machine, follow these rules strictly.

## 1. STOP and Ask Which Folder & Profile FIRST (Mandatory)

Before initializing or launching Signet, **always ask the user**:
1. **Which local code folder (`--workspace`) to expose**. Never guess the folder, and never point `--workspace` at `Signet` itself, a filesystem root (`/` or `C:\`), the user's home directory (`~`), or `Desktop`.
2. **Which security profile they want**:

| Profile | CLI Flag / Env | Scope & Capabilities |
| :--- | :--- | :--- |
| **`power`** *(default since v0.6.0)* | *(default)* / `SIGNET_SECURITY_PROFILE=power` | Full workspace file operations, 10 allowlisted dev tools, workspace-jailed `shell_exec`, persistent background processes (`proc_manage`), guarded `git push` (protected branches, force-push, `--mirror`, and remote branch deletion blocked), automatic pre-mutation file checkpoints (`checkpoints_manage`), root `AGENTS.md` editable (22 native MCP tools). |
| **`standard`** | `--standard` / `SIGNET_ALLOW_SHELL=0` | Workspace file edits and 10 allowlisted dev tools (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`), no arbitrary shell, `git push` disabled, root governance files write-protected (20 native MCP tools, incl. `checkpoints_manage`). |
| **`readonly`** | `--read-only` / `SIGNET_READ_ONLY=1` | Read, list, glob, search, batch search, outline, image read, `workspace_spec`, read-only `git`, and loopback `GET` probes only; zero file writes and zero shell (13 native MCP tools). |

Present the two folder choices concisely:
- **Single project folder (strictest isolation)**: e.g. `D:\Projects\my-app` or `~/code/my-app`; the gateway only accesses this one repository (`wt.py` places worktrees under `.worktrees/`).
- **Multi-project parent folder (manage several repos at once)**: e.g. `D:\Projects` or `~/code`; one gateway covers every project subfolder inside it.

### Opt-In Capabilities (All Default OFF)

State clearly to the user that the following capabilities are **disabled by default** and are never turned on without their explicit consent:
- **Local Desktop Handoff** (`SIGNET_ALLOW_DESKTOP_HANDOFF=0`): opt-in `desktop_handoff` tool for opening safe `http(s)` URLs or non-executable workspace files, rate-limited notifications, and clipboard writes.
- **Clipboard Read** (`SIGNET_ALLOW_CLIPBOARD_READ=0`): separate opt-in second flag required for secret-redacted clipboard reads (16 KiB cap).
- **Broad / Whole-Drive Roots** (`SIGNET_ALLOW_BROAD_ROOTS=0` / `allow_broad_roots`): opt-in whole-drive or home-directory selection in `/ui` (control dir, secret globs, and OS core folders remain silently isolated).
- **Local MCP Hub (`stdio` bridging)**: opt-in only via local `/ui` discovery/import or 1-click presets (`chrome-devtools`, `playwright`, `context7`, `memory`, `sequential-thinking`); Signet never bridges local browser or desktop MCP servers on its own.

## 2. Source Install, Launch & Verify Sequence

Once the user gives you `<USER_WORKSPACE>` and confirms their desired profile (`power`, `--standard`, or `--read-only`):

1. **Install from this Signet checkout** (do not install an unrelated `signet` package from PyPI) (`ripgrep`/`rg` and `git` are optional; text search automatically falls back to built-in pure Python when `rg` is absent, so do not block setup asking for `rg`):
   ```bash
   cd /path/to/signet
   uv tool install --force --reinstall .
   signet up --workspace "<USER_WORKSPACE>"              # Power mode (default)
   signet up --workspace "<USER_WORKSPACE>" --standard   # Standard mode (no raw shell)
   signet up --workspace "<USER_WORKSPACE>" --read-only  # Read-only audit mode
   ```
   - `--tunnel auto` (default) prefers permanent Tailscale Funnel (`*.ts.net`) and falls back to zero-account Cloudflare Quick Tunnel (`cloudflared`, temporary `*.trycloudflare.com`). Use `--tunnel none` for local-only testing.
   - If Tailscale prints a one-click Funnel activation URL on first run, hand that URL to the user to click once.
2. **Run built-in diagnostics**:
   ```bash
   signet doctor
   signet doctor --live   # also probes configured permanent HTTPS endpoint
   ```
3. **Allowlist each client node** (signing is the only authentication): on the client machine generate an Ed25519 keypair with `python3 scripts/signet-sign.py keygen <keyfile>`, then add its public key, node name, and node_id to the allowlist in `/ui` (Identity section) or `~/.signet/allowlist.json`. A plain HTTPS client without a node key cannot authenticate.
4. **Optional background OS service** (Windows Task Scheduler, Linux `systemd --user`, macOS `launchd`; requires the persistent source install above, not an ephemeral `uvx` cache):
   ```bash
   signet service install
   signet service status
   ```

### Source-Checkout Path (Contributors & Custom Templates)

If working from a cloned repository and the user needs the full test suite or the plain-REST Gemini Scheduled Task skill file (`~/.signet/generated/local-architect-skill.md`):
```bash
pip install -r requirements.txt
python init.py --non-interactive --workspace "<USER_WORKSPACE>"
python -m pytest tests/ -q
```

## 3. Secret Hygiene (Hard Line)

- **NEVER** read, print, or echo node private keys or other secrets from `~/.signet/` into chat logs.
- Give the user their **Custom MCP URL** (`<PUBLIC_HTTPS_URL>/mcp`) and local console URL (`http://127.0.0.1:8787/ui`).
- There is no bearer token or pairing code: clients authenticate by signing each request with their node private key (`X-Signet-Node` / `X-Signet-Timestamp` / `X-Signet-Signature`). Web clients that cannot hold a node key cannot connect.
- If a node private key is ever exposed, instruct the user to remove that node from the allowlist in `/ui`, remove the device from the tailnet, and re-key.

## 4. Switching Workspace or Security Profile Later

- **Live hot-reload (no restart)**: open `http://127.0.0.1:8787/ui` to switch workspace folders, `@mount` directories, or security profiles (`power` / `standard` / `readonly`) immediately.
- **CLI**: re-run `signet up --workspace "<NEW_WORKSPACE>"` (preserves the allowlist and custom port).
