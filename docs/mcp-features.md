# Mac Studio MCP Feature List

**English** | [简体中文](mcp-features.zh-CN.md)

> Generated: 2026-12-10; updated: 2026-12-12 (renamed to Signet)
> Gateway: `https://mac-studio.example.ts.net/mcp` (Signet 1.0.0, standalone project)
> Workspace: `~/muse` (macOS, Power mode, shell allowed)
> Authentication: Tailscale identity + Ed25519 request signatures (the only method)
> Total tools: 24
> Access: Tailscale tailnet only (Tailscale Funnel was turned off on 2026-12-10 in favor of `tailscale serve`; not reachable from the public internet)
> Running gateway: Signet 1.0.0, supervised by the LaunchAgent `com.azmove.signet`

## 1. Inspecting the workspace

| Tool | What it does |
| --- | --- |
| `workspace_spec` | Returns the workspace root, OS/shell, search engine, tool list and all limits, so the environment is known in one call |
| `files_list` | Lists files and directories in the workspace or a mounted directory (skips git internals, secrets, caches and build directories) |
| `files_glob` | Recursively matches file paths by glob pattern, e.g. `**/*.py` |

## 2. Searching and reading

| Tool | What it does |
| --- | --- |
| `files_search` | Regex search over text files in the workspace (rg, or a Python fallback); prefer the batch version for several queries |
| `files_search_batch` | Runs 1–8 search/glob/outline queries concurrently in one round trip, with a shared budget |
| `files_outline` | Before reading a large file, extracts classes, functions, methods, headings or keys with exact line numbers |
| `files_read` | Reads a text file by line range, or a named symbol (class/function/heading); up to 800 lines per call, lossless and redacted |
| `files_read_batch` | Reads up to 10 file ranges or symbols at once, 2000-line total budget |
| `files_read_image` | Reads an image from the workspace (PNG/JPEG/WebP/GIF, ≤4 MiB) and returns the image and its dimensions, for OCR and visual Q&A |

## 3. Editing files

| Tool | What it does |
| --- | --- |
| `files_patch` | Precise surgical edits to one file, or an atomic batch over up to 20 files, with optional post-edit verification and automatic rollback on failure |
| `files_write` | Creates or overwrites a UTF-8 text file (≤2 MiB; overwriting needs `overwrite=true`) |
| `files_move` | Moves or renames files/directories inside the workspace (confined to the workspace; refuses to overwrite directories or protected files) |
| `files_delete` | Deletes a file, an empty directory or a whole tree (recursive deletes create a checkpoint first) |
| `checkpoints_manage` | Lists, diffs or atomically restores the checkpoints created automatically before changes |

## 4. Running commands and jobs

| Tool | What it does |
| --- | --- |
| `exec_tool` | Runs short allowlisted tools (≤30 s): git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt, shell; use job_submit for anything over 15 s |
| `shell_exec` | Runs a short shell command (≤30 s, Power mode only, sanitized environment, redacted output). Note: the shell is not confined to the workspace; it runs as the local user and can reach the whole home directory and system files |
| `job_submit` | Submits a long allowlisted command asynchronously (≤600 s), with long-polling |
| `job_status` | Live status and redacted output of an async job, with incremental reads |
| `job_list` | Lists recent async background jobs |
| `job_cancel` | Cancels a queued or running async job |
| `proc_manage` | Manages long-running background processes (dev servers, watchers, REPLs), with ready-pattern/port waits and long-polling |
| `local_http_check` | Probes a local HTTP dev server (ports 1024–65535); control ports blocked, redirects disabled, output redacted |

## 5. Memory and collaboration

| Tool | What it does |
| --- | --- |
| `memory_manage` | Manages persistent local memory across sessions (global or `project:<name>`); stores only confirmed rules, decisions or lessons, never secrets |
| `collab_board` | Collaboration board and file leases for multiple clients/agents (read, post, continue, topics, blockers, claim/release leases) |

## Permissions and limits

- File tools (`files_*`, checkpoints, etc.) are confined to `~/muse`; reading paths outside the workspace (such as `/etc/hosts`) is refused, and sensitive paths (.ssh, .aws, .env, key files, etc.) are blocked too.
- **The shell is not confined to the workspace**: `shell_exec`, `exec_tool` and `job_submit` run as the local macOS user (uid 501) and can read/write the whole home directory and system files and reach the LAN; `sudo` still needs the Mac password, so it is not root. An allowlisted node's private key equals the full rights of the local account.
- File reads: up to 800 lines per call and 10 MiB per file; writes up to 2 MiB.
- Sync commands up to 30 s, async jobs up to 600 s, at most 3 concurrent jobs and 20 queued.
- The Mac Studio must be on and Tailscale online to be reachable; Muse and Hark connect through the tailnet.
- The gateway is supervised only by launchd (job `com.azmove.signet` runs ctl directly). Restart with `signet restart` (which uses `launchctl kickstart -k`); do not start another `signet up` or a stray ctl by hand (the single-instance lock refuses a second ctl).
- When restarting the gateway by hand use `--tunnel none`, not `--tunnel funnel` or the default `auto` (when Funnel fails, `auto` may silently fall back to a public Cloudflare tunnel).

## Security notes (2026-12-10 audit)

- Conclusion: no backdoors, hard-coded credentials or data exfiltration found.
- Known issues: `local_http_check` can send state-changing requests to local loopback services; the collab activity log stores command text in plain text.
- Disproven (tested 2026-12-10): the `git commit -c core.editor=<command>` config injection mentioned in the audit does not work. With Apple Git 2.54.0, a `-c` after the subcommand is a subcommand option (reuse message for commit, create branch for switch, copy for branch, compact summary for diff/show), not config; a leading `-c` and `--config-env`/`--exec-path` are already blocked by the gateway, and the `git config` subcommand is not on the allowlist. No patch was applied.
- The audit report is kept in Muse's cloud workspace (not in this repository).
