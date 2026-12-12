# Connecting Muse to a Local Mac Directory

**English** | [简体中文](connect-muse.zh-CN.md)

## How it connects

Muse (in the cloud) reaches the remote MCP of the local Signet gateway over the Tailscale tailnet, and through it a chosen directory on the Mac. Since 2026-12-10 Tailscale Funnel is off and `tailscale serve` is used instead: only devices on the same tailnet can reach the gateway; it is not reachable from the public internet.

Since 2026-12-12 the gateway is the standalone Signet 1.0.0 (its own repository, name and version; it does not depend on upstream at runtime). Authentication is **Tailscale identity + Ed25519 request signatures**, and this is the only authentication method. The gateway uses `tailscale whois` to map the caller's IP to a node, the node must be on the allowlist, and every request must carry a signature made with that node's private key. There is no long-lived token and nothing to refresh.

- Local directory: `~/muse`
- MCP URL: `https://mac-studio.example.ts.net/mcp` (unchanged)
- Local admin console: <http://127.0.0.1:8787/ui>
- Current permission level: Power (read/write files and run commands).
- Startup: starts at login, and launchd is the only supervisor (LaunchAgent `com.azmove.signet` runs `signet supervise --home ~/.signet`, which execs `ctl.py run`; the gateway is restarted automatically if it exits). After changing code, restart manually with `signet restart` (see below).
- Running gateway: Signet 1.0.0, installed from the repository root with `uv tool install --force --reinstall .`. Standalone project, no upstream dependency (credits in the [README](../README.md#acknowledgements), license in LICENSE).
- Allowlist: `~/.signet/allowlist.json`, currently two nodes: the Muse VM and the Hark sandbox (for Hark see [connect-hark.md](connect-hark.md)). Changes are reloaded automatically, no restart needed.

Signet provides a CLI and a local web console; no separate Mac GUI app is needed.

## Installation and first connection

Requires Python 3.11+, `uv`, and a logged-in Tailscale. Signet is already installed on this Mac; to reinstall:

```bash
cd ~/muse/signet
uv tool install --force --reinstall .
```

Startup is handled by the LaunchAgent (it runs ctl directly, no supervisor script), so there is nothing to run by hand. To restart manually (tailnet-only mode, no Funnel):

```bash
signet restart
```

When the gateway is managed by launchd, `signet restart` uses `launchctl kickstart -k` and `signet stop` uses `launchctl bootout`, so no stray ctl is left behind; ctl also holds a single-instance flock as a backstop. The `tailscale serve` configuration survives restarts, and ctl re-applies it idempotently at startup when `SIGNET_TAILSCALE_SERVE=1`. Do not use `--tunnel funnel`, and do not use the default `auto` either (when Funnel fails, `auto` may silently fall back to a public Cloudflare tunnel).

First connection from a new machine: generate an Ed25519 key pair on that machine (keep the private key there, mode 0600) and register the public key in the Mac's allowlist:

```bash
python3 scripts/signet-sign.py keygen <private key file>   # prints the public key
```

Add the public key, together with the node name and node_id, to `~/.signet/allowlist.json`. The client sends three headers with every request, `X-Signet-Node` / `X-Signet-Timestamp` / `X-Signet-Signature`, and the signature covers `method + path + timestamp + SHA-256 of the body`.

Then ask Muse to list the files in the workspace to confirm that the connection and permissions work.

## Starting again after a shutdown

After the Mac boots and Tailscale is connected, the LaunchAgent starts the gateway automatically (it runs ctl at login; ctl waits for Tailscale and then idempotently confirms the tailnet publish). Nothing to do by hand. If the gateway did not come up, first check that Tailscale is logged in, then double-click `启动网关.command` or run `scripts/start.sh`. To stop the gateway use `scripts/stop.sh` or `signet stop` (boots out the launchd job so it is not restarted).

The Mac must stay powered on and online. If the `tailscale serve` configuration is lost, run `tailscale serve --bg --https=443 http://127.0.0.1:8787` again.

## Checks and troubleshooting

```bash
signet status
signet doctor --live
tailscale status
tailscale serve status
launchctl list com.azmove.signet
```

- `tailscale serve status` should show `https://mac-studio.example.ts.net (tailnet only)`. If it shows Funnel on, the public entry is still open; turn it off with `tailscale funnel off`.
- The local health URL is <http://127.0.0.1:8787/health>. Healthy locally does not guarantee it is reachable over the tailnet.
- A bad signature or a node not on the allowlist gets HTTP 403; a request without signature headers gets 401. The audit log is `~/.signet/logs/signet_audit.jsonl` and records the source IP and the rejection reason (`tailscale_*`).
- Not being reachable from the public internet is expected: Funnel is off and only tailnet devices can connect.
- If Muse cannot access files, check that the service is running, the directory is correct, the node is on the allowlist, and the signing clock is in sync (60-second window).
- `launchctl list com.azmove.signet` should show a PID, and that PID is ctl (`signet status` shows launchd as the supervisor). If not, look at `~/Library/Logs/signet.log` first. After changing code, restart with `signet restart`.
- Rollback: check out the previous commit, reinstall and restart; see [Rollback](../README.md#rollback) in the README.

## Security notes

- Access is now tailnet-only + node allowlist + private-key signatures: knowing the URL is not enough without tailnet access and an allowlisted node's private key.
- Keep node private keys on their own machine at 0600, never in the repo or in chats. If one is lost, delete its allowlist line and remove the device from the tailnet.
- Power mode is not an OS-level sandbox: the file tools are confined to the workspace, but the shell runs as the local user and can read/write the whole home directory, run any command and reach the LAN, i.e. full rights of the local account (not root; sudo still needs the password). If you do not need the shell, switch to Standard or Read-only in the console.
- The console is local-only. Files in the directory may be sent to Muse; do not share anything you do not want it to read.
- Security audit on 2026-12-10: no backdoors, hard-coded credentials or data exfiltration found. The `git -c` config injection mentioned in the audit was disproven by testing the same day (a `-c` after the subcommand is a subcommand option, not config), so no patch was applied.

This document reflects the macOS setup as of 2026-12-10, updated on 2026-12-12 after the switch to Signet.
