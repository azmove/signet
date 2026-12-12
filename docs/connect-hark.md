# Connecting Hark to a Local Mac Directory

**English** | [简体中文](connect-hark.zh-CN.md)

## How it connects

Hark runs in a cloud sandbox and reaches the remote MCP of the local Signet gateway over the Tailscale tailnet, the same way Muse does: tailnet only, no Funnel, not reachable from the public internet. Authentication is likewise **Tailscale identity + Ed25519 request signatures**; there is no long-lived token, no pairing and no refresh.

- MCP URL: `https://mac-studio.example.ts.net/mcp`
- Hark node: `hark-sandbox.example.ts.net`, outbound only; it exposes no ports on the tailnet
- Directory and permissions: the same gateway as Muse, `~/muse`, Power mode
- Allowlist: Hark has its own line in `~/.signet/allowlist.json`, independent of Muse

## Tailscale inside the sandbox

The sandbox has no usable `/dev/net/tun`, so tailscaled runs with userspace networking:

```bash
tailscaled --tun=userspace-networking \
  --socks5-server=localhost:1055 --outbound-http-proxy-listen=localhost:1056 \
  --statedir=<state dir> --socket=<state dir>/tailscaled.sock
tailscale --socket=<state dir>/tailscaled.sock up --hostname=hark-sandbox --accept-dns=false
```

- Reach `*.ts.net` through SOCKS5 `localhost:1055` (for example `curl -x socks5h://localhost:1055 ...`).
- The node state lives in a persistent directory. Sandbox processes get reaped, so Hark's MCP bridge starts tailscaled again from the persisted state when it is not running; no new login is needed.
- Only when the node's login has expired do you need to run `tailscale up` again and open the authorization link it prints in a browser.

## First-time setup

1. Generate an Ed25519 key pair in the sandbox. The private key stays in the sandbox (0600) and never goes into the repo or a chat:

   ```bash
   python3 scripts/signet-sign.py keygen <private key file>   # prints the public key
   ```

2. The Mac's owner adds this line to `~/.signet/allowlist.json` (reloaded automatically, no restart needed):

   ```json
   {"node": "hark-sandbox.example.ts.net", "node_id": "<tailscale node_id>", "public_key": "<base64 public key>"}
   ```

   `node` is the full tailnet name without a trailing dot. `node_id` can be looked up on the Mac with `tailscale whois <Hark's 100.x IP>`.

3. Send a signed test request (the body file holds one JSON-RPC request, such as `initialize`). A 200 means it is connected:

   ```bash
   python3 scripts/signet-sign.py call <private key file> hark-sandbox.example.ts.net \
     https://mac-studio.example.ts.net/mcp <body.json> \
     --header 'Accept: application/json, text/event-stream'
   ```

   Inside the sandbox the request must go through SOCKS5: set `ALL_PROXY=socks5h://localhost:1055` before running it (or use a client with SOCKS support).

## How Hark calls the gateway

Hark only supports MCP servers in local stdio form, so a small bridge runs in the sandbox: it reads MCP messages on stdio, turns them into streamable HTTP requests to the gateway over SOCKS5, and signs every request:

- Three request headers: `X-Signet-Node`, `X-Signet-Timestamp` (Unix seconds), `X-Signet-Signature` (base64)
- Signed content: `METHOD\nPATH(including ?query)\nTIMESTAMP\nsha256hex(body)`
- 60-second time window. The gateway caches signatures it has seen, so the same signature cannot be sent twice; to retry, sign again

## Checks and troubleshooting

- Sandbox side: `tailscale status` shows `mac-studio`; `curl -x socks5h://localhost:1055 https://mac-studio.example.ts.net/health` returns 200.
- **401**: signature headers missing.
- **403**: node not on the allowlist, wrong public key, sandbox clock off by more than 60 seconds, or an old signature was resent. Check `~/.signet/logs/signet_audit.jsonl` on the Mac, which records the source IP and the rejection reason.
- **502 / connection failure**: the gateway is not running. Check `signet status` and `~/Library/Logs/signet.log` on the Mac first, then see the troubleshooting section of [Connecting Muse to a Local Mac Directory](connect-muse.md).
- Cannot reach `*.ts.net`: tailscaled in the sandbox is not running or the node is offline. Start it again; if that does not help, run `tailscale up` again.

## Revoking access

Deleting Hark's line from `allowlist.json` takes effect immediately. If the private key may have leaked, also remove the `hark-sandbox` node in the Tailscale admin console.

## Security notes

- Hark and Muse use the same Power gateway: the shell runs as the local user, which is the full rights of the local account (not root). If it is not needed, switch to Standard or Read-only in the console.
- The private key is the credential; keep it only in a 0600 file in the sandbox.
- For other security notes see [Connecting Muse to a Local Mac Directory](connect-muse.md).

This document reflects the setup as of 2026-12-12.
