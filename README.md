<div align="center">

# Signet

**A tailnet-only MCP gateway that lets AI agents work on your machine — authenticated by Tailscale identity and Ed25519 signatures, with no tokens and no public exposure.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey.svg?logo=apple)](#requirements)
[![Network: Tailscale](https://img.shields.io/badge/network-Tailscale-242424.svg?logo=tailscale)](https://tailscale.com)
[![Protocol: MCP](https://img.shields.io/badge/protocol-MCP-6E56CF.svg)](https://modelcontextprotocol.io)

**English** | [简体中文](README.zh-CN.md)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [How Authentication Works](#how-authentication-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Running as a Service](#running-as-a-service)
- [Configuration](#configuration)
- [Adding a Client Node](#adding-a-client-node)
- [Project Layout](#project-layout)
- [Documentation](#documentation)
- [Rollback](#rollback)
- [Security](#security)
- [Acknowledgements](#acknowledgements)
- [License](#license)

## Overview

Signet exposes a local workspace to AI agents over the [Model Context Protocol](https://modelcontextprotocol.io). Agents can read and edit files, search code, and run tools on the host — but only from machines on your Tailscale network that you have explicitly allowlisted, and only with requests signed by that machine's private key.

> **Up and running in three steps:** install Signet on the machine you want to share, join your AI's machine to the same tailnet, and add its public key to the allowlist. That's it — your AI is connected, with no tokens to manage or rotate. Or just hand this repository to your AI and let it do the setup for you.

Signet is a standalone project with its own repository, name, version, and authentication model. It has no runtime or build-time dependency on any upstream project.

| | |
| --- | --- |
| **Endpoint** | `https://mac-studio.example.ts.net/mcp` |
| **Workspace** | `~/muse` |
| **Profile** | Power (file tools + shell) |
| **Tools** | 24 — see [MCP feature list](docs/mcp-features.md) |

## Features

- **Tailnet only** — published with `tailscale serve`; never reachable from the public internet.
- **No secrets to leak in transit** — no bearer tokens, pairing codes, or OAuth; every request is signed.
- **Per-node allowlist** — access is granted machine by machine and hot-reloaded without a restart.
- **Replay protection** — signatures are cached for their validity window and rejected if resent.
- **Fail-closed by design** — any failed check, including an unavailable `tailscale whois`, denies the request.
- **launchd-supervised** — a single supervisor, single-instance locking, and graceful sub-second restarts.

## How Authentication Works

Every request must pass three independent checks. Failing any one of them rejects the request.

| # | Check | What it verifies |
| --- | --- | --- |
| 1 | **Source IP** | The caller's real tailnet IP, taken from `X-Forwarded-For` added by `tailscale serve`. XFF is trusted only when the TCP peer is `127.0.0.1`, so it cannot be forged from outside. |
| 2 | **Node allowlist** | `tailscale whois` resolves the IP to a node name, which must be listed in `~/.signet/allowlist.json`. Access is per machine; allowlisted nodes have full access. |
| 3 | **Ed25519 signature** | The request carries a signature made with the node's registered private key. This closes the gap of a local process forging XFF to impersonate a node. |

**Signature headers**

| Header | Value |
| --- | --- |
| `X-Signet-Node` | Full tailnet node name, e.g. `muse.example.ts.net` |
| `X-Signet-Timestamp` | Unix time in seconds |
| `X-Signet-Signature` | Base64 Ed25519 signature |

The signed message is:

```text
METHOD \n PATH(including ?query) \n TIMESTAMP \n sha256hex(BODY)
```

Timestamps are valid for **60 seconds**. A verified signature is cached until its window ends; resending the same request within the window returns `403`, so every retry must be signed again with a fresh timestamp.

> [!NOTE]
> Traffic is already encrypted twice (WireGuard and the TLS terminated by `tailscale serve`). The signature only proves that the request came from the node holding the private key, so classic Ed25519 (via the Python `cryptography` package) is used rather than a post-quantum scheme.

Internal tool calls (for example, `workspace_spec` calling `GET /v1/spec`) carry no client signature. The gateway accepts them only with a server-side `dispatch_internal` marker that is unreachable from the network, and still re-checks the source IP with `whois` against the allowlist — no stored identity is trusted.

## Requirements

- macOS (tested on Mac Studio, Apple M1 Ultra, 64 GB)
- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/)
- [Tailscale](https://tailscale.com), logged in

> [!NOTE]
> **Platform support:** Signet has been tested on macOS only. Linux and Windows have not been tested yet — if you get it running on another platform, pull requests are welcome.

## Installation

Install from the repository root (this pulls in the `cryptography` dependency):

```bash
cd ~/muse/signet
uv tool install --force --reinstall .
```

> [!IMPORTANT]
> Always pass `--reinstall`. When the version and path are unchanged, `uv` reuses the cached package and your code changes are not installed.
>
> **Do not run `uv tool upgrade signet`.** The `signet` package on PyPI is unrelated.

## Running as a Service

launchd is the **only** supervisor. The LaunchAgent `com.azmove.signet` runs `signet supervise --home ~/.signet` at login, which execs `ctl.py run`. The plist is generated by `signet service render` with `KeepAlive=true`, `ExitTimeOut=30`, `ThrottleInterval`, `PATH`, and log paths.

- On startup, ctl idempotently ensures the tailnet publish when `SIGNET_TAILSCALE_SERVE=1` is set in `signet.env` (`tailscale serve` publishes `127.0.0.1:8787` at `https://mac-studio.example.ts.net`; the config persists across restarts, and a failure only logs a warning).
- ctl holds a flock on `~/.signet/state/signet.lock`; a second ctl exits immediately.

| Task | Command |
| --- | --- |
| Install or refresh the LaunchAgent | `signet service install` |
| Restart | `signet restart` (uses `launchctl kickstart -k`) |
| Stop | `signet stop` (uses `launchctl bootout`) |
| Status | `signet status` |
| Diagnostics | `signet doctor --live` |
| Start manually and wait for `/health` | `scripts/start.sh` |

The job label can be overridden with `SIGNET_SERVICE_LABEL` in `signet.env` (default `com.azmove.signet`). Never start a separate `signet up` or a detached ctl by hand.

## Configuration

Gateway settings live in `~/.signet/signet.env` (outside the repository). Authentication has no switches: signatures are the only path, and legacy auth entries left over from older versions are ignored.

The allowlist lives in `~/.signet/allowlist.json` (mode `0600`, outside the repository; see [`allowlist.json.example`](allowlist.json.example)). Nodes can also be added or removed in the local console UI.

```json
{
  "nodes": [
    {
      "node": "muse.example.ts.net",
      "node_id": "nbR...",
      "public_key": "<base64 32-byte Ed25519 public key>"
    }
  ]
}
```

Changes are picked up automatically — no restart required.

## Adding a Client Node

Each client machine generates its own key pair. The private key stays on that machine (`0600`); only the public key is registered on the gateway host.

```bash
python3 scripts/signet-sign.py keygen <private-key-file>   # create a key pair and print the public key
python3 scripts/signet-sign.py pubkey <private-key-file>   # print the public key of an existing key
```

1. Send the public key, node name, and `node_id` to the owner of the gateway host. A new node cannot add itself.
2. The owner adds the entry in the console UI or in `allowlist.json`.
3. Verify with a signed test request: `python3 scripts/signet-sign.py call ...`.

If a private key is lost, delete its allowlist entry. Currently allowlisted: the Muse VM (`muse.example.ts.net`) and the Hark sandbox (`hark-sandbox.example.ts.net`).

## Project Layout

```text
signet/
├── signet/                    # gateway source
│   ├── server.py              # server process
│   ├── security.py            # authentication entry point
│   └── ts_identity.py         # Tailscale identity + signature verification
├── scripts/
│   ├── signet-sign.py         # client signing tool (keygen, signed requests)
│   ├── start.sh               # start the LaunchAgent job and wait for /health
│   └── stop.sh                # boot out the LaunchAgent job (keeps serve config)
├── tests/                     # test suite (test_ts_identity.py covers auth)
├── docs/                      # guides (English and Chinese)
├── templates/  native/        # project assets
├── allowlist.json.example     # allowlist format
├── AGENTS.md  CHANGELOG.md  SECURITY.md  init.py
└── LICENSE
```

## Documentation

| Guide | English | 简体中文 |
| --- | --- | --- |
| Connecting Muse: setup, startup, troubleshooting | [connect-muse.md](docs/connect-muse.md) | [connect-muse.zh-CN.md](docs/connect-muse.zh-CN.md) |
| Connecting Hark: userspace Tailscale + SOCKS5 | [connect-hark.md](docs/connect-hark.md) | [connect-hark.zh-CN.md](docs/connect-hark.zh-CN.md) |
| MCP feature list: 24 tools, permissions, limits | [mcp-features.md](docs/mcp-features.md) | [mcp-features.zh-CN.md](docs/mcp-features.zh-CN.md) |

## Rollback

If a release misbehaves, roll back to the previous commit, reinstall, and restart:

```bash
git log --oneline              # find the commit to roll back to
git checkout <commit>
uv tool install --force --reinstall .
signet restart
```

Once service is restored, return to `main` before fixing the issue — do not commit on top of the old revision.

## Security

> [!WARNING]
> **Power mode is not a sandbox.** File tools are confined to the workspace, but the shell runs as the local user: it can read and write the entire home directory, run arbitrary commands, and reach the LAN. That is the full privilege of the local account (not root; `sudo` still requires the password). Switch to Standard or Read-only in the console if you do not need the shell.

- **Tailnet only.** Funnel is off (`tailscale funnel off`); `tailscale serve` is reachable only from the same tailnet.
- **Tunnel mode.** Do not use `--tunnel funnel` or the default `--tunnel auto` — if Funnel fails, `auto` may silently fall back to a public Cloudflare tunnel.
- **Replay and query.** Verified signatures are cached until their window ends. When the replay cache is full, new requests are rejected with `503` rather than evicting signatures that are still valid. The signature covers the path and query string but not other headers such as `Mcp-Session-Id`; this is an accepted gap, since authorization does not depend on them.
- **Private keys.** A leaked node key grants that machine's full access. Mitigate through the tailnet itself: remove a lost device from the tailnet and delete its allowlist entry. Keep keys only on their own machine at `0600`, never in a repository or a chat.
- **Fail-closed `whois`.** If `whois` is unavailable, every request is denied by design. There is no fallback channel; recovery is through the local console or SSH.
- **Audit (2026-12-10).** No backdoors, hard-coded credentials, or data exfiltration were found in the original code. The `git -c` config injection raised in the audit was disproven by testing the same day (with Apple Git 2.54.0, a `-c` after the subcommand is a subcommand option, not config; a leading `-c`, `--config-env`, and `--exec-path` are already blocked, and `git config` is not on the allowlist), so no patch was applied.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Acknowledgements

Signet is derived from [GemBridge](https://github.com/mingzi206-gh/GemBridge) 0.9.7 (commit `c0328ae`, MIT License). On 2026-12-12 its authentication was redesigned, the console UI adapted, and the project renamed and made independent; it has evolved separately since and does not track upstream releases. Many thanks to the original author, mingzi206-gh, for their open-source work.

## License

Released under the [MIT License](LICENSE). The original MIT copyright notice is preserved in `LICENSE`.
