# Security Policy

## Supported Versions

Security fixes are backported to the current minor release line only:

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0.0` | Historical upstream releases; no Signet support |


## Reporting a Vulnerability

Please **do not** open a public GitHub issue for an unpatched security vulnerability, and never paste node private keys, live signatures, or private tunnel URLs into public threads.

1. Use GitHub Private Vulnerability Reporting: [Report a vulnerability](https://github.com/azmove/signet/security/advisories/new).
2. Include the affected Signet version (`signet --version`), operating system, active security profile (`power`, `standard`, or `readonly`), minimal reproduction steps, and security impact.
3. Maintainers aim to acknowledge private reports within **72 hours** and coordinate a fix and release advisory before public disclosure.

## Trust Boundary Overview

Treat an allowlisted node's private key as local developer access inside the configured workspace and security profile. Signet enforces defense-in-depth guardrails designed to contain accidental agent drift during trusted personal sessions; it is **not** a multi-tenant OS/VM sandbox. If you run Signet against untrusted repositories or grant access to untrusted callers, isolate it inside a container, VM, or dedicated low-privilege OS user.

### 1. Three Security Profiles & Emergency Pause

Profiles can be switched live in `http://127.0.0.1:8787/ui` or via `SIGNET_SECURITY_PROFILE`:

- **`power` *(default since v0.6.0)***: Full workspace file operations, 10 allowlisted dev tools, persistent local memory (`memory_manage`), cross-client collaboration board (`collab_board`), workspace-jailed `shell_exec`, persistent background processes (`proc_manage`), guarded `git push` (protected branches, force-push, `--mirror`, and remote branch deletions are blocked), and automatic pre-mutation file checkpoints (24 native MCP tools; 23 when built-in memory is disabled/delegated).
- **`standard`** (`--standard` / `SIGNET_ALLOW_SHELL=0`): Workspace file edits, `memory_manage`, `collab_board`, and 10 allowlisted dev tools (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`) with no arbitrary shell, no `git push`, and write-protected root governance files (`AGENTS.md`, `CLAUDE.md`, `ACTIVE_SESSIONS.md`) (22 native MCP tools; 21 when built-in memory is disabled/delegated).
- **`readonly`** (`--read-only` / `SIGNET_READ_ONLY=1`): Strictly read, glob, search, batch search, outline, image inspection, read-only `memory_manage`/`collab_board`, `workspace_spec`, read-only `git`, and loopback `GET`/`HEAD` probes; zero file writes and zero shell (15 native MCP tools; 14 when built-in memory is disabled/delegated).
- **Emergency Pause (`423 Locked`)**: Flipping **Pause writes** in `/ui` immediately rejects all remote mutations across REST and MCP without terminating running read sessions.

### 2. PathJail, Secret Exclusions & Checkpoints

- **Workspace & `@mount` confinement**: All file operations are jailed to `SIGNET_WORKSPACE_ROOT` and explicit `@alias` mounts (`ro` or `rw`). Path validation rejects NUL bytes, Windows trailing dots/spaces, NTFS Alternate Data Streams (ADS), pre-resolve symlinks/junctions, hardlinks (`st_nlink > 1`), and `.git` internals.
- **Denied secret directories & globs**: The control directory (`~/.signet`), `.git`, `.ssh`, `.aws`, `.kube`, `.docker`, `.gnupg`, `.cloudflared`, and sensitive filename globs (`.env`, `.env.*`, `*.env`, `.envrc`, `*.pem`, `*.key`, `*.ppk`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.cred`, `*.secret`, `*.secrets`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.npmrc`, `.pypirc`, `.netrc`, `_netrc`, `hosts.yml`, `config.local.json`, plus non-manifest `.txt` files containing `secret`/`credential`/`password`/`token`/`api_key`) are blocked from reading, listing, searching, moving, deleting, and checkpoint capture.
- **OS system folder & loopback control-port protection**: Even when opt-in `SIGNET_ALLOW_BROAD_ROOTS=1` is enabled, the gateway control dir, secret globs, and OS core folders (`C:\Windows`, `Program Files`, `/proc`, `/sys`, `/dev`, `/etc`, `/boot`, `/root`, `/sbin`, `/bin`, `/lib`, `/lib64`, `/usr`, `/System`, `/Library`, `/private`) remain protected; `local_http_check` blocks protected local browser/debugger/proxy/GUI control ports (`2375`, `7890`, `7897`, `8384`, `8765`, `8766`, `9097`, `9222`, `9223`, `9229`, `19222`-`19229`) and redacts `Set-Cookie`/`Authorization` response headers.
- **Pre-mutation checkpoints & output redaction**: Writes, patches, moves, and deletes automatically create rollback snapshots with symlink/ancestor confinement checks, and tool outputs/logs are redacted for tokens, PEM keys, and common secret formats.

### 3. Loopback-Only Local Console (`/ui`)

- The gateway binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`).
- `/ui` and `/_local/api/*` enforce `is_strict_local_request`: any request arriving with proxy or tunnel headers (`X-Forwarded-*`, `Forwarded`, `CF-Connecting-IP`, `CF-Ray`, `Tailscale-User-Login`, `Via`, `X-Real-IP`) or a non-loopback peer/Host immediately receives **`404 Not Found`**.
- All mutating and sensitive `/_local/api/*` endpoints require a strict loopback `Origin`/`Referer` header and a per-process random CSRF token (`X-Signet-UI-CSRF`).
- `/ui` serves zero external fonts, scripts, or CDNs, applies `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and strict nonce-based Content Security Policy (CSP).

### 4. Authentication: Tailscale Identity + Ed25519 Signing

- **Signing is the only authentication.** Every request must carry `X-Signet-Node` / `X-Signet-Timestamp` / `X-Signet-Signature` headers; the Ed25519 signature covers `METHOD + PATH[?query] + TIMESTAMP + SHA256_HEX(body)` and is verified against the node's public key in the allowlist (`~/.signet/allowlist.json`, owner-only ACLs). There is no bearer token, pairing code, or fallback channel.
- **Node identity**: the caller IP (rightmost trusted-proxy `X-Forwarded-For` entry, `SIGNET_TRUSTED_PROXY_HOPS`, only trusted from a loopback peer) is resolved with `tailscale whois`; the resolved node name/id must match the allowlist entry. Verification order is header presence -> timestamp format/window -> allowlist lookup -> signature -> whois last, so junk signatures never spawn a whois lookup. Any failure is fail-closed.
- **Replay protection**: timestamps are valid for 60 seconds; verified signatures are cached until the window ends and identical replays are rejected. The cache is fail-closed: when full of unexpired entries it rejects new requests (HTTP 503) instead of evicting still-valid signatures.
- **Rate limiting & proxy hygiene**: bounded 1024-key LRU auth rate limiting; recovery requires a validly signed request.

### 5. Opt-In Local Capabilities (Default OFF)

- **Local Desktop Handoff (`SIGNET_ALLOW_DESKTOP_HANDOFF=0`)**: Disabled by default. When explicitly enabled, exposes `desktop_handoff` for `http`/`https` URL opening (rejecting userinfo/non-HTTP schemes), workspace-jailed non-executable file opening (blocking `.exe`, `.bat`, `.ps1`, `.sh`, `.py`, `.js`, `.jar`, etc.), rate-limited notifications (5/min, zero shell interpolation), and `clipboard_write` (64 KiB cap).
- **Clipboard Read (`SIGNET_ALLOW_CLIPBOARD_READ=0`)**: Disabled by default and requires both `SIGNET_ALLOW_DESKTOP_HANDOFF=1` and `SIGNET_ALLOW_CLIPBOARD_READ=1`. Output is capped at 16 KiB and passed through secret redaction.
- **Local MCP Hub (`stdio` bridging)**: Strictly opt-in via local `/ui` discovery/import or curated 1-click presets. Bridged outputs are redacted and bounded (48 KB per text block / 64 KB total text), and Windows `.cmd` shim resolution blocks shell metacharacters.

## Emergency Key Revocation

If you suspect a node's private key or a tunnel URL was exposed:

1. **Freeze mutations immediately**: Open `http://127.0.0.1:8787/ui` and enable **Pause writes** (all remote write/exec calls immediately return `423 Locked`).
2. **Remove the node from the allowlist**: delete its row in `/ui` (Identity section) or from `~/.signet/allowlist.json`. The allowlist hot-reloads by mtime, so revocation is immediate and needs no restart.
3. **Remove the device from the tailnet** so its identity can no longer resolve via whois.
4. **Re-key**: generate a fresh keypair on the node (`scripts/signet-sign.py keygen`), register the new public key in the allowlist, and restart the gateway if needed (`signet restart`).
5. **Audit & roll back if needed**: Review `~/.signet/logs/signet_audit.jsonl` and inspect or restore pre-mutation snapshots in `/ui` under **Checkpoints**.
