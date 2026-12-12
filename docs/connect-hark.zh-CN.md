# Hark 连接 Mac 本地目录

[English](connect-hark.md) | **简体中文**

## 连接方案

Hark 运行在云端沙箱里，通过 Tailscale 内网访问本机 Signet 的远程 MCP，用法和 Muse 一样：只走 tailnet，不开 Funnel，公网访问不到。鉴权同样是 **Tailscale 身份 + Ed25519 请求签名**，没有长期 token，也不用配对和刷新。

- MCP 地址：`https://mac-studio.example.ts.net/mcp`
- Hark 节点：`hark-sandbox.example.ts.net`，只出站，不在 tailnet 上开放任何端口
- 本地目录与权限：和 Muse 共用同一个网关，`~/muse`，Power 模式
- 白名单：`~/.signet/allowlist.json` 中 Hark 单独一行，和 Muse 互不影响

## 沙箱里的 Tailscale

沙箱没有可用的 `/dev/net/tun`，所以 tailscaled 以用户态网络运行：

```bash
tailscaled --tun=userspace-networking \
  --socks5-server=localhost:1055 --outbound-http-proxy-listen=localhost:1056 \
  --statedir=<state 目录> --socket=<state 目录>/tailscaled.sock
tailscale --socket=<state 目录>/tailscaled.sock up --hostname=hark-sandbox --accept-dns=false
```

- 访问 `*.ts.net` 走 SOCKS5 `localhost:1055`（例如 `curl -x socks5h://localhost:1055 ...`）。
- 节点状态存在持久目录里；沙箱进程会被回收，所以 Hark 的 MCP 桥接程序在 tailscaled 不在时会自己从持久状态拉起它，不用重新登录。
- 只有节点登录失效时才需要重新 `tailscale up`，在浏览器里打开它打印的授权链接即可。

## 首次接入

1. 在沙箱里生成 Ed25519 密钥对，私钥留在沙箱（0600），不进仓库、不进聊天：

   ```bash
   python3 scripts/signet-sign.py keygen <私钥文件>   # 打印公钥
   ```

2. 由 Mac 的主人把下面这一行加进 `~/.signet/allowlist.json`（改完自动重载，不用重启）：

   ```json
   {"node": "hark-sandbox.example.ts.net", "node_id": "<tailscale node_id>", "public_key": "<base64 公钥>"}
   ```

   `node` 写完整的 tailnet 名，结尾不带点；`node_id` 可在 Mac 上用 `tailscale whois <hark 的 100.x IP>` 查到。

3. 签名发一个测试请求（body 文件放一条 JSON-RPC 请求，例如 `initialize`），返回 200 即接通：

   ```bash
   python3 scripts/signet-sign.py call <私钥文件> hark-sandbox.example.ts.net \
     https://mac-studio.example.ts.net/mcp <body.json> \
     --header 'Accept: application/json, text/event-stream'
   ```

   在沙箱里要经 SOCKS5 访问，运行前设置 `ALL_PROXY=socks5h://localhost:1055`（或用自带 SOCKS 支持的客户端）。

## Hark 怎么调用

Hark 只支持本地 stdio 形式的 MCP，所以在沙箱里跑一个小桥接程序：它从 stdio 读 MCP 消息，经 SOCKS5 转成对网关的 streamable HTTP 请求，并给每个请求签名：

- 三个请求头：`X-Signet-Node`、`X-Signet-Timestamp`（Unix 秒）、`X-Signet-Signature`（base64）
- 签名内容：`方法\n路径(含 ?query)\n时间戳\nsha256hex(body)`
- 时间窗口 60 秒；网关缓存已用过的签名，同一个签名不能重发，需要重试就重新签

## 检查与排错

- 沙箱侧：`tailscale status` 能看到 `mac-studio`；`curl -x socks5h://localhost:1055 https://mac-studio.example.ts.net/health` 返回 200。
- **401**：没带签名头。
- **403**：节点不在白名单、公钥不对、沙箱时钟偏差超过 60 秒，或者重发了旧签名。看 Mac 上的 `~/.signet/logs/signet_audit.jsonl`，里面有来源 IP 和拒绝原因。
- **502 / 连接失败**：网关没起来，先在 Mac 上看 `signet status` 和 `~/Library/Logs/signet.log`，再参考《[Muse 连接本地目录](connect-muse.zh-CN.md)》的排错一节。
- 连不上 `*.ts.net`：沙箱里的 tailscaled 没在跑或节点掉线，重新拉起；仍不行就重新 `tailscale up`。

## 撤销访问

从 `allowlist.json` 删掉 Hark 那一行即可立即生效；如果怀疑私钥泄露，再在 Tailscale 管理后台把 `hark-sandbox` 节点移除。

## 安全提醒

- Hark 和 Muse 拿到的是同一个 Power 网关：shell 以本机用户身份运行，等于本机账号的完整权限（不是 root）。不需要时可在控制台改成 Standard 或 Read-only。
- 私钥就是凭证，只放在沙箱 0600 文件里。
- 其余安全说明见《[Muse 连接本地目录](connect-muse.zh-CN.md)》。

本记录基于 2026-12-12 的配置。
