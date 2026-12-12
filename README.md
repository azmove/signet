# Signet

只在 Tailscale 内网开放的 MCP 网关：让 AI 安全地读写本机文件、运行工具，靠节点身份 + Ed25519 签名鉴权，不用令牌、不暴露公网。

独立项目：自己的仓库、名字、版本和鉴权体系，运行和构建都不依赖任何上游。鉴权只有一条路：**Tailscale 身份 + Ed25519 请求签名**，没有配对码，也没有长期 token。

- 网关：`https://mac-studio.example.ts.net/mcp`
- 工作区：`~/muse`，Power 模式

## 鉴权

每个请求过三关，任何一关不过就拒绝（fail-closed）：

1. **来源 IP**：网关从 `tailscale serve` 转发的 `X-Forwarded-For` 拿到调用方的真实 tailnet IP（只有 TCP 对端是 127.0.0.1 时才采信 XFF，外部伪造不了）。
2. **节点白名单**：用 `tailscale whois` 把 IP 解析成节点名，节点必须在白名单 `~/.signet/allowlist.json` 里（按机器放行，白名单内权限全开，不分级）。
3. **Ed25519 签名**：请求带 `X-Signet-Node` / `X-Signet-Timestamp` / `X-Signet-Signature` 三个头，签名覆盖 `方法 + 路径（含 query string，如有）+ 时间戳 + body 的 SHA-256`，用白名单里登记的该节点公钥验签。时间戳只在 60 秒窗口内有效；验签通过的签名会被缓存到窗口结束，窗口内原样重发同一请求会被拒绝（403），重试必须用新时间戳重新签名。这一步堵住本机进程伪造 XFF 冒充节点的洞。

传输层外面已经有 WireGuard + serve 的 TLS 两道加密，签名只负责证明“请求确实是持有私钥的那台节点发的”，所以用经典 Ed25519（Python `cryptography` 库），不用后量子算法。

工具的内部调用（比如 `workspace_spec` 内部调 `GET /v1/spec`）不带客户端签名，网关认 `dispatch_internal` 专用的服务端标记（网络到不了），再用 whois 查源 IP、要求节点在白名单里，独立验一遍，不信任任何存着的身份。

## 安装与启动

前置：Python 3.11+、`uv`、已登录的 Tailscale。网关二进制从本仓库根目录安装（会带上 `cryptography` 依赖）：

```bash
cd ~/muse/signet
uv tool install --force --reinstall .
```

注意必须带 `--reinstall`：版本号和路径不变时 uv 会复用缓存的旧包，代码改动装不进去。**不要用 `uv tool upgrade signet`**，PyPI 上的 signet 是无关的包。

启动由 LaunchAgent 接管，且 launchd 是**唯一监督者**：`com.azmove.signet` 登录后直接运行 `ctl.py run --home ~/.signet`（`KeepAlive=true`，plist 由 `signet service render` 生成，带 PATH、日志路径和 `ThrottleInterval`）。ctl 启动时按 `signet.env` 里的 `SIGNET_TAILSCALE_SERVE=1` 幂等确认内网发布（`tailscale serve` 把 `127.0.0.1:8787` 发布到 `https://mac-studio.example.ts.net`，配置跨重启保留，失败只警告不挡启动）。ctl 用 `~/.signet/state/signet.lock` 的 flock 保证单实例，第二个 ctl 会立即退出。

**手动重启网关用 `signet restart`**：它识别 launchd 托管后走 `launchctl kickstart -k` 重启任务本身，绝不再拉起游离的 ctl；`signet stop` 对应走 `launchctl bootout`。标签可由 `signet.env` 的 `SIGNET_SERVICE_LABEL` 指定（默认 `com.azmove.signet`）。`scripts/start.sh` 只是手动把 LaunchAgent 任务拉起并等 `/health`，不再自己监督网关。

## 配置

网关配置在 `~/.signet/signet.env`（不在仓库里）。鉴权没有开关，签名是唯一通道；旧版本遗留在 env 里的鉴权相关条目会被忽略。

白名单在 `~/.signet/allowlist.json`（0600，不在仓库里；格式示例见 `allowlist.json.example`），也可以在控制台 UI 里增删节点：

```json
{"nodes": [{"node": "muse.example.ts.net", "node_id": "nbR...", "public_key": "<base64 的 32 字节 Ed25519 公钥>"}]}
```

改白名单不用重启，网关按文件 mtime 自动重载。

## 加一台机器

每台要访问网关的机器自己生成密钥对，私钥留在本机（0600），公钥登记到 Mac 的白名单（控制台 UI 里填，或直接改 `allowlist.json`）。仓库里带了签名工具 `scripts/signet-sign.py`：

```bash
python3 scripts/signet-sign.py keygen <私钥文件>   # 生成密钥对，打印公钥
python3 scripts/signet-sign.py pubkey <私钥文件>   # 查看已有私钥的公钥
```

把打印出的公钥连同节点名、node_id 加进白名单（在 Mac 本机控制台 UI 里添加，或直接改 `allowlist.json`）。新节点自己加不了白名单——把公钥、节点名、node_id 发给 Mac 的主人添加。客户端每个请求按上面的三头格式签名即可；`signet-sign.py call` 可以签名发测试请求。丢了私钥就从白名单删掉那一行。

目前白名单里有 Muse 虚拟机（`muse.example.ts.net`）和 Hark 沙箱（`hark-sandbox.example.ts.net`）两台。

## 目录结构

- `signet/` — 网关代码；`signet/ts_identity.py` 是身份鉴权，`signet/security.py` 是鉴权入口，`signet/server.py` 是服务进程
- `scripts/signet-sign.py` — 客户端签名工具（生成密钥、签名发请求）
- `scripts/start.sh` — 手动拉起 LaunchAgent 任务并等 `/health`（监督者只有 launchd）
- `scripts/stop.sh` — bootout LaunchAgent 任务停止网关（保留 serve 配置）
- `allowlist.json.example` — 白名单格式示例
- `tests/` — 测试（`tests/test_ts_identity.py` 是身份鉴权的）
- `docs/connect-muse.md` — Muse 连接、启动、排错完整说明（英文版 `docs/connect-muse.en.md`）
- `docs/connect-hark.md` — Hark（云端沙箱，用户态 Tailscale + SOCKS5）接入说明（英文版 `docs/connect-hark.en.md`）
- `docs/mcp-features.md` — 24 个工具的功能列表与权限说明（英文版 `docs/mcp-features.en.md`）
- `templates/`、`native/`、`init.py`、`AGENTS.md`、`CHANGELOG.md`、`SECURITY.md` — 项目文件

## 回滚

新版本出问题时回滚到上一个提交，重新安装重启：

```bash
git log --oneline        # 找到要回滚到的提交
git checkout <commit>
uv tool install --force --reinstall .
signet restart
```

确认恢复后回到 `main` 再修问题，不要在旧提交上直接改。

## 安全要点

- 仅内网：Funnel 已关（`tailscale funnel off`），`tailscale serve` 只对同一 tailnet 开放；公网连不上。
- 不要用 `--tunnel funnel`，也不要用默认 `--tunnel auto`（Funnel 失效时 auto 可能悄悄改走公网 Cloudflare 隧道）。
- 防重放与 query：已验证签名缓存至时间戳窗口结束，相同签名重发拒绝；重放缓存满时拒绝新请求（503）而不是淘汰仍有效的签名。签名覆盖路径和 query string，但不覆盖 `Mcp-Session-Id` 等其他请求头，这是已接受的缺口（鉴权结论不依赖这些头）。
- 节点私钥泄露 = 那台机器的全部权限。缓解靠 tailnet 本身：设备丢了就从 tailnet 踢掉、从白名单删行，两边同时失效。私钥只放本机 0600，不进仓库、不进聊天。只给需要的机器加白名单，发现异常立即删行。
- whois 挂了会全拒（fail-closed 是故意的）。tailscaled 是 Mac 常驻服务，挂的概率低；真挂了先恢复 Tailscale。没有兜底通道，恢复入口只有本机控制台和 SSH 改配置。
- Power 模式不是沙箱：文件工具限制在工作区内，但 shell 以本机用户身份运行，能读写整个 home 目录、执行任意命令、访问内网，等于本机账号的完整权限（不是 root，sudo 仍需密码）。不需要 shell 时改 Standard 或 Read-only。
- 2026-12-10 对源头代码做过安全审计：未发现后门、硬编码凭证或偷传数据。审计中提到的 `git -c` 配置注入经同日实测已证伪（Apple Git 2.54.0 下，子命令后的 `-c` 是子命令选项不是配置；前置 `-c` 和 `--config-env`/`--exec-path` 本来就被网关拦截，`git config` 子命令也不在允许列表里），没有打补丁。

## 环境

macOS（Mac Studio，Apple M1 Ultra，64GB），Signet 1.0.0，Tailscale。

## 致谢

Signet 的代码源头是 [GemBridge](https://github.com/mingzi206-gh/GemBridge) 0.9.7（commit `c0328ae`，MIT 许可证）。2026-12-12 在其基础上重构鉴权、适配控制台 UI 并改名独立，此后独立演进，不跟随上游版本。感谢原作者 mingzi206-gh 的开源工作。MIT 版权声明保留在 LICENSE 里。
