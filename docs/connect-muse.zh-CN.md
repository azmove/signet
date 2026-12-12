# Muse 连接 Mac 本地目录

[English](connect-muse.md) | **简体中文**

## 连接方案

Muse 云端通过 Tailscale 内网连接本机 Signet 的远程 MCP，从而访问指定目录。2026-12-10 起已关闭 Tailscale Funnel，改为 `tailscale serve`，只有加入同一 Tailscale 网络的设备能访问，公网无法访问。

2026-12-12 起网关独立为 Signet 1.0.0（自己的仓库、名字和版本，运行不依赖上游）：鉴权是 **Tailscale 身份 + Ed25519 请求签名**，这是唯一的鉴权方式。网关用 `tailscale whois` 把调用方 IP 解析成节点，节点必须在白名单里，请求还必须带该节点私钥的签名。没有长期 token，也不用刷新。

- 本地目录：`~/muse`
- MCP 地址：`https://mac-studio.example.ts.net/mcp`（地址不变）
- 本机管理界面：<http://127.0.0.1:8787/ui>
- 当前权限：Power，可读写文件并执行命令。
- 当前启动方式：开机自启，launchd 是唯一监督者（LaunchAgent `com.azmove.signet` 运行 `signet supervise --home ~/.signet`，它直接 exec 成 `ctl.py run`，网关退出自动拉起）；换代码后手动重启用 `signet restart`（见下）。
- 运行中的网关：Signet 1.0.0，从仓库根目录 `uv tool install --force --reinstall .` 安装。独立项目，不依赖上游（致谢见 [README](../README.zh-CN.md#致谢) 末尾，许可证见 LICENSE）。
- 白名单：`~/.signet/allowlist.json`，目前有 Muse 虚拟机和 Hark 沙箱两台（Hark 的接入见 [connect-hark.zh-CN.md](connect-hark.zh-CN.md)）；改白名单不用重启，自动重载。

Signet 提供命令行和本机 Web 控制台，不需要独立的 Mac 图形应用。

## 安装和首次连接

需要 Python 3.11+、`uv` 和已登录的 Tailscale。本机已安装 Signet；重新安装可运行：

```bash
cd ~/muse/signet
uv tool install --force --reinstall .
```

启动由 LaunchAgent 接管（直接运行 ctl，不经监督脚本），不用手动跑命令。手动重启（内网模式，不开 Funnel）：

```bash
signet restart
```

`signet restart` 识别 launchd 托管后走 `launchctl kickstart -k`，`signet stop` 走 `launchctl bootout`，不会再产生游离 ctl；ctl 本身用 flock 单实例锁兜底。`tailscale serve` 的配置重启后还在，ctl 启动时会按 `SIGNET_TAILSCALE_SERVE=1` 幂等确认一次。不要用 `--tunnel funnel`，也不要用默认的 auto（Funnel 失效时 auto 可能悄悄改走公网 Cloudflare 隧道）。

新机器首次连接：先在该机器上生成 Ed25519 密钥对（私钥留本机 0600），把公钥登记到 Mac 的白名单：

```bash
python3 scripts/signet-sign.py keygen <私钥文件>   # 打印公钥
```

把公钥连同节点名、node_id 加进 `~/.signet/allowlist.json`。客户端每个请求带 `X-Signet-Node` / `X-Signet-Timestamp` / `X-Signet-Signature` 三个头，签名覆盖 `方法 + 路径 + 时间戳 + body 的 SHA-256`。

完成后，让 Muse 列出工作目录中的文件，确认连接和权限正常。

## 关机后自动启动

重新开机并连接 Tailscale 后，LaunchAgent 会自动拉起网关（登录后直接运行 ctl，ctl 等 Tailscale 就绪后幂等确认内网发布）。不用手动操作；如果网关没起来，先确认 Tailscale 已登录，再双击 `启动网关.command` 或跑 `scripts/start.sh`。停止网关用 `scripts/stop.sh` 或 `signet stop`（bootout launchd 任务，防止自动拉起）。

Mac 需要保持开机和联网。如果 `tailscale serve` 的配置丢了，重新运行 `tailscale serve --bg --https=443 http://127.0.0.1:8787` 即可。

## 检查与排错

```bash
signet status
signet doctor --live
tailscale status
tailscale serve status
launchctl list com.azmove.signet
```

- `tailscale serve status` 应显示 `https://mac-studio.example.ts.net (tailnet only)`；如果显示 Funnel on，说明公网入口还开着，运行 `tailscale funnel off` 关闭。
- 本机健康地址是 <http://127.0.0.1:8787/health>；本机正常不代表内网一定可达。
- 签名不对、白名单外节点返回 HTTP 403，没带签名头返回 401；审计日志在 `~/.signet/logs/signet_audit.jsonl`，记了来源 IP 和拒绝原因（`tailscale_*`）。
- 从公网连不上是正常的：Funnel 已关，只有 Tailscale 内网设备能访问。
- Muse 无法访问文件时，检查服务是否运行、目录是否正确、节点在不在白名单、签名时间戳是否对时（60 秒窗口）。
- `launchctl list com.azmove.signet` 应有 PID，且该 PID 就是 ctl（`signet status` 会显示 supervisor 为 launchd）；如果没有，先看日志 `~/Library/Logs/signet.log`。换代码重启用 `signet restart`。
- 回滚：检出上一个提交后重新安装重启，命令见 [README](../README.zh-CN.md#回滚) 回滚一节。

## 安全提醒

- 现在是仅内网访问 + 节点白名单 + 私钥签名：即使别人知道地址，没有 tailnet 权限和白名单节点的私钥也连不上、用不了。
- 节点私钥只放本机 0600，不进仓库、不进聊天；丢了就从白名单删行、从 tailnet 踢掉设备。
- Power 模式不是操作系统级沙箱：文件工具限制在工作区内，但 shell 以本机用户身份运行，能读写整个 home 目录、执行任意命令、访问内网，等于本机账号的完整权限（不是 root，sudo 仍需密码）。不需要 shell 时可在控制台改为 Standard 或 Read-only。
- 控制台只供本机访问；目录文件可能被发送给 Muse，请勿共享不希望其读取的内容。
- 2026-12-10 安全审计：未发现后门、硬编码凭证或偷传数据。审计中提到的 `git -c` 配置注入经同日实测已证伪（子命令后的 `-c` 是子命令选项不是配置），没有打补丁。

本记录基于 2026-12-10 的 macOS 配置，2026-12-12 按 Signet 切流后的状态更新。
