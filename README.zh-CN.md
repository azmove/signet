<div align="center">

# Signet

**只在 Tailscale 内网开放的 MCP 网关，让 AI 智能体安全地在本机工作。鉴权靠 Tailscale 节点身份 + Ed25519 签名，不用令牌，不暴露公网。**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey.svg?logo=apple)](#环境要求)
[![Network: Tailscale](https://img.shields.io/badge/network-Tailscale-242424.svg?logo=tailscale)](https://tailscale.com)
[![Protocol: MCP](https://img.shields.io/badge/protocol-MCP-6E56CF.svg)](https://modelcontextprotocol.io)

[English](README.md) | **简体中文**

</div>

---

## 目录

- [简介](#简介)
- [特性](#特性)
- [鉴权机制](#鉴权机制)
- [环境要求](#环境要求)
- [安装](#安装)
- [作为服务运行](#作为服务运行)
- [配置](#配置)
- [添加客户端节点](#添加客户端节点)
- [目录结构](#目录结构)
- [文档](#文档)
- [回滚](#回滚)
- [安全](#安全)
- [致谢](#致谢)
- [许可证](#许可证)

## 简介

Signet 通过 [Model Context Protocol](https://modelcontextprotocol.io) 把本机的一个工作区开放给 AI 智能体：读写文件、搜索代码、运行工具。前提是请求来自你 Tailscale 内网里、并且明确加进白名单的机器，还必须带该机器私钥的签名。

> **三步上手：** 在要开放的电脑上装好 Signet，让 AI 所在的机器加入同一个 tailnet，再把它的公钥加进白名单。就这么简单，AI 直接连上，全程不用管理或轮换任何 token。或者直接把这个仓库丢给你的 AI，让它帮你完成配置。

Signet 是独立项目：自己的仓库、名字、版本和鉴权体系，运行和构建都不依赖任何上游。

| | |
| --- | --- |
| **端点** | `https://mac-studio.example.ts.net/mcp` |
| **工作区** | `~/muse` |
| **权限档位** | Power（文件工具 + shell） |
| **工具** | 24 个，见 [MCP 功能列表](docs/mcp-features.zh-CN.md) |

## 特性

- **仅内网**：用 `tailscale serve` 发布，公网无法访问。
- **传输中没有可泄露的凭证**：没有 bearer token、配对码或 OAuth，每个请求单独签名。
- **按节点白名单放行**：逐台机器授权，改动自动热加载，不用重启。
- **防重放**：签名在有效窗口内缓存，原样重发会被拒绝。
- **默认拒绝（fail-closed）**：任何一项检查失败都拒绝请求，包括 `tailscale whois` 不可用。
- **launchd 托管**：唯一监督者、单实例锁、亚秒级平滑重启。

## 鉴权机制

每个请求要过三道独立检查，任何一道不过就拒绝。

| # | 检查 | 验证内容 |
| --- | --- | --- |
| 1 | **来源 IP** | 从 `tailscale serve` 加的 `X-Forwarded-For` 取调用方真实 tailnet IP。只有 TCP 对端是 `127.0.0.1` 时才采信 XFF，外部伪造不了。 |
| 2 | **节点白名单** | 用 `tailscale whois` 把 IP 解析成节点名，节点必须在 `~/.signet/allowlist.json` 里。按机器放行，白名单内权限全开，不分级。 |
| 3 | **Ed25519 签名** | 请求带该节点私钥的签名，用白名单登记的公钥验签。这一步堵住本机进程伪造 XFF 冒充节点的洞。 |

**签名请求头**

| 请求头 | 取值 |
| --- | --- |
| `X-Signet-Node` | 完整 tailnet 节点名，如 `muse.example.ts.net` |
| `X-Signet-Timestamp` | Unix 时间戳（秒） |
| `X-Signet-Signature` | Base64 编码的 Ed25519 签名 |

签名内容：

```text
方法 \n 路径（含 ?query） \n 时间戳 \n sha256hex(body)
```

时间戳只在 **60 秒**窗口内有效。验签通过的签名会缓存到窗口结束，窗口内原样重发同一请求返回 `403`，所以每次重试都要用新时间戳重新签名。

> [!NOTE]
> 传输层已有 WireGuard 和 `tailscale serve` 的 TLS 两道加密，签名只负责证明“请求确实是持有私钥的那台节点发的”，所以用经典 Ed25519（Python `cryptography` 库），不用后量子算法。

工具的内部调用（比如 `workspace_spec` 内部调 `GET /v1/spec`）不带客户端签名。网关只认网络到不了的服务端标记 `dispatch_internal`，并且仍用 `whois` 查源 IP、要求节点在白名单里，独立再验一遍，不信任任何存着的身份。

## 环境要求

- macOS（已在 Mac Studio、Apple M1 Ultra、64 GB 上测试）
- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/)
- 已登录的 [Tailscale](https://tailscale.com)

> [!NOTE]
> **平台支持：** Signet 目前只在 macOS 上测试通过，Linux 和 Windows 尚未测试。欢迎在其他平台测试，跑通后提交 Pull Request。

## 安装

在仓库根目录安装（会带上 `cryptography` 依赖）：

```bash
cd ~/muse/signet
uv tool install --force --reinstall .
```

> [!IMPORTANT]
> 必须带 `--reinstall`：版本号和路径不变时 `uv` 会复用缓存的旧包，代码改动装不进去。
>
> **不要运行 `uv tool upgrade signet`**，PyPI 上的 `signet` 是无关的包。

## 作为服务运行

launchd 是**唯一**的监督者。LaunchAgent `com.azmove.signet` 登录后运行 `signet supervise --home ~/.signet`，它直接 exec 成 `ctl.py run`。plist 由 `signet service render` 生成，带 `KeepAlive=true`、`ExitTimeOut=30`、`ThrottleInterval`、`PATH` 和日志路径。

- ctl 启动时按 `signet.env` 里的 `SIGNET_TAILSCALE_SERVE=1` 幂等确认内网发布（`tailscale serve` 把 `127.0.0.1:8787` 发布到 `https://mac-studio.example.ts.net`，配置跨重启保留，失败只警告、不挡启动）。
- ctl 用 `~/.signet/state/signet.lock` 的 flock 保证单实例，第二个 ctl 会立即退出。

| 操作 | 命令 |
| --- | --- |
| 安装或刷新 LaunchAgent | `signet service install` |
| 重启 | `signet restart`（走 `launchctl kickstart -k`） |
| 停止 | `signet stop`（走 `launchctl bootout`） |
| 状态 | `signet status` |
| 诊断 | `signet doctor --live` |
| 手动拉起并等待 `/health` | `scripts/start.sh` |

任务标签可用 `signet.env` 的 `SIGNET_SERVICE_LABEL` 指定（默认 `com.azmove.signet`）。不要手动另起 `signet up` 或游离的 ctl。

## 配置

网关配置在 `~/.signet/signet.env`（不在仓库里）。鉴权没有开关，签名是唯一通道；旧版本遗留的鉴权条目会被忽略。

白名单在 `~/.signet/allowlist.json`（权限 `0600`，不在仓库里；格式见 [`allowlist.json.example`](allowlist.json.example)），也可以在本机控制台 UI 里增删节点。

```json
{
  "nodes": [
    {
      "node": "muse.example.ts.net",
      "node_id": "nbR...",
      "public_key": "<base64 的 32 字节 Ed25519 公钥>"
    }
  ]
}
```

改动自动生效，不用重启。

## 添加客户端节点

每台客户端机器自己生成密钥对。私钥留在本机（`0600`），只把公钥登记到网关主机。

```bash
python3 scripts/signet-sign.py keygen <私钥文件>   # 生成密钥对并打印公钥
python3 scripts/signet-sign.py pubkey <私钥文件>   # 打印已有私钥的公钥
```

1. 把公钥、节点名和 `node_id` 发给网关主机的主人。新节点不能自己加白名单。
2. 主人在控制台 UI 或 `allowlist.json` 里添加。
3. 用签名测试请求验证：`python3 scripts/signet-sign.py call ...`。

私钥丢失时删掉对应的白名单条目。目前白名单里有 Muse 虚拟机（`muse.example.ts.net`）和 Hark 沙箱（`hark-sandbox.example.ts.net`）。

## 目录结构

```text
signet/
├── signet/                    # 网关代码
│   ├── server.py              # 服务进程
│   ├── security.py            # 鉴权入口
│   └── ts_identity.py         # Tailscale 身份 + 签名校验
├── scripts/
│   ├── signet-sign.py         # 客户端签名工具（生成密钥、签名发请求）
│   ├── start.sh               # 拉起 LaunchAgent 任务并等待 /health
│   └── stop.sh                # bootout LaunchAgent 任务（保留 serve 配置）
├── tests/                     # 测试（test_ts_identity.py 覆盖鉴权）
├── docs/                      # 使用文档（中英文）
├── templates/  native/        # 项目资源
├── allowlist.json.example     # 白名单格式示例
├── AGENTS.md  CHANGELOG.md  SECURITY.md  init.py
└── LICENSE
```

## 文档

| 文档 | 简体中文 | English |
| --- | --- | --- |
| Muse 接入：连接、启动、排错 | [connect-muse.zh-CN.md](docs/connect-muse.zh-CN.md) | [connect-muse.md](docs/connect-muse.md) |
| Hark 接入：用户态 Tailscale + SOCKS5 | [connect-hark.zh-CN.md](docs/connect-hark.zh-CN.md) | [connect-hark.md](docs/connect-hark.md) |
| MCP 功能列表：24 个工具、权限与限制 | [mcp-features.zh-CN.md](docs/mcp-features.zh-CN.md) | [mcp-features.md](docs/mcp-features.md) |

## 回滚

新版本出问题时，回滚到上一个提交，重新安装并重启：

```bash
git log --oneline              # 找到要回滚到的提交
git checkout <commit>
uv tool install --force --reinstall .
signet restart
```

服务恢复后先回到 `main` 再修问题，不要在旧提交上直接改。

## 安全

> [!WARNING]
> **Power 模式不是沙箱。** 文件工具限制在工作区内，但 shell 以本机用户身份运行，能读写整个 home 目录、执行任意命令、访问内网，等于本机账号的完整权限（不是 root，`sudo` 仍需密码）。不需要 shell 时在控制台改成 Standard 或 Read-only。

- **仅内网。** Funnel 已关（`tailscale funnel off`），`tailscale serve` 只对同一 tailnet 开放。
- **隧道模式。** 不要用 `--tunnel funnel`，也不要用默认的 `--tunnel auto`：Funnel 失效时 `auto` 可能悄悄改走公网 Cloudflare 隧道。
- **防重放与 query。** 验签通过的签名缓存到窗口结束。重放缓存满时拒绝新请求（`503`），而不是淘汰仍有效的签名。签名覆盖路径和 query string，不覆盖 `Mcp-Session-Id` 等其他请求头，这是已接受的缺口（鉴权结论不依赖这些头）。
- **私钥。** 节点私钥泄露等于那台机器的全部权限。缓解靠 tailnet 本身：设备丢了就从 tailnet 踢掉，并从白名单删掉对应条目。私钥只放本机 `0600`，不进仓库、不进聊天。
- **`whois` 默认拒绝。** `whois` 不可用时所有请求都会被拒绝，这是故意的。没有兜底通道，恢复入口只有本机控制台和 SSH。
- **审计（2026-12-10）。** 源头代码未发现后门、硬编码凭证或偷传数据。审计中提到的 `git -c` 配置注入经同日实测已证伪（Apple Git 2.54.0 下，子命令后的 `-c` 是子命令选项而不是配置；前置 `-c`、`--config-env`、`--exec-path` 本来就被拦截，`git config` 也不在允许列表里），没有打补丁。

漏洞报告方式见 [SECURITY.md](SECURITY.md)。

## 致谢

Signet 的代码源头是 [GemBridge](https://github.com/mingzi206-gh/GemBridge) 0.9.7（commit `c0328ae`，MIT 许可证）。2026-12-12 在其基础上重构鉴权、适配控制台 UI 并改名独立，此后独立演进，不跟随上游版本。感谢原作者 mingzi206-gh 的开源工作。

## 许可证

基于 [MIT 许可证](LICENSE) 发布，原始 MIT 版权声明保留在 `LICENSE` 中。
