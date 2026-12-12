# Mac Studio MCP 功能列表

> 生成时间：2026-12-10；更新时间：2026-12-12（Signet 改名）
> 网关：`https://mac-studio.example.ts.net/mcp`（Signet 1.0.0，独立项目）
> 工作区：`~/muse`（macOS，Power 模式，允许 shell）
> 认证：Tailscale 身份 + Ed25519 请求签名（OAuth / master token 过渡兜底）
> 工具总数：24 个
> 访问方式：仅 Tailscale 内网（2026-12-10 已关闭 Tailscale Funnel，改用 `tailscale serve`；公网无法访问）
> 运行中的网关：Signet 1.0.0，LaunchAgent `com.azmove.signet` 常驻监督

## 一、查看工作区

| 工具 | 功能 |
| --- | --- |
| `workspace_spec` | 返回工作区根目录、操作系统/shell、搜索引擎、工具清单和各项限制，一次摸清环境 |
| `files_list` | 列出工作区或挂载目录下的文件和目录（跳过 git 内部文件、敏感信息、缓存和构建目录） |
| `files_glob` | 按 glob 模式递归匹配文件路径，如 `**/*.py` |

## 二、搜索与阅读

| 工具 | 功能 |
| --- | --- |
| `files_search` | 按正则搜索工作区文本文件（rg 或 Python 后备），多查询优先用批量版 |
| `files_search_batch` | 一次往返并发执行 1–8 个搜索/glob/大纲查询，共享预算 |
| `files_outline` | 读大文件前先提取类、函数、方法、标题或键名及准确行号 |
| `files_read` | 按行号分片读文本文件，或读指定符号（类/函数/标题），单次最多 800 行，内容无损且已脱敏 |
| `files_read_batch` | 一次读最多 10 个文件分片或符号，总预算 2000 行 |
| `files_read_image` | 读工作区图片（PNG/JPEG/WebP/GIF，≤4 MiB），返回图片内容和尺寸，支持 OCR 和视觉问答 |

## 三、编辑文件

| 工具 | 功能 |
| --- | --- |
| `files_patch` | 精确 surgical 编辑单个文件，或原子化批量改最多 20 个文件，可选改后验证、失败自动回滚 |
| `files_write` | 创建或覆盖 UTF-8 文本文件（≤2 MiB，覆盖需 `overwrite=true`） |
| `files_move` | 移动或重命名工作区内的文件/目录（限制在工作区内，拒绝覆盖目录或受保护文件） |
| `files_delete` | 删除文件、空目录或整个目录树（递归删除会自动建检查点） |
| `checkpoints_manage` | 列出、查看差异或原子化恢复改动前自动生成的检查点 |

## 四、运行命令与任务

| 工具 | 功能 |
| --- | --- |
| `exec_tool` | 运行短时白名单工具（≤30 秒）：git、rg、pytest、python_check、npm_test、bun_test、go_test、cargo_check、session_sync、wt、shell；超过 15 秒用 job_submit |
| `shell_exec` | 运行短时 shell 命令（≤30 秒，仅 Power 模式，环境已净化、输出已脱敏）。注意：shell 不受工作区限制，以本机用户身份运行，可访问整个 home 目录和系统文件 |
| `job_submit` | 异步提交长时白名单命令（≤600 秒），可长轮询等待 |
| `job_status` | 查询异步任务的实时状态和脱敏输出，支持增量读取 |
| `job_list` | 列出最近的异步后台任务 |
| `job_cancel` | 取消排队中或运行中的异步任务 |
| `proc_manage` | 管理长期后台进程（开发服务器、监听器、REPL），支持就绪特征/端口等待和长轮询 |
| `local_http_check` | 探测本机 HTTP 开发服务器（端口 1024–65535），屏蔽控制端口、禁用重定向、输出脱敏 |

## 五、记忆与协作

| 工具 | 功能 |
| --- | --- |
| `memory_manage` | 跨会话管理本地持久记忆（全局或 `project:<名称>`），只保存已确认的规则、决定或教训，不存敏感信息 |
| `collab_board` | 多客户端/多智能体协作看板与文件租约（读、发帖、续接、主题、阻塞项、认领/释放租约） |

## 权限与限制

- 文件工具（`files_*`、检查点等）限制在 `~/muse` 内，读工作区外路径（如 `/etc/hosts`）会被拒绝；敏感路径（.ssh、.aws、.env、密钥文件等）也被屏蔽。
- **shell 不受工作区限制**：`shell_exec`、`exec_tool`、`job_submit` 以本机 macOS 用户（uid 501）身份运行，可读写整个 home 目录、系统文件，访问内网；`sudo` 仍需 Mac 密码，不是 root。MCP 令牌等于本机账号的完整权限。
- 文件读取单次最多 800 行、单个文件 10 MiB，写入最多 2 MiB。
- 同步命令最多 30 秒，异步任务最多 600 秒，最多 3 个并发任务、20 个排队任务。
- Mac Studio 需开机且 Tailscale 在线才能访问；Muse 经 Tailscale 内网隧道连接。
- 网关由 launchd 托管（任务 `com.azmove.signet`），重启用 `启动网关.command` 或 `launchctl kickstart`；不要手动再起一个 `signet up`（端口会被占，launchd 也会接管）。
- 重启网关请用 `--tunnel none`，不要用 `--tunnel funnel` 或默认 auto（auto 在 Funnel 失效时可能悄悄改走公网 Cloudflare 隧道）。

## 安全说明（2026-12-10 审计）

- 审计结论：未发现后门、硬编码凭证、偷传数据；OAuth 实现扎实（强制 PKCE、token 只存哈希、限流）。
- 已知问题：`local_http_check` 可向本机回环服务发改状态的请求；collab 活动日志会明文保存命令原文。
- 已证伪（2026-12-10 实测）：审计中提到的 `git commit -c core.editor=<命令>` 配置注入跑不通——Apple Git 2.54.0 下子命令后的 `-c` 是子命令选项（commit 是复用信息、switch 是建分支、branch 是复制、diff/show 是精简摘要），不是配置；前置 `-c` 和 `--config-env`/`--exec-path` 本来就被网关拦截，`git config` 子命令也不在允许列表里。没有打补丁。
- 审计报告保存在 Muse 云端工作区：`workspace/gembridge-audit/gembridge-security-audit-2026-12-10.md`。
