#!/bin/bash
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/Applications/Tailscale.app/Contents/MacOS:$PATH"
# 启动 Signet 内网版：网关 + Tailscale Serve（仅内网）
# 网关用已安装的 Signet 构建（在仓库根目录 uv tool install --force --reinstall .），
# 独立项目，不依赖 PyPI 或任何上游。
# 本脚本由 launchd 常驻监督：网关已在跑时轮询等待，端口空了就拉起；
# 网关退出后 launchd 会重新拉起本脚本。唯一入口是 launchd，
# 双击 启动网关.command 会 kickstart launchd 任务，不要直接跑本脚本。
# 用法：./scripts/start.sh
set -euo pipefail
WORKSPACE="${WORKSPACE:-$HOME/muse}"
SIGNET_BIN="${SIGNET_BIN:-$HOME/.local/bin/signet}"
# Resolve tailscale to an absolute path once (SIGNET_TAILSCALE_BIN overrides);
# the gateway does the same for `tailscale whois` auth checks.
TAILSCALE_BIN="${SIGNET_TAILSCALE_BIN:-$(command -v tailscale || true)}"

# 等 Tailscale 就绪再发布（开机自启时 tailscaled 可能还没起来）
ensure_serve() {
  for i in $(seq 1 60); do
    if [ -n "$TAILSCALE_BIN" ] && "$TAILSCALE_BIN" status >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  # serve 配置跨重启保留；发布失败只警告，不挡网关启动
  if [ -n "$TAILSCALE_BIN" ]; then "$TAILSCALE_BIN" serve --bg --https=443 http://127.0.0.1:8787; else false; fi || echo "警告：tailscale serve 发布失败，网关继续启动，稍后手动检查 serve status"
}

signet_up() {
  curl -sk -o /dev/null "http://127.0.0.1:8787/health" 2>/dev/null
}

ensure_serve

# 网关已在跑（比如旧进程还没退）就轮询等待，绝不直接 exit 0，
# 否则 launchd 会认为任务完成而不重启
while signet_up; do
  echo "网关已在运行：http://127.0.0.1:8787，等待其退出后接管..."
  sleep 10
done

echo "启动网关（--tunnel none，不开 Funnel；代码来自已安装的 Signet 构建）..."
ensure_serve
echo "内网地址：见 tailscale serve status（路径 /mcp）"
exec "$SIGNET_BIN" up --workspace "$WORKSPACE" --tunnel none
