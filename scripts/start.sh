#!/bin/bash
# 手动拉起 Signet 网关：唯一监督者是 launchd，本脚本只负责把 LaunchAgent
# 任务 bootstrap/kickstart 起来并等 /health，不再自己监督网关进程。
# LaunchAgent 直接跑 ctl.py run（由 `signet service render` 生成 plist），
# tailscale serve 的幂等发布在 ctl 启动时做（SIGNET_TAILSCALE_SERVE=1）。
# 用法：./scripts/start.sh
set -euo pipefail
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/Applications/Tailscale.app/Contents/MacOS:/usr/bin:/bin:/usr/sbin:/sbin"
LABEL="${SIGNET_SERVICE_LABEL:-com.azmove.signet}"
DOMAIN="gui/$(id -u)"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
PORT="${SIGNET_PORT:-8787}"

if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
  launchctl kickstart "$DOMAIN/$LABEL"
else
  if [ ! -f "$PLIST" ]; then
    echo "找不到 $PLIST，先运行 signet service install 生成 LaunchAgent。" >&2
    exit 1
  fi
  launchctl bootstrap "$DOMAIN" "$PLIST"
fi

for _ in $(seq 1 40); do
  if curl -sk -o /dev/null "http://127.0.0.1:$PORT/health" 2>/dev/null; then
    echo "网关已启动：http://127.0.0.1:$PORT/health（launchd 任务 $LABEL）"
    echo "内网地址：见 tailscale serve status（路径 /mcp）"
    exit 0
  fi
  sleep 0.5
done
echo "警告：20 秒内 /health 未响应，看日志 ~/Library/Logs/signet.log" >&2
exit 1
