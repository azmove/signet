#!/bin/bash
# 停止 Signet 网关：bootout launchd 任务（唯一监督者），ctl 随之干净退出。
# tailscale serve 配置保留，下次启动仍在。不再 pkill 兜底：bootout 后
# 若端口仍被占，那是游离进程，用 signet stop 处理并检查来源。
set -euo pipefail
LABEL="${SIGNET_SERVICE_LABEL:-com.azmove.signet}"
DOMAIN="gui/$(id -u)"
PORT="${SIGNET_PORT:-8787}"

if launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null; then
  echo "已停止 launchd 任务 $LABEL。"
else
  echo "launchd 任务 $LABEL 未在运行（或已卸载）。"
fi
sleep 2
if curl -sk -o /dev/null "http://127.0.0.1:$PORT/health" 2>/dev/null; then
  echo "警告：$PORT 仍在监听，可能有游离网关进程；运行 signet stop 并检查。" >&2
  exit 1
fi
echo "网关已停止。serve 配置保留在 Tailscale 中。"
