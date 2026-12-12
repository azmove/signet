#!/bin/bash
# 停止 Signet 网关：先停 launchd 任务（防止它自动拉起），再确认端口已释放
# （tailscale serve 配置保留，下次启动仍在）
set -euo pipefail
DOMAIN="gui/$(id -u)"
if launchctl bootout "$DOMAIN/com.azmove.signet" 2>/dev/null; then
  echo "已停止 launchd 任务 com.azmove.signet。"
else
  echo "launchd 任务未在运行（或已卸载）。"
fi
sleep 2
if curl -sk -o /dev/null "http://127.0.0.1:8787/health" 2>/dev/null; then
  echo "仍有网关进程在监听 8787，强制停止..."
  pkill -f "signet/ctl.py run" || true
  pkill -f "signet/server.py" || true
  pkill -f "signet up" || true
  sleep 2
fi
if curl -sk -o /dev/null "http://127.0.0.1:8787/health" 2>/dev/null; then
  echo "警告：8787 仍在监听，请手动检查。"
else
  echo "网关已停止。serve 配置保留在 Tailscale 中。"
fi
