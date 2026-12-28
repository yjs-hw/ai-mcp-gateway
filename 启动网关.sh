#!/usr/bin/env bash
# AI 智能网关 一键启动（macOS / Linux）
# 与 Windows 版 启动网关.bat 同构：自动找 Python -> 自动建本地运行环境 .gwenv
# -> 端口探测 -> 首启生成随机管理员 Key -> 服务就绪后自动打开浏览器。
# 日志全程写入 启动日志.txt，出错时窗口会提示查看该文件。
set -u
cd "$(dirname "$0")" || exit 1

LOG="启动日志.txt"
PORT=8046

{
  echo "============================================================"
  echo "  AI 智能网关 启动日志  $(date '+%F %T')"
  echo "============================================================"
} >> "$LOG"

echo ""
echo "============================================"
echo "   AI 智能网关 启动中..."
echo "============================================"
echo ""

# ---- 第1步：找一个 Python 3.10~3.13 ----
PY=""
if [ -x ".gwenv/bin/python3" ]; then
  PY="$(pwd)/.gwenv/bin/python3"
  echo "[√] 使用内置运行环境（免安装依赖）"
fi

if [ -z "$PY" ]; then
  for cand in \
    /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3.10 \
    /usr/local/bin/python3.13 /usr/local/bin/python3.12 /usr/local/bin/python3.11 /usr/local/bin/python3.10 \
    /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10 \
    /Library/Frameworks/Python.framework/Versions/3.13/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.11/bin/python3 ; do
    if [ -x "$cand" ]; then PY="$cand"; break; fi
  done
fi

if [ -z "$PY" ] && command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
fi

if [ -z "$PY" ]; then
  echo "[错误] 没找到 Python 3.10~3.13！"
  echo "       请到 https://www.python.org/downloads/ 安装 Python 3.12 后重试。"
  echo "[错误] 未找到 Python 3.10~3.13" >> "$LOG"
  exit 1
fi

OKVER="$("$PY" -c 'import sys; print("ok" if (3,10) <= sys.version_info[:2] <= (3,13) else "bad")' 2>/dev/null || echo bad)"
OKVER="$(printf '%s' "$OKVER" | tr -d '\r')"  # 兼容 Windows 下 Python 输出的 \r
if [ "$OKVER" != "ok" ]; then
  echo "[错误] Python 版本需 3.10~3.13（当前不兼容）"
  echo "       请安装 Python 3.12 后重试。"
  echo "[错误] Python 版本不兼容：$("$PY" --version 2>&1)" >> "$LOG"
  exit 1
fi
echo "[√] Python: $PY"

# ---- 第2步：本地运行环境（首次自动创建 .gwenv 并装依赖）----
if [ ! -x ".gwenv/bin/python3" ]; then
  echo "[*] 首次启动：自动创建本地运行环境（1-3 分钟，请保持联网）..."
  "$PY" -m venv .gwenv >> "$LOG" 2>&1 || {
    echo "[错误] 创建虚拟环境失败，详见 $LOG"
    exit 1
  }
  GWPY="$(pwd)/.gwenv/bin/python3"
  "$GWPY" -m pip install --upgrade pip -q >> "$LOG" 2>&1
  "$GWPY" -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple >> "$LOG" 2>&1
  if [ $? -ne 0 ]; then
    echo "[*] 清华源失败，换官方源再试一次..."
    "$GWPY" -m pip install -r requirements.txt >> "$LOG" 2>&1
  fi
  if [ $? -ne 0 ]; then
    echo "[错误] 依赖安装失败！错误详情见 $LOG"
    exit 1
  fi
  echo "[√] 本地运行环境就绪"
fi
PY="$(pwd)/.gwenv/bin/python3"
echo "[√] 依赖就绪"

# ---- 第3步：端口探测（8046 被占用自动顺延到 8052）----
port_free() {
  "$PY" - "$1" <<'PYEOF'
import socket, sys
s = socket.socket()
s.settimeout(1)
try:
    s.bind(("0.0.0.0", int(sys.argv[1])))
    ok = True
except OSError:
    ok = False
finally:
    s.close()
sys.exit(0 if ok else 1)
PYEOF
}
while [ "$PORT" -le 8052 ]; do
  if port_free "$PORT"; then break; fi
  PORT=$((PORT + 1))
done
if [ "$PORT" -gt 8052 ]; then
  echo "[错误] 8046~8052 端口都被占用，请关闭占用程序后重试。"
  exit 1
fi
echo "[√] 使用端口 $PORT"

# ---- 第4步：管理员密钥（首次启动自动生成随机密钥）----
"$PY" -c 'from gateway.security.keygen import ensure_admin_key; ensure_admin_key()' >/dev/null 2>&1
if [ -f "admin_key.txt" ]; then
  GWKEY="$(head -n 1 admin_key.txt)"
  echo ""
  echo "[√] 管理员Key：$GWKEY"
  echo "    （已保存到 admin_key.txt，登录管理后台时使用）"
else
  echo "[i] 未找到 admin_key.txt；请查看启动日志，或显式配置 ADMIN_MASTER_KEY。"
  echo "    仅 GATEWAY_DEV_BYPASS=1 开发模式才使用默认管理员 Key。"
fi

# ---- 第5步：后台轮询健康接口，就绪后自动打开浏览器 ----
(
  i=0
  while [ $i -lt 25 ]; do
    sleep 2
    i=$((i + 1))
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$PORT/health" 2>/dev/null || true)"
    if [ "$code" = "200" ]; then
      if command -v open >/dev/null 2>&1; then
        open "http://127.0.0.1:$PORT/admin-ui/"
      elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "http://127.0.0.1:$PORT/admin-ui/"
      fi
      exit 0
    fi
  done
  exit 0
) &

echo ""
echo "正在启动服务，浏览器会自动打开（约 5-10 秒）..."
echo "关闭本窗口（Ctrl+C）= 停止网关"
echo ""

# ---- 第6步：前台运行服务，日志同时落盘 ----
export GATEWAY_HOST="${GATEWAY_HOST:-127.0.0.1}"
export GATEWAY_PORT="$PORT"
exec "$PY" -m gateway.server >> "$LOG" 2>&1
