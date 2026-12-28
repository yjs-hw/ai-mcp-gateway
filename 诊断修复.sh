#!/usr/bin/env bash
# AI 网关 诊断修复（macOS / Linux）
set -u
cd "$(dirname "$0")" || exit 1

echo ""
echo "============================================"
echo "   诊断修复工具"
echo "============================================"
echo ""

echo "[1] 当前文件夹路径：$(pwd)"
echo ""

echo "[2] 找 Python（3.10~3.13）..."
PY=""
if [ -x ".gwenv/bin/python3" ]; then
  PY="$(pwd)/.gwenv/bin/python3"
  echo "  ✓ 使用内置运行环境 .gwenv"
fi
if [ -z "$PY" ]; then
  for cand in \
    /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 \
    /usr/local/bin/python3.13 /usr/local/bin/python3.12 /usr/local/bin/python3.11 \
    /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 ; do
    if [ -x "$cand" ]; then PY="$cand"; break; fi
  done
fi
if [ -z "$PY" ] && command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
fi
if [ -z "$PY" ]; then
  echo "  ✗ 没找到 Python！请安装 Python 3.12（https://www.python.org/downloads/）"
  printf "按回车退出..."; read -r _
  exit 1
fi
OKVER="$("$PY" -c 'import sys; print("ok" if (3,10) <= sys.version_info[:2] <= (3,13) else "bad")' 2>/dev/null || echo bad)"
OKVER="$(printf '%s' "$OKVER" | tr -d '\r')"  # 兼容 Windows 下 Python 输出的 \r
if [ "$OKVER" != "ok" ]; then
  echo "  ✗ Python 版本需 3.10~3.13，请安装 Python 3.12"
  printf "按回车退出..."; read -r _
  exit 1
fi
echo "  ✓ 使用: $PY"
"$PY" --version
echo ""

echo "[3] 检查依赖..."
"$PY" -c "import fastapi, uvicorn, sqlalchemy, httpx, cryptography" >/dev/null 2>&1
if [ $? -ne 0 ]; then
  echo "  ✗ 依赖不全，正在自动安装（请保持联网）..."
  "$PY" -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
  if [ $? -ne 0 ]; then
    "$PY" -m pip install -r requirements.txt
  fi
else
  echo "  ✓ 依赖齐全"
fi
echo ""

echo "[4] 测试能否导入网关代码..."
"$PY" -c "from gateway.main import app; print('OK - import success')" 2>&1
if [ $? -ne 0 ]; then
  echo ""
  echo "✗ 导入失败！把上面红色报错截图发给作者"
  printf "按回车退出..."; read -r _
  exit 1
fi
echo ""

echo "[5] 检查端口 8046 占用..."
"$PY" - 8046 <<'PYEOF'
import socket, sys
s = socket.socket(); s.settimeout(1)
try:
    s.bind(("0.0.0.0", int(sys.argv[1]))); print("  ✓ 端口空闲")
except OSError:
    print("  ✗ 8046 被占用。启动网关.sh 会自动换 8047~8052")
finally:
    s.close()
PYEOF
echo ""

echo "============================================"
echo "   诊断完成。现在双击/运行 启动网关.sh 即可"
echo "============================================"
printf "按回车退出..."; read -r _
