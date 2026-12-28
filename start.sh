#!/usr/bin/env bash
# 同构便携一键启动器（类 Unix）：端口检测 -> 依赖检查 -> DB 初始化 -> 启动
# Windows 下对应 start.bat（同构逻辑）。
set -e
cd "$(dirname "$0")"

PORT="${GATEWAY_PORT:-8000}"
echo "[1/4] 端口检测 ${PORT} ..."
if command -v lsof >/dev/null 2>&1 && lsof -i ":${PORT}" >/dev/null 2>&1; then
  echo "  ! 端口 ${PORT} 被占用，请设置 GATEWAY_PORT=新端口 后重试"
  exit 1
fi

echo "[2/4] Python 依赖检查 ..."
python3 -c "import fastapi, uvicorn, sqlalchemy, httpx" 2>/dev/null || {
  echo "  依赖缺失，执行离线/在线安装 ..."
  pip install -q -r requirements.txt
}

echo "[3/4] 数据库初始化 ..."
python3 -c "from gateway.database import init_db; init_db(); from gateway.seed import seed_default; seed_default(); print('  DB ready, 默认租户/通道/工具已 seed')"

HOST="${GATEWAY_HOST:-127.0.0.1}"
echo "[4/4] 启动网关 http://${HOST}:${PORT} ..."
echo "  管理台: http://127.0.0.1:${PORT}/admin-ui/  自检: http://127.0.0.1:${PORT}/admin/selfcheck"
export GATEWAY_HOST="${HOST}"
export GATEWAY_PORT="${PORT}"
exec python3 -m gateway.server
