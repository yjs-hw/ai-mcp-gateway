#!/usr/bin/env bash
# AI 网关 打包分发（源码版，三平台通用）
set -u
cd "$(dirname "$0")" || exit 1

OUT="$(dirname "$(pwd)")/AI网关-完整工程-源码版.tar.gz"

echo ""
echo "============================================"
echo "   AI 智能网关 打包分发（源码版）"
echo "============================================"
echo ""

rm -f "$OUT"

echo "[*] 压缩中（排除运行环境/密钥/日志/数据库/版本库）..."
tar czf "$OUT" \
  --exclude='.gwenv' \
  --exclude='.git' \
  --exclude='__pycache__' \
  --exclude='.pytest_cache' \
  --exclude='build' \
  --exclude='dist' \
  --exclude='_cython_tmp' \
  --exclude='gateway.db' \
  --exclude='gateway.db-shm' \
  --exclude='gateway.db-wal' \
  --exclude='admin_key.txt' \
  --exclude='启动日志.txt' \
  --exclude='license.dat' \
  --exclude='master_key.txt' \
  --exclude='master_key_history.txt' \
  --exclude='license_tool' \
  --exclude='*.pem' \
  --exclude='*.key' \
  --exclude='certs' \
  --exclude='.env' \
  --exclude='*.db' \
  --exclude='*.db-shm' \
  --exclude='*.db-wal' \
  --exclude='*.sqlite*' \
  --exclude='*.log' \
  --exclude='*.docx' \
  --exclude='*.pdf' \
  --exclude='build_exe.bat' \
  --exclude='preview.html' \
  --exclude='preview_real.html' \
  --exclude='启动PG.bat' \
  --exclude='停止PG.bat' \
  --exclude='build_thesis.py' \
  --exclude='docbuilder.py' \
  --exclude='gen_figs.py' \
  --exclude='gen_figures.py' \
  --exclude='.ruff_cache' \
  --exclude='.mypy_cache' \
  --exclude='_pgdata' \
  --exclude='_pg' \
  --exclude='workspace' \
  --exclude='_work' \
  --exclude='logs' \
  --exclude='data' \
  --exclude='*.pyc' \
  --exclude='.deps_ok' \
  -C .. "$(basename "$(pwd)")"

echo ""
echo "============================================"
echo "   [√] 打包完成！"
echo "   文件: $OUT"
echo "   接收方解压后：Windows 双击 启动网关.bat；"
echo "   Mac 双击 启动网关.command；Linux 执行 bash 启动网关.sh"
echo "============================================"
