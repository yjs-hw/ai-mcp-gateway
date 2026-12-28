#!/usr/bin/env bash
# macOS 双击启动器：在「终端」里运行同级目录的 启动网关.sh
# 用法：双击本文件（首次需右键→打开，或在终端执行 chmod +x 启动网关.command）
cd "$(dirname "$0")" || exit 1

if [ ! -f "启动网关.sh" ]; then
  echo "未找到 启动网关.sh，请把本文件放在网关文件夹根目录。"
  printf "按回车退出..."
  read -r _
  exit 1
fi

exec bash "启动网关.sh"
