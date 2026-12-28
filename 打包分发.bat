@echo off
chcp 65001 >nul 2>&1
title AI 网关 - 一键打包分发
cd /d "%~dp0"

echo.
echo ============================================
echo   AI 智能网关 打包分发（源码版，三平台通用）
echo ============================================
echo.

set "STAGE=%~dp0_dist_stage"
set "OUT=%~dp0..\AI网关-完整工程-源码版.zip"

echo [1/3] 清理旧产物...
if exist "%STAGE%" rmdir /s /q "%STAGE%"
if exist "%OUT%" del /q "%OUT%"

echo [2/3] 收集分发文件（排除运行环境/密钥/日志/数据库/版本库）...
robocopy "%~dp0" "%STAGE%" /E /NFL /NDL /NJH /NJS /NP ^
  /XD ".gwenv" ".git" "__pycache__" ".pytest_cache" ".ruff_cache" ".mypy_cache" "build" "dist" "_cython_tmp" "_dist_stage" "certs" "license_tool" "workspace" "_work" "logs" "data" "_pgdata" "_pg" ^
  /XF "gateway.db" "gateway.db-shm" "gateway.db-wal" "admin_key.txt" "master_key.txt" "master_key_history.txt" "启动日志.txt" "license.dat" ".env" ".deps_ok" "*.pyc" "*.db" "*.db-shm" "*.db-wal" "*.sqlite" "*.sqlite3" "*.log" "*.pem" "*.key" "*.docx" "*.pdf" "build_exe.bat" "preview.html" "preview_real.html" "启动PG.bat" "停止PG.bat" "build_thesis.py" "docbuilder.py" "gen_figs.py" "gen_figures.py" >nul
if errorlevel 8 (
    echo [错误] robocopy 复制失败，请检查磁盘空间
    pause
    exit /b 1
)

echo [3/3] 压缩为 ZIP...
powershell -NoProfile -Command "Compress-Archive -Path '%STAGE%\*' -DestinationPath '%OUT%' -Force"
if errorlevel 1 (
    echo [错误] 压缩失败
    pause
    exit /b 1
)
rmdir /s /q "%STAGE%"

echo.
echo ============================================
echo   [√] 打包完成！
echo   文件: %OUT%
echo.
echo   接收方解压后：
echo     Windows 双击 启动网关.bat
echo     Mac     双击 启动网关.command
echo     Linux   执行 bash 启动网关.sh
echo ============================================
pause
