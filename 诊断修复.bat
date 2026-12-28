@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul 2>&1
title AI 网关 - 诊断修复
cd /d "%~dp0"

echo.
echo ============================================
echo   诊断修复工具
echo ============================================
echo.

echo [1] 当前文件夹路径： %cd%
echo.

echo [2] 找 Python（3.10~3.13）...
set "PY="
if exist ".gwenv\Scripts\python.exe" (
    set "PY=%~dp0.gwenv\Scripts\python.exe"
    echo   ✓ 使用内置运行环境 .gwenv
)
if not defined PY (
    for %%V in (3.13 3.12 3.11 3.10) do (
        if not defined PY (
            py -%%V --version >nul 2>&1
            if !errorlevel!==0 set "PY=py -%%V"
        )
    )
)
if not defined PY (
    python --version >nul 2>&1 && set "PY=python"
    if defined PY (
        python -c "import sys; sys.exit(0 if (3,10)<=sys.version_info[:2]<=(3,13) else 1)" >nul 2>&1
        if errorlevel 1 (
            echo   ✗ 默认 python 是 3.14，太新不兼容。请安装 Python 3.12
            echo     https://www.python.org/downloads/ （勾选 Add Python to PATH）
            pause
            exit /b 1
        )
    )
)
if not defined PY (
    echo   ✗ 没找到 Python！请安装 Python 3.12（勾选 Add Python to PATH）
    pause
    exit /b 1
)
echo   ✓ 使用: %PY%
%PY% --version
echo.

echo [3] 检查依赖...
%PY% -c "import fastapi, uvicorn, sqlalchemy, httpx" >nul 2>&1
if errorlevel 1 (
    echo   ✗ 依赖不全，正在自动安装（请保持联网）...
    %PY% -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
    if errorlevel 1 %PY% -m pip install -r requirements.txt
) else (
    echo   ✓ 依赖齐全
)
echo.

echo [4] 测试能否导入网关代码...
%PY% -c "from gateway.main import app; print('OK - import success')" 2>&1
if errorlevel 1 (
    echo.
    echo ✗ 导入失败！请把上面的报错与启动日志一并反馈到项目 Issues
    pause
    exit /b 1
)
echo.

echo [5] 检查端口 8046 占用...
netstat -ano | findstr ":8046 " | findstr "LISTENING" >nul 2>&1
if errorlevel 1 (
    echo   ✓ 端口空闲
) else (
    echo   ✗ 8046 被占用。启动网关.bat 会自动换 8047~8052；
    echo     或关掉占用程序：运行下面命令看是谁占的
    netstat -ano | findstr ":8046 " | findstr "LISTENING"
)
echo.

echo ============================================
echo   诊断完成。现在双击"启动网关.bat"即可
echo ============================================
pause
