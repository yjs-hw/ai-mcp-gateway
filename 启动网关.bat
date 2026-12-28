@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion
title AI 智能网关
cd /d "%~dp0"

set "LOG=%~dp0启动日志.txt"
set "PORT=8046"
if not defined GATEWAY_HOST set "GATEWAY_HOST=127.0.0.1"

REM ---- 第0步：网关已经在运行？直接打开后台，不重复启动 ----
set "RUNPORT="
for %%P in (8046 8047 8048 8049 8050 8051 8052) do (
    if not defined RUNPORT (
        powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 -Uri 'http://127.0.0.1:%%P/health'; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>&1
        if !errorlevel!==0 set "RUNPORT=%%P"
    )
)
if defined RUNPORT (
    echo.
    echo [√] 网关已经在运行（端口 !RUNPORT!），本次直接打开管理后台。
    set "RK="
    if exist "%~dp0admin_key.txt" set /p RK=<"%~dp0admin_key.txt"
    set "RU=http://127.0.0.1:!RUNPORT!/admin-ui/"
    if defined RK set "RU=!RU!#key=!RK!"
    start "" "!RU!"
    echo     地址：http://127.0.0.1:!RUNPORT!/admin-ui/
    echo     要停止网关，请关闭已经运行的那个窗口。
    echo.
    pause
    exit /b 0
)

echo ============================================================> "%LOG%"
echo   AI 智能网关 启动日志  %date% %time%>> "%LOG%"
echo ============================================================>> "%LOG%"

echo.
echo ============================================
echo    AI 智能网关 启动中...
echo ============================================
echo.

REM ---- 第1步：找一个能用的 Python（3.10~3.13，3.14 不兼容）----
set "PY="
if exist ".gwenv\Scripts\python.exe" (
    set "PY=%~dp0.gwenv\Scripts\python.exe"
    echo [√] 使用内置运行环境 .gwenv>> "%LOG%"
    echo [√] 使用内置运行环境（免安装依赖）
    goto :found_py
)

REM 常见安装位置逐个找
for %%P in (
    "C:\anaconda3\python.exe"
    "C:\Python313\python.exe"
    "C:\Python312\python.exe"
    "C:\Python311\python.exe"
    "C:\Python310\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
) do (
    if not defined PY (
        if exist %%~P (
            %%~P -c "import sys; sys.exit(0 if (3,10)<=sys.version_info[:2]<=(3,13) else 1)" >nul 2>&1
            if !errorlevel!==0 set "PY=%%~P"
        )
    )
)
if defined PY (
    echo [√] 找到 Python: !PY!>> "%LOG%"
    goto :found_py
)

REM py 启动器按版本找
for %%V in (3.13 3.12 3.11 3.10) do (
    if not defined PY (
        py -%%V --version >nul 2>&1
        if !errorlevel!==0 set "PY=py -%%V"
    )
)
if defined PY (
    echo [√] 找到 Python: !PY!>> "%LOG%"
    goto :found_py
)

REM PATH 里的 python，但 3.14 不能用
python --version >nul 2>&1 && set "PY=python"
if defined PY (
    python -c "import sys; sys.exit(0 if (3,10)<=sys.version_info[:2]<=(3,13) else 1)" >nul 2>&1
    if not !errorlevel!==0 (
        echo [错误] 你电脑默认的 Python 是 3.14，太新了，网关依赖暂时不支持。
        echo        已自动尝试其他位置，都没有找到 3.10~3.13 版本。
        echo.
        echo 解决方法：到 https://www.python.org/downloads/ 下载 Python 3.12，
        echo 安装时勾选 "Add Python to PATH"，装完重新双击本文件。
        echo.
        echo [错误] 默认 python 为 3.14，不兼容；未找到 3.10~3.13>> "%LOG%"
        pause
        exit /b 1
    )
    echo [√] 找到 Python: !PY!>> "%LOG%"
    goto :found_py
)

echo [错误] 没找到 Python（3.10~3.13）！
echo.
echo 解决方法：到 https://www.python.org/downloads/ 下载 Python 3.12，
echo 安装时务必勾选最下面的 "Add Python to PATH"，装完重新双击本文件。
echo.
echo [错误] 未找到 Python>> "%LOG%"
pause
exit /b 1

:found_py
echo [√] Python: !PY!

REM ---- 第2步：依赖（第一次自动装；内置运行环境已自带）----
if exist ".deps_ok" goto :deps_ready
if exist ".gwenv\Scripts\python.exe" (
    echo [√] 内置运行环境，无需安装依赖
    echo ok > ".deps_ok"
    goto :deps_ready
)
echo [*] 首次启动，自动安装依赖（1-3 分钟，请保持联网）...
%PY% -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple >> "%LOG%" 2>&1
if errorlevel 1 (
    echo [*] 清华源失败，换官方源再试一次...
    %PY% -m pip install -r requirements.txt >> "%LOG%" 2>&1
)
if errorlevel 1 (
    echo.
    echo [错误] 依赖安装失败！错误详情已写入 启动日志.txt，马上打开给你看。
    echo.
    echo [错误] 依赖安装失败>> "%LOG%"
    start "" "%LOG%"
    pause
    exit /b 1
)
echo ok > ".deps_ok"
echo [√] 依赖安装完成

:deps_ready
echo [√] 依赖就绪

REM ---- 第3步：端口检查（8046 被占用就顺延）----
:find_port
netstat -ano | findstr ":%PORT% " | findstr "LISTENING" >nul 2>&1
if errorlevel 1 goto :port_ok
set /a PORT+=1
if %PORT% GTR 8052 (
    echo [错误] 8046~8052 端口都被占用了，请关掉占用程序后重试。
    pause
    exit /b 1
)
goto :find_port

:port_ok
echo [√] 使用端口 %PORT%>> "%LOG%"
echo [√] 使用端口 %PORT%

REM ---- 第3.5步：管理员密钥（首次启动自动生成随机密钥）----
%PY% -c "from gateway.security.keygen import ensure_admin_key; ensure_admin_key()" >nul 2>&1
if exist "admin_key.txt" (
    set /p GWKEY=<"admin_key.txt"
    echo.
    echo [√] 管理员Key：!GWKEY!
    echo     （已保存到 admin_key.txt，登录管理后台时使用）
) else (
    echo [i] 未找到 admin_key.txt；请查看启动日志，或显式配置 ADMIN_MASTER_KEY。
    echo     仅 GATEWAY_DEV_BYPASS=1 开发模式才使用默认管理员 Key。
)

REM ---- 第4步：启动服务 + 就绪后自动打开浏览器 ----
echo.
echo 正在启动服务，浏览器会自动打开（约 5-10 秒）...
echo 关闭本窗口 = 停止网关
echo.

REM 后台辅助进程：轮询健康接口，就绪后打开浏览器；失败则标记
start "" /min cmd /c "call "%~dp0浏览器辅助.bat" %PORT%"
echo   监听地址：%GATEWAY_HOST%（要在局域网访问，请先 set GATEWAY_HOST=0.0.0.0 并启用 HTTPS）
echo   如果浏览器没有自动弹出，请手动打开：http://127.0.0.1:%PORT%/admin-ui/
echo.

REM 前台运行服务，日志同时落盘
set "GATEWAY_PORT=%PORT%"
%PY% -m gateway.server >> "%LOG%" 2>&1

echo.
echo ============================================
echo   网关已停止。
echo   如果刚才浏览器没打开，说明启动出错了，
echo   正在打开日志给你看（也可自己打开"启动日志.txt"）...
echo ============================================
start "" "%LOG%"
pause
endlocal
