@echo off
chcp 65001 >nul 2>&1
setlocal
set "PORT=%~1"
if "%PORT%"=="" set "PORT=8046"
set "HLOG=%~dp0浏览器辅助.log"

REM 读管理员 Key（有就带上，打开页面即自动登录；放在 URL 的 # 片段里，不会进服务器日志）
set "KEY="
if exist "%~dp0admin_key.txt" set /p KEY=<"%~dp0admin_key.txt"
set "URL=http://127.0.0.1:%PORT%/admin-ui/"
if not "%KEY%"=="" set "URL=%URL%#key=%KEY%"

set /a N=0
:wait
set /a N+=1
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 -Uri 'http://127.0.0.1:%PORT%/health'; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>&1
if %errorlevel%==0 goto open
if %N% GEQ 15 goto timeout
ping -n 3 127.0.0.1 >nul 2>&1
goto wait

:timeout
echo [!] 服务 60 秒内未就绪，仍尝试打开浏览器>> "%HLOG%" 2>nul

:open
start "" "%URL%"
if errorlevel 1 explorer "%URL%"
if errorlevel 1 start "" msedge "%URL%"
echo [√] 已请求浏览器打开 http://127.0.0.1:%PORT%/admin-ui/>> "%HLOG%" 2>nul
powershell -NoProfile -Command "$s=New-Object -ComObject WScript.Shell; for($i=0;$i -lt 8;$i++){ Start-Sleep -Milliseconds 500; if($s.AppActivate('AI Gateway')){ break } }" >nul 2>&1
exit /b 0
