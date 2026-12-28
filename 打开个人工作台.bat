@echo off
chcp 65001 >nul
setlocal EnableExtensions
set "PORT=%~1"
if not defined PORT set "PORT=8046"
curl.exe -s -o nul --max-time 3 "http://127.0.0.1:%PORT%/health"
if errorlevel 1 (
  echo.
  echo [!] 网关似乎还没有启动（http://127.0.0.1:%PORT%/health 未响应）。
  echo     请先双击「启动网关.bat」，等浏览器打开管理后台后，再双击本文件。
  echo     如果启动时端口被占用，启动窗口会显示实际端口；可运行：
  echo         打开个人工作台.bat 8047
  echo.
  pause
  exit /b 1
)
echo 正在打开「我的 MCP 工作台」：http://127.0.0.1:%PORT%/ui/
start "" "http://127.0.0.1:%PORT%/ui/"
