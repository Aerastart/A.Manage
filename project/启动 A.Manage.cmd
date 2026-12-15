@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo [A.Manage] 未找到 Node.js 22 或更新版本，请先安装并配置 PATH。
  pause
  exit /b 1
)
node -e "process.exit(Number(process.versions.node.split('.')[0]) >= 22 ? 0 : 1)"
if errorlevel 1 (
  echo [A.Manage] 需要 Node.js 22 或更新版本。
  pause
  exit /b 1
)
node src\launcher.js
if errorlevel 1 pause
