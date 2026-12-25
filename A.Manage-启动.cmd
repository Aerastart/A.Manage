@echo off
chcp 65001 >nul
setlocal
set "MODE_ARGS="
set "NONINTERACTIVE=0"
:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--check" (
 set "MODE_ARGS=%MODE_ARGS% --check"
 set "NONINTERACTIVE=1"
 shift /1
 goto parse_args
)
if /i "%~1"=="--no-browser" (
 set "MODE_ARGS=%MODE_ARGS% --no-browser"
 set "NONINTERACTIVE=1"
 shift /1
 goto parse_args
)
echo [A.Manage] 用法: A.Manage-启动.cmd [--check] [--no-browser]
exit /b 2
:args_done
cd /d "%~dp0project" || exit /b 1
if not defined NODE_EXE set "NODE_EXE=E:\AI\Environment\NodeJS22\node.exe"
if not defined A_MANAGE_DATA_DIR set "A_MANAGE_DATA_DIR=E:\AI\data\Projects\A.Manage"
set "A_MANAGE_HOST=127.0.0.1"
if not defined A_MANAGE_PORT set "A_MANAGE_PORT=4178"
if not exist "%NODE_EXE%" (
 echo [A.Manage] Node.js 不存在: %NODE_EXE%
 if "%NONINTERACTIVE%"=="0" pause
 exit /b 1
)
if not exist "%~dp0project\src\launcher.js" (
 echo [A.Manage] 缺少启动器源码
 if "%NONINTERACTIVE%"=="0" pause
 exit /b 1
)
if not exist "%A_MANAGE_DATA_DIR%" (
 echo [A.Manage] 项目数据目录不存在: %A_MANAGE_DATA_DIR%
 echo 请先核验本项目数据目录，启动器不会自动修改其他路径。
 if "%NONINTERACTIVE%"=="0" pause
 exit /b 1
)
"%NODE_EXE%" "%~dp0project\src\launcher.js" %MODE_ARGS%
set "EXIT_CODE=%ERRORLEVEL%"
echo.
echo === A.Manage 启动器报告 ===
echo 工程目录: %~dp0project
echo 数据目录: %A_MANAGE_DATA_DIR%
echo 退出码: %EXIT_CODE%
echo === 报告结束 ===
if not "%EXIT_CODE%"=="0" if "%NONINTERACTIVE%"=="0" pause
exit /b %EXIT_CODE%
