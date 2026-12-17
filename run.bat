@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo.
echo ============================================
echo  API 安全审计工具  v2.3
echo ============================================
echo.

rem 解释器选择顺序（源码优先）：项目虚拟环境 -> py 启动器 -> PATH 的 python -> 打包 exe
rem 优先走源码：可选依赖（schemathesis 等）只有在 Python 环境里装上才能启用，
rem exe 是给没装 Python 的机器的降级方案，扫描判定逻辑与源码完全一致。
set "PYEXE="
set "PYARG="
set "EXE="

if exist "%~dp0.venv\Scripts\python.exe" set "PYEXE=%~dp0.venv\Scripts\python.exe"

if not defined PYEXE (
    py -3 -c "import sys" >nul 2>&1
    if not errorlevel 1 (
        set "PYEXE=py"
        set "PYARG=-3"
    )
)

if not defined PYEXE (
    python -c "import sys" >nul 2>&1
    if not errorlevel 1 set "PYEXE=python"
)

if defined PYEXE (
    echo 启动器: Python 源码（%PYEXE% %PYARG%）
    echo.
    if not exist "%~dp0config.json" (
        echo 尚未发现 config.json，先启动初始化向导：
        "%PYEXE%" %PYARG% audit.py init
    )
    "%PYEXE%" %PYARG% audit.py %*
    echo.
    pause
    exit /b 0
)

rem 没有 Python 才回退到打包 exe
if exist "%~dp0dist\audit-tool.exe" set "EXE=%~dp0dist\audit-tool.exe"
if not defined EXE if exist "%~dp0audit-tool.exe" set "EXE=%~dp0audit-tool.exe"

if defined EXE (
    echo 启动器: 打包 exe（%EXE%）
    echo 提示: 未检测到 Python，使用 exe 降级运行；装 schemathesis 等可选依赖请用源码版。
    echo.
    if not exist "%~dp0config.json" (
        echo 尚未发现 config.json，先启动初始化向导：
        "%EXE%" init
    )
    "%EXE%" %*
    echo.
    pause
    exit /b 0
)

echo [错误] 未找到打包 exe，也未找到可用的 Python 解释器。
echo        请安装 Python 3.8+ 并确保其在 PATH 中（推荐），或使用带 exe 的发布包。
echo.
pause
exit /b 1
