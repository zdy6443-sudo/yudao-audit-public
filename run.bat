@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo.
echo ============================================
echo  API 安全审计工具  v2.3
echo ============================================
echo.

rem 解释器/exe 选择顺序：打包 exe -> 项目虚拟环境 -> py 启动器 -> PATH 的 python
set "EXE="
set "PYEXE="
set "PYARG="

if exist "%~dp0dist\audit-tool.exe" set "EXE=%~dp0dist\audit-tool.exe"
if not defined EXE if exist "%~dp0audit-tool.exe" set "EXE=%~dp0audit-tool.exe"

if defined EXE (
    echo 启动器: %EXE%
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

if not defined PYEXE (
    echo [错误] 未找到 exe，也未找到可用的 Python 解释器。
    echo        源码版请安装 Python 3.8+ 并确保其在 PATH 中。
    echo.
    pause
    exit /b 1
)

echo 解释器: %PYEXE% %PYARG%
echo.
if not exist "%~dp0config.json" (
    echo 尚未发现 config.json，先启动初始化向导：
    "%PYEXE%" %PYARG% audit.py init
)
"%PYEXE%" %PYARG% audit.py %*
echo.
pause
