@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo.
echo ============================================
echo  API 安全审计工具
echo ============================================
echo.

rem 解释器选择顺序：项目虚拟环境 -> py 启动器 -> PATH 中的 python
rem 不依赖 PATH 里裸的 python，避免多版本环境或已卸载残留导致跑错解释器
set "PYEXE="
set "PYARG="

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
    echo [错误] 未找到可用的 Python 解释器。
    echo        请安装 Python 3.8 及以上版本，并确保其在 PATH 中。
    echo.
    pause
    exit /b 1
)

echo 解释器: %PYEXE% %PYARG%
echo.
"%PYEXE%" %PYARG% audit.py %*
echo.
pause
