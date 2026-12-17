@echo off
title 重配 qBittorrent 连接信息
cd /d "%~dp0"
set "PY="
if defined PYTHON if exist "%PYTHON%" set "PY=%PYTHON%"
if not defined PY where python >nul 2>&1 && (
    for /f "delims=" %%i in ('where python 2^>nul') do (
        echo %%i | findstr /i "WindowsApps" >nul
        if errorlevel 1 if not defined PY set "PY=%%i"
    )
)
if not defined PY if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"
if not defined PY (
    echo.
    echo   没找到 Python。请先运行「一键扫描.bat」自动下载，或手动安装 Python 3.8+。
    echo.
    pause
    exit /b 1
)
"%PY%" qb_orphan_scan.py --reconfig
pause
