@echo off
title qBittorrent 孤儿文件扫描器 - 桌面窗口版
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
"%PY%" -c "import tkinter" 2>nul
if errorlevel 1 (
    echo.
    echo   你的 Python 没装 tkinter，自动回退到网页界面。
    echo.
    timeout /t 2 >nul
    call "%~dp0一键扫描.bat"
    exit /b 0
)
start "" "%PY%" qb_orphan_gui.py
