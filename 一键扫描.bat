@echo off
title qBittorrent 孤儿文件扫描器 - 网页界面
cd /d "%~dp0"

rem ============================================================
rem  qBittorrent 孤儿文件扫描器 - 一键启动（浏览器界面）
rem  双击后自动打开浏览器，按页面提示操作即可。
rem  没有 Python 时会自动下载便携版到本目录 python\（约 10MB，需联网一次）。
rem ============================================================

rem ---------- 1. 探测 Python ----------
set "PY="

rem 1) 环境变量 PYTHON 指向的 python.exe
if defined PYTHON if exist "%PYTHON%" set "PY=%PYTHON%"

rem 2) PATH 里的 python / python3，跳过微软商店假 python（路径含 WindowsApps）
if not defined PY where python >nul 2>&1 && (
    for /f "delims=" %%i in ('where python 2^>nul') do (
        echo %%i | findstr /i "WindowsApps" >nul
        if errorlevel 1 if not defined PY set "PY=%%i"
    )
)
if not defined PY where python3 >nul 2>&1 && (
    for /f "delims=" %%i in ('where python3 2^>nul') do (
        echo %%i | findstr /i "WindowsApps" >nul
        if errorlevel 1 if not defined PY set "PY=%%i"
    )
)

rem 3) 脚本同目录 python\python.exe（自动下载的便携版 / 绿色版自带）
if not defined PY if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"

if not defined PY goto :no_py

rem ---------- 2. 自检 ----------
"%PY%" -c "import sys;sys.path.insert(0,'.');import qb_orphan_web" 2>"%TEMP%\_qbo_err.txt"
if errorlevel 1 goto :selffail
del "%TEMP%\_qbo_err.txt" >nul 2>&1

rem ---------- 3. 启动：优先 pythonw（不弹黑窗）----------
set "PYW="
for %%i in ("%PY%") do if exist "%%~dpipythonw.exe" set "PYW=%%~dpipythonw.exe"
if not defined PYW set "PYW=%PY%"

echo.
echo   ============================================
echo    正在启动，浏览器会自动打开
echo   ============================================
echo.
echo    没弹出浏览器就等两秒，或看看任务栏
echo    用完记得在页面底部点「退出程序」
echo    这个黑窗口可以直接关掉，不影响使用
echo.
start "" "%PYW%" qb_orphan_web.py
timeout /t 3 >nul
exit /b 0

:no_py
echo.
echo   ============================================
echo    没找到 Python，准备自动下载便携版
echo   ============================================
echo.
echo   从 python.org 下载约 10MB，存到本目录 python\ 子目录。
echo   只需下载一次，之后离线可用，不会污染你的系统。
echo.
echo   现在开始下载...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ProgressPreference='SilentlyContinue'; ^
     [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]Tls12; ^
     $url='https://www.python.org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip'; ^
     $dst=Join-Path '%~dp0' 'python'; ^
     if (Test-Path (Join-Path $dst 'python.exe')) { Write-Host '[OK] already-installed'; exit 0 }; ^
     New-Item -ItemType Directory -Force -Path $dst | Out-Null; ^
     $zip=Join-Path $env:TEMP 'py3127_embed.zip'; ^
     try { Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -ErrorAction Stop } ^
     catch { Write-Host ('[FAIL] download-error: ' + $_.Exception.Message); exit 1 }; ^
     Expand-Archive -Path $zip -DestinationPath $dst -Force; ^
     Remove-Item $zip -Force; ^
     $pth=Join-Path $dst 'python312._pth'; ^
     if (Test-Path $pth) { (Get-Content $pth) -replace '^#import site','import site' | Set-Content $pth }; ^
     Write-Host ('[OK] installed: ' + (Join-Path $dst 'python.exe'))"

if errorlevel 1 goto :install_fail
echo.

rem 重新探测
if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"
if not defined PY goto :install_fail

"%PY%" -c "import sys;sys.path.insert(0,'.');import qb_orphan_web" 2>"%TEMP%\_qbo_err.txt"
if errorlevel 1 goto :selffail
del "%TEMP%\_qbo_err.txt" >nul 2>&1

set "PYW="
for %%i in ("%PY%") do if exist "%%~dpipythonw.exe" set "PYW=%%~dpipythonw.exe"
if not defined PYW set "PYW=%PY%"

echo.
echo   ============================================
echo    下载完成，正在启动
echo   ============================================
echo.
start "" "%PYW%" qb_orphan_web.py
timeout /t 3 >nul
exit /b 0

:install_fail
echo.
echo   ============================================
echo    自动下载失败
echo   ============================================
echo.
echo   请手动安装 Python：
echo   1. 打开 https://www.python.org/downloads/
echo   2. 下载 Python 3.8 或更高版本
echo   3. 安装时务必勾选 "Add python.exe to PATH"
echo   4. 装完重新双击本文件
echo.
echo   或者已经有 Python 但不在 PATH 里：
echo   设环境变量 PYTHON 指向 python.exe 的完整路径。
echo.
pause
exit /b 1

:selffail
echo.
echo   ============================================
echo    程序自检失败，错误详情如下
echo   ============================================
echo.
type "%TEMP%\_qbo_err.txt"
echo.
pause
exit /b 1
