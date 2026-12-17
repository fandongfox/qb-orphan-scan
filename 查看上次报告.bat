@echo off
title 查看上次扫描报告
cd /d "%~dp0"
if not exist "qb_orphan_report.html" (
    echo.
    echo   还没生成过报告。请先运行「一键扫描.bat」并完成一次扫描。
    echo.
    pause
    exit /b 1
)
start "" "qb_orphan_report.html"
