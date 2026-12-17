#!/usr/bin/env bash
# macOS / Linux 用户一键启动
set -e
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
    echo
    echo "============================================"
    echo "  未检测到 python3"
    echo "============================================"
    echo "  macOS:  brew install python3"
    echo "  Ubuntu/Debian:  sudo apt install python3"
    echo "  或自行到 https://www.python.org/downloads/ 安装"
    echo
    read -p "按回车退出..."
    exit 1
fi

PY=${PYTHON:-python3}

echo
echo "============================================"
echo "  qBittorrent 孤儿文件扫描器"
echo "============================================"
echo "  第一次运行会请你输入 qB Web UI 的"
echo "  地址、用户名、密码，之后会自动记住。"
echo "============================================"
echo

"$PY" "./qb_orphan_scan.py" "$@"
echo
if [ -f "qb_orphan_report.html" ]; then
    echo "  报告已生成：$(pwd)/qb_orphan_report.html"
    case "$(uname -s)" in
        Darwin) open "qb_orphan_report.html" ;;
        Linux)  xdg-open "qb_orphan_report.html" 2>/dev/null || echo "请手动打开 qb_orphan_report.html" ;;
    esac
fi
echo
read -p "按回车退出..."