#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
qBittorrent 孤儿文件扫描器 —— 网页界面版

启动后会自动打开浏览器，界面就是一张网页：填 qB 地址 → 勾目录 → 扫描 →
勾选 → 移到回收站 / 导出脚本 / 生成报告。

为什么用网页界面而不是桌面窗口：
  - Python 自带的 tkinter 经常被精简掉（很多发行版 / 托管环境没有），
    Web 版只用标准库 http.server，任何 Python 3.8+ 都能跑。
  - 只监听 127.0.0.1，外部访问不到，不需要装任何第三方包。

用法：
  python qb_orphan_web.py            # 默认 18100 端口，端口被占会自动顺延
  python qb_orphan_web.py --port 8088
  python qb_orphan_web.py --no-browser   # 不自动开浏览器，自己访问打印出的地址
"""

import io
import json
import os
import queue
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

if sys.stdout is None:
    sys.stdout = io.StringIO()
if sys.stderr is None:
    sys.stderr = io.StringIO()

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import qb_orphan_scan as core  # noqa: E402

IS_WIN = os.name == "nt"
TOKEN = secrets.token_hex(16)
CFG_PATH = core.config_path()


# ============================== 回收站 ==============================

def to_trash(path):
    """移到回收站。成功返回 None，失败返回错误说明。"""
    path = os.path.abspath(path)
    lp = core._lp(path)          # Windows 长路径前缀，绕过 MAX_PATH 260
    if not os.path.exists(lp):
        return None

    if IS_WIN:
        import ctypes
        from ctypes import wintypes

        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT),
                        ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
                        ("fFlags", ctypes.c_uint16),
                        ("fAnyOperationsAborted", wintypes.BOOL),
                        ("hNameMappings", ctypes.c_void_p),
                        ("lpszProgressTitle", wintypes.LPCWSTR)]

        FO_DELETE = 3
        FLAGS = 0x0040 | 0x0010 | 0x0400 | 0x0004  # ALLOWUNDO|NOCONF|NOERR|SILENT

        def _shfo(src):
            op = SHFILEOPSTRUCTW()
            op.hwnd = None
            op.wFunc = FO_DELETE
            op.pFrom = src + "\0\0"
            op.pTo = None
            op.fFlags = FLAGS
            ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))

        # 先按长路径删；个别系统/网络盘不认长路径前缀，失败再退回普通路径
        try:
            _shfo(lp)
        except Exception as e:
            if not os.path.exists(lp):
                return None
            return str(e)
        if os.path.exists(lp):
            try:
                _shfo(path)
            except Exception:
                pass
        # 该 API 删除成功也常返回非 0（rc=2），只能以文件是否还在为准
        return None if not os.path.exists(lp) else "系统拒绝删除（可能文件被占用）"

    # macOS / Linux：挪到回收站目录
    try:
        home = os.path.expanduser("~")
        if sys.platform == "darwin":
            trash = os.path.join(home, ".Trash")
        else:
            trash = os.path.join(home, ".local", "share", "Trash", "files")
        os.makedirs(trash, exist_ok=True)
        dst = os.path.join(trash, os.path.basename(path) + "-" + str(int(time.time())))
        os.rename(path, dst)
        return None
    except Exception as e:
        return str(e)


def trash_quota(drive):
    """Windows 回收站配额（字节），查不到返回 None"""
    if not IS_WIN or not drive:
        return None
    import winreg
    drive = drive[:2].upper() + "\\"
    import ctypes
    buf = ctypes.create_unicode_buffer(64)
    try:
        if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(drive, buf, 64):
            return None
    except Exception:
        return None
    guid = buf.value.rstrip("\\")
    try:
        k = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume")
    except OSError:
        return None
    try:
        for i in range(winreg.QueryInfoKey(k)[0]):
            sub = winreg.EnumKey(k, i)
            if sub.lower() not in guid.lower():
                continue
            try:
                sk = winreg.OpenKey(k, sub)
                val, _ = winreg.QueryValueEx(sk, "MaxCapacity")
                return int(val) * 1024 * 1024
            except OSError:
                return None
    except OSError:
        pass
    return None


def trash_used(drive):
    rb = os.path.join(drive[:2] + os.sep, "$RECYCLE.BIN") if IS_WIN else ""
    if not rb or not os.path.isdir(rb):
        return 0
    tot = 0
    for dp, _, fn in os.walk(rb, onerror=lambda e: None):
        for f in fn:
            try:
                tot += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return tot


def writable_dir():
    """报告/脚本该写到哪：优先程序目录，不可写则退回桌面 / HOME"""
    cands = [_HERE, os.path.join(os.path.expanduser("~"), "Desktop"),
             os.path.expanduser("~"), os.environ.get("TEMP", "")]
    for d in cands:
        if not d or not os.path.isdir(d):
            continue
        try:
            t = os.path.join(d, ".__wtest")
            with open(t, "w") as f:
                f.write("x")
            os.remove(t)
            return d
        except Exception:
            continue
    return os.getcwd()


def build_export(items):
    """根据孤儿行生成导出脚本（纯函数，便于单测）。

    Windows：PowerShell + `Remove-Item -LiteralPath`。每个孤儿先按 _lp() 生成的
    「全反斜杠长路径」删除（可删 >260 字符）；若运行环境有删除守卫拦下长路径，
    再回退到普通绝对路径（≤260 字符仍可删），并在末尾如实标出未删除项，
    避免「假成功」。POSIX：`rm -rf`。
    返回 {"text": 脚本文本, "filename": 文件名}。
    """
    if IS_WIN:
        lines = [
            "# qBittorrent 孤儿文件清理脚本（PowerShell · 支持 >260 字符长路径）",
            "# 由工具生成，请逐条核对后再执行；只删你勾选的孤儿，删除不可逆。",
            "# 用法：右键本文件 →「使用 PowerShell 运行」；或在 PowerShell 中执行：",
            '#   powershell -NoProfile -ExecutionPolicy Bypass -File "<本脚本路径>"',
            "",
            "# 每条命令：优先用长路径前缀删；若被环境拦截，回退普通绝对路径。",
            "function RmOrphan($lp, $plain) {",
            "  try { Remove-Item -LiteralPath $lp -Recurse -Force -ErrorAction Stop } catch {}",
            "  if ($plain -ne $lp) {",
            "    try { Remove-Item -LiteralPath $plain -Recurse -Force -ErrorAction Stop } catch {}",
            "  }",
            "  if (Test-Path -LiteralPath $lp) {",
            "    Write-Host ('未删除：' + $lp) -ForegroundColor Yellow",
            "  }",
            "}",
            "",
        ]
        for r in items:
            lp = r.get("lp") or core._lp(r["path"])
            plain = core._unlp(lp)
            lines.append("RmOrphan %s %s" % (core.ps_quote(lp), core.ps_quote(plain)))
        lines += ["", "Write-Host '清理完成。' -ForegroundColor Green",
                  "Read-Host '按回车键关闭'"]
        return {"text": "\n".join(lines) + "\n", "filename": "清理孤儿文件.ps1"}

    lines = ["#!/bin/bash",
             "# qBittorrent 孤儿文件清理 —— 由工具生成，请核对后再执行",
             "set -u"]
    for r in items:
        lines.append('rm -rf "%s"' % r["path"])
    lines.append('echo "清理完成。"')
    return {"text": "\n".join(lines) + "\n", "filename": "clean_orphans.sh"}


# ============================== 全局状态 ==============================

class Cancel(Exception):
    pass


class State:
    def __init__(self):
        self.cfg = core.load_config(CFG_PATH)
        self.qb = None
        self.ver = ""
        self.sd, self.sf, self.missing = set(), set(), []
        self.seed_index = {}
        self.nseed = 0
        self.roots = []
        self.rows = []
        self.scanned = False
        self.cancel = False
        self.task = {"running": False, "stage": "", "cur": 0, "total": 0,
                     "msg": "", "done": False, "pct": 0}
        self.last_error = ""

    def set_task(self, **kw):
        self.task.update(kw)

    # ---- 结果分组：孤儿（可删） / 已辅种（只读，绝不可删） ----
    @property
    def orphans(self):
        return [r for r in self.rows if not r.get("seeds")]

    @property
    def covers(self):
        return [r for r in self.rows if r.get("seeds")]


S = State()


# ============================== 后台任务 ==============================

def t_connect(host, user, pwd):
    try:
        qb = core.QBClient(host, user, pwd)
        qb.login()
        ver = qb.version()
        ts = qb.torrents()
        sd, sf, missing = core.seed_paths(ts)
        S.qb, S.ver = qb, ver
        S.sd, S.sf, S.missing = sd, sf, missing
        S.seed_index = core.seed_index(ts)
        S.nseed = len(ts)
        S.cfg.update({"host": host, "user": user, "password": pwd})
        core.save_config(CFG_PATH, S.cfg)
        S.set_task(running=False, done=True, stage="connected", msg="")
    except core.QBError as e:
        S.last_error = str(e)
        S.set_task(running=False, done=True, stage="error", msg=str(e))
    except Exception:
        S.last_error = traceback.format_exc()
        S.set_task(running=False, done=True, stage="error",
                   msg=traceback.format_exc()[-500:])


def t_scan(roots, min_mb, depth):
    S.cancel = False
    S.set_task(running=True, stage="walk", cur=0, total=0, msg="", done=False)
    try:
        def prog(stage, cur, total, msg=""):
            if S.cancel:
                raise Cancel()
            S.set_task(stage=stage, cur=cur, total=total, msg=msg,
                       pct=(cur / total * 100) if total else 0)

        rows = core.scan(roots, S.sd, S.sf, min_mb * 1024 * 1024,
                         progress=prog, seed_index=S.seed_index)
        rows = core.classify(rows)
        S.rows = rows
        S.scanned = True
        S.set_task(running=False, done=True, stage="done", pct=100, msg="")
    except Cancel:
        S.set_task(running=False, done=True, stage="cancelled", msg="")
    except Exception:
        S.last_error = traceback.format_exc()
        S.set_task(running=False, done=True, stage="error",
                   msg=traceback.format_exc()[-500:])


def t_delete(paths):
    S.cancel = False
    n = len(paths)
    S.set_task(running=True, stage="delete", cur=0, total=n, msg="", done=False)
    ok, fail, freed = 0, [], 0
    size_of = {r["path"]: r["size"] for r in S.rows}
    for i, p in enumerate(paths):
        if S.cancel:
            break
        S.set_task(cur=i, total=n, msg=p, pct=(i / n * 100) if n else 0)
        err = to_trash(p)
        if err:
            fail.append({"path": p, "err": err})
        else:
            ok += 1
            freed += size_of.get(p, 0)
    gone = {p.lower() for p in paths}
    S.rows = [r for r in S.rows if r["path"].lower() not in gone]
    S.set_task(running=False, done=True, stage="deleted", pct=100,
               msg=json.dumps({"ok": ok, "fail": fail, "freed": freed},
                              ensure_ascii=False))


# ============================== HTTP ==============================

class H(BaseHTTPRequestHandler):
    server_version = "qbOrphan/1.0"

    # 日志保留（写到 stderr）：出问题时这是唯一的排查线索
    def log_message(self, fmt, *args):
        try:
            sys.stderr.write("[web] " + (fmt % args) + "\n")
            sys.stderr.flush()
        except Exception:
            pass

    # ---- helpers ----
    def _send(self, code, body=b"", ctype="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # 浏览器刷新/关闭导致客户端强制断开，属正常情况，静默忽略
            pass

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def _body(self):
        ln = int(self.headers.get("Content-Length") or 0)
        if not ln:
            return {}
        raw = self.rfile.read(ln)
        # 正常浏览器一定发 UTF-8；gbk/latin-1 只是给手工调用（含中文路径）兜底
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                return json.loads(raw.decode(enc))
            except Exception:
                continue
        return {}

    def _auth(self):
        return self.headers.get("X-Token") == TOKEN

    # ---- GET ----
    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            self._send(200, PAGE.replace("__TOKEN__", TOKEN),
                       "text/html; charset=utf-8")
            return
        if p == "/api/hello":
            # 不需要 token：给「重复启动」探测用，用来确认对方确实是自己
            self._json({"app": "qb-orphan", "port": self.server.server_address[1]})
            return
        if not self._auth():
            self._json({"error": "unauthorized"}, 403)
            return
        if p == "/api/status":
            self._json({"task": S.task, "connected": bool(S.qb),
                        "ver": S.ver, "seeds": S.nseed,
                        "paths": len(S.sd) + len(S.sf),
                        "lastError": S.last_error})
        elif p == "/api/results":
            total = sum(r["size"] for r in S.orphans)
            clean = sum(r["size"] for r in S.orphans
                        if r.get("advice") != "保留")
            self._json({"rows": S.rows, "missing": [
                {"name": n, "path": x} for n, x in S.missing[:300]],
                "total": total, "clean": clean,
                "nOrphan": len(S.orphans), "nCover": len(S.covers),
                "nMissing": len(S.missing),
                "xstat": core.cross_seed_stats(S.covers),
                "sites": sorted({s for r in S.covers
                                 for s in (r.get("sites") or [])})})
        elif p == "/api/config":
            self._json({"host": S.cfg.get("host", "http://127.0.0.1:8081"),
                        "user": S.cfg.get("user", "admin"),
                        "password": S.cfg.get("password", ""),
                        "roots": S.cfg.get("roots", []),
                        "minSize": S.cfg.get("min_size", 0),
                        "depth": S.cfg.get("depth", 1)})
        elif p == "/api/volumes":
            self._json({"volumes": core.list_volumes()})
        elif p == "/api/sites":
            # 站点视角：只看连接结果（种子列表），不需要扫描磁盘
            if not S.seed_index:
                self._json({"sites": [], "npath_total": 0, "nsites": 0,
                            "error": "请先连接 qBittorrent"})
                return
            res = core.site_coverage(S.seed_index)
            site = (parse_qs(urlparse(self.path).query).get("site") or [""])[0]
            if site:
                res["detail"] = core.site_detail(S.seed_index, site)
                res["detail_site"] = site
            self._json(res)
        elif p == "/api/ls":
            q = urlparse(self.path).query
            path = ""
            if q.startswith("path="):
                path = unquote(q[5:])
            self._json(list_dir(path))
        else:
            self._send(404, b"not found", "text/plain")

    # ---- POST ----
    def do_POST(self):
        p = urlparse(self.path).path
        if not self._auth():
            self._json({"error": "unauthorized"}, 403)
            return
        b = self._body()

        if p == "/api/connect":
            host = (b.get("host") or "").strip().rstrip("/")
            if host and not host.startswith(("http://", "https://")):
                host = "http://" + host
            S.set_task(running=True, stage="connect", msg=host, done=False)
            S.last_error = ""
            threading.Thread(target=t_connect,
                             args=(host, b.get("user", "admin"),
                                   b.get("password", "")), daemon=True).start()
            self._json({"ok": True})

        elif p == "/api/roots":
            try:
                depth = int(b.get("depth", 1))
            except Exception:
                depth = 1
            seed_roots, blind_roots = core.detect_roots_ex(S.sd, S.sf, depth)
            det = core.merge_detect(seed_roots, blind_roots)
            seeded_vols = core.seeded_volume_keys(S.sd, S.sf)
            blind_paths = {str(b).lower() for _, items in blind_roots.items()
                           for b, _ in items}
            allp = list(S.sd) + list(S.sf)
            out = []
            nblind = 0
            for vol, items in sorted(det.items()):
                vol_seeded = vol.lower().rstrip(os.sep) + os.sep in seeded_vols
                for r, n in items:
                    cnt = sum(1 for x in allp
                              if x.lower().startswith(r.lower() + os.sep)
                              or os.path.dirname(x).lower() == r.lower())
                    blind = r.lower() in blind_paths
                    if blind:
                        nblind += 1
                    out.append({"path": r, "seeds": cnt, "blind": blind,
                                # 无种子卷的盲区、以及有种子卷上名字不像媒体资料的
                                # 盲区（如 E:\VMware / G:\360Downloads）默认不勾选，
                                # 避免误扫软件盘浪费时间、制造误报；像 E:\PT工具
                                # 含 pt hint 的仍默认勾选，保留「发现盲区」效果。
                                "suggest": blind and (
                                    not vol_seeded
                                    or not core.is_media_like(
                                        os.path.basename(str(r).rstrip(os.sep))))})
            ok = sum(1 for x in allp if os.path.exists(core._lp(x)))
            warn = ""
            if allp and ok / len(allp) < 0.5:
                warn = (f"{len(allp)} 个种子路径里只有 {ok} 个在这台电脑上存在。"
                        f"你连的 qB 可能跑在另一台机器（如 NAS）上，"
                        f"本机扫描会把所有文件都判成孤儿。")
            self._json({"roots": out, "warn": warn, "seeds": S.nseed,
                        "paths": len(allp), "ver": S.ver, "nblind": nblind})

        elif p == "/api/scan":
            roots = [core.norm(r) for r in b.get("roots", []) if os.path.isdir(core._lp(r))]
            if not roots:
                self._json({"error": "没有可扫描的目录"}, 400)
                return
            if not (S.sd or S.sf):
                self._json({"error": "请先连接 qBittorrent"}, 400)
                return
            try:
                minmb = float(b.get("minSize", 0))
            except Exception:
                minmb = 0.0
            S.roots = roots
            S.cfg.update({"roots": roots, "min_size": minmb,
                          "depth": int(b.get("depth", 1))})
            core.save_config(CFG_PATH, S.cfg)
            threading.Thread(target=t_scan,
                             args=(roots, minmb, int(b.get("depth", 1))),
                             daemon=True).start()
            self._json({"ok": True})

        elif p == "/api/cancel":
            S.cancel = True
            self._json({"ok": True})

        elif p == "/api/delete":
            paths = b.get("paths") or []
            # 安全底线：只接受「孤儿」（seeds == 0）路径，
            # 「已辅种」行即使被前端误传也一律拒绝。
            known = {r["path"].lower() for r in S.orphans}
            paths = [p for p in paths if p.lower() in known]
            if not paths:
                self._json({"error": "没有匹配到可删除的项（可能是标记为「已辅种」的路径）"}, 400)
                return
            # 二次校验：这些路径现在有没有被种子引用（可能在扫描之后又被加回 qB）
            blocked = []
            seedset = {x.lower() for x in list(S.sd) + list(S.sf)}
            for p in list(paths):
                pl = p.lower()
                if pl in seedset:
                    blocked.append(p)
                    paths.remove(p)
            if blocked:
                self._json({"error": "以下路径已被种子引用，已阻止删除：\n"
                                     + "\n".join(blocked[:10])}, 400)
                return
            threading.Thread(target=t_delete, args=(paths,), daemon=True).start()
            self._json({"ok": True})

        elif p == "/api/quota":
            by = {}
            for p in b.get("paths") or []:
                v = core.vol_root(p) or "?"
                by[v] = by.get(v, 0) + next(
                    (r["size"] for r in S.orphans if r["path"] == p), 0)
            out = []
            for v, size in by.items():
                q = trash_quota(v)
                free = max(0, (q or 0) - trash_used(v)) if q else None
                out.append({"vol": v, "size": size, "quota": q,
                            "free": free,
                            "overflow": bool(free is not None and size > free)})
            self._json({"vols": out})

        elif p == "/api/export":
            idx = {r["path"]: r for r in S.orphans}
            items = [idx[p] for p in (b.get("paths") or []) if p in idx]
            if not items:
                self._json({"error": "没有勾选任何项"}, 400)
                return
            self._json(build_export(items))

        elif p == "/api/report":
            if not S.scanned:
                self._json({"error": "还没有扫描过，先点「开始扫描」。\n"
                                    "（生成报告用的是最近一次扫描结果）"}, 400)
                return
            if not S.rows:
                self._json({"error": "最近一次扫描没有发现任何内容 —— 既然没扫到，"
                                     "就不用生成报告了。"}, 400)
                return
            out = os.path.join(writable_dir(), "qb_orphan_report.html")
            try:
                core.build_html(S.orphans, S.covers,
                                [{"name": n, "path": x} for n, x in S.missing],
                                S.cfg.get("host", ""), S.roots, S.nseed,
                                len(S.sd) + len(S.sf), out)
            except Exception as e:
                self._json({"error": f"生成失败：{e}"}, 500)
                return
            self._json({"path": out})

        elif p == "/api/open":
            p2 = b.get("path") or ""
            if not p2:
                self._json({"error": "空路径"}, 400)
                return
            folder = p2 if os.path.isdir(core._lp(p2)) else os.path.dirname(p2)
            try:
                if IS_WIN:
                    os.startfile(folder)
                elif sys.platform == "darwin":
                    subprocess.run(["open", folder])
                else:
                    subprocess.run(["xdg-open", folder])
                self._json({"ok": True})
            except Exception as e:
                self._json({"error": str(e)}, 500)

        elif p == "/api/quit":
            self._json({"ok": True})
            threading.Thread(target=shutdown, daemon=True).start()

        else:
            self._send(404, b"not found", "text/plain")


def list_dir(path):
    """列目录，供网页端的目录选择器使用"""
    try:
        if not path:
            return {"path": "", "parent": None,
                    "dirs": [{"name": v, "path": v} for v in core.list_volumes()]}
        path = os.path.normpath(path)
        if not os.path.isdir(core._lp(path)):
            return {"path": path, "parent": None, "dirs": [], "error": "目录不存在"}
        out = []
        for e in os.scandir(core._lp(path)):
            try:
                if not e.is_dir(follow_symlinks=False):
                    continue
                if e.name.startswith(".") or e.name.lower() in core.SKIP_NAMES:
                    continue
                # 展示给用户的路径要剥掉长路径前缀
                out.append({"name": e.name, "path": core._unlp(e.path)})
            except OSError:
                continue
        out.sort(key=lambda x: x["name"].lower())
        parent = os.path.dirname(path)
        if parent == path:
            parent = None
        return {"path": path, "parent": parent, "dirs": out}
    except PermissionError:
        return {"path": path, "parent": None, "dirs": [], "error": "没有访问权限"}
    except Exception as e:
        return {"path": path, "parent": None, "dirs": [], "error": str(e)}


SRV = {"httpd": None}


def shutdown():
    time.sleep(0.3)
    try:
        SRV["httpd"].shutdown()
    except Exception:
        pass


def find_existing(start=18100, tries=12):
    """已经有一个实例在跑就直接复用，避免重复双击留下多个后台进程"""
    import urllib.error
    import urllib.request
    for i in range(tries):
        p = start + i
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/hello" % p, timeout=0.4) as r:
                d = json.loads(r.read().decode("utf-8"))
            # 端口上可能是别的程序（比如恰好返回 403 的其它服务），必须核对身份
            if d.get("app") == "qb-orphan":
                return "http://127.0.0.1:%d/" % p
        except urllib.error.HTTPError:
            pass          # 对面上跑着别的 HTTP 服务，不是自己，继续找
        except Exception:
            continue
    return ""


def pick_port(start=18100, tries=40):
    for i in range(tries):
        p = start + i
        s = socket.socket()
        # 注意：Windows 上 SO_REUSEADDR 会让多个进程同时绑定同一端口（端口劫持），
        # 这里必须只靠「bind 失败就换下一个端口」来探测空闲端口。
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    return 0


# ============================== 页面 ==============================

PAGE = r"""
<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>qBittorrent 孤儿文件扫描器</title>
<style>
:root{
  --bg:#0d1117;
  --bg2:#161b2280;
  --card:rgba(22,27,34,0.65);
  --card-hi:rgba(30,36,46,0.85);
  --bd:rgba(240,246,252,0.08);
  --bd-hi:rgba(240,246,252,0.16);
  --tx:#e6edf3;--tx2:#cbd5e1;--dim:#7d8590;--dimmer:#6e7681;
  --acc:#2f81f7;--acc2:#58a6ff;--acc3:#a371f7;
  --ok:#3fb950;--ok2:#56d364;
  --warn:#d29922;--warn2:#e3b341;
  --danger:#f85149;--danger2:#ff7b72;
  --purple:#a371f7;--teal:#1abc9c;
  --shadow-sm:0 2px 8px rgba(0,0,0,0.25);
  --shadow-md:0 8px 28px rgba(0,0,0,0.35);
  --shadow-lg:0 20px 48px rgba(0,0,0,0.45);
  --shadow-acc:0 8px 24px rgba(47,129,247,0.35);
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;padding:0;scroll-behavior:smooth}
body{
  min-height:100vh;
  background:
    radial-gradient(at 15% 0%,rgba(99,102,241,0.18) 0%,transparent 45%),
    radial-gradient(at 85% 0%,rgba(168,85,247,0.12) 0%,transparent 45%),
    radial-gradient(at 50% 100%,rgba(20,184,166,0.08) 0%,transparent 45%),
    var(--bg);
  background-attachment:fixed;
  color:var(--tx);
  font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;
  padding:32px 28px 60px;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
}
.wrap{max-width:1200px;margin:0 auto}

/* ---------- hero ---------- */
.hero{
  position:relative;overflow:hidden;
  background:linear-gradient(135deg,rgba(99,102,241,0.18),rgba(168,85,247,0.12) 50%,rgba(20,184,166,0.08));
  border:1px solid rgba(99,102,241,0.25);
  border-radius:18px;padding:36px 36px 32px;
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
  box-shadow:var(--shadow-md);
  animation:fade-up .5s ease;
}
@keyframes fade-up{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
/* 顶部高光层：装饰用，压在内容之下 */
.hero::before{
  content:'';position:absolute;inset:0;pointer-events:none;border-radius:inherit;z-index:0;
  background:linear-gradient(180deg,rgba(255,255,255,0.06),transparent 30%);
}
/* 右上角方块 logo：与报告同款，缓慢持续旋转 + 圆角呼吸 */
.hero::after{
  content:'';position:absolute;top:22px;right:22px;width:48px;height:48px;
  background:url('data:image/png;base64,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') center/contain no-repeat;
  border-radius:0;box-shadow:none;
  filter:drop-shadow(0 0 10px rgba(249,115,22,.85)) drop-shadow(0 0 22px rgba(249,115,22,.45));
  transition:transform .5s cubic-bezier(.4,.7,.2,1);
  pointer-events:none;
}
.hero:hover::after{transform:scale(1.08) rotate(360deg)}
/* 无障碍：前庭敏感用户关闭动效 */
@media (prefers-reduced-motion:reduce){
  .hero::after,.hero:hover::after{transition:none;transform:none}
}
.hero .row{display:flex;align-items:center;gap:18px;flex-wrap:wrap;padding-right:58px}
.hero .logo{
  width:56px;height:56px;flex-shrink:0;border-radius:15px;
  background:linear-gradient(135deg,var(--acc),var(--acc3) 60%,var(--ok));
  box-shadow:0 12px 32px rgba(47,129,247,0.45);
  display:flex;align-items:center;justify-content:center;color:#fff;
  position:relative;
}
.hero .logo svg{width:28px;height:28px;position:relative;z-index:1}
.hero .txt{flex:1;min-width:240px;position:relative;z-index:1}
.hero h1{
  font-size:30px;font-weight:700;margin:0 0 8px;letter-spacing:-0.5px;
  background:linear-gradient(135deg,#fff,#c7d2fe);
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
}
.hero .lead{color:var(--dim);font-size:14px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.hero .lead .dotsep{width:3px;height:3px;background:var(--dimmer);border-radius:50%}
.hero .stats{display:flex;gap:22px;margin-top:18px;padding-top:18px;
  border-top:1px solid var(--bd);position:relative;z-index:1}
.hero .stat{display:flex;flex-direction:column;gap:2px}
.hero .stat .v{font-size:22px;font-weight:700;color:#fff;font-variant-numeric:tabular-nums;line-height:1.2}
.hero .stat .v .u{font-size:13px;color:var(--dim);font-weight:400;margin-left:3px}
.hero .stat .l{font-size:11px;color:var(--dimmer);letter-spacing:.5px;text-transform:uppercase}

.status{
  display:inline-flex;align-items:center;gap:8px;
  background:rgba(255,255,255,0.06);
  border:1px solid rgba(240,246,252,0.15);
  border-radius:999px;padding:7px 14px;font-size:12.5px;color:var(--tx2);
  position:relative;z-index:1;white-space:nowrap;backdrop-filter:blur(8px);
}
.status .dot{
  width:8px;height:8px;border-radius:50%;background:var(--dimmer);
  flex-shrink:0;transition:all .3s;
}
.status.on{border-color:rgba(63,185,80,0.4);background:rgba(63,185,80,0.14);color:#a7f3d0}
.status.on .dot{background:var(--ok);
  box-shadow:0 0 0 4px rgba(63,185,80,0.18);
  animation:pulse 1.8s infinite}
.status.err{border-color:rgba(248,81,73,0.4);background:rgba(248,81,73,0.14);color:#fecaca}
.status.err .dot{background:var(--danger);box-shadow:0 0 0 4px rgba(248,81,73,0.18)}
.status.work{border-color:rgba(210,153,34,0.4);background:rgba(210,153,34,0.14);color:#fde68a}
.status.work .dot{background:var(--warn);animation:pulse 1.2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.45}}

/* ---------- section ---------- */
.section{
  background:var(--card);border:1px solid var(--bd);
  border-radius:18px;padding:22px 24px;margin-top:18px;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  box-shadow:var(--shadow-sm);
  animation:fade-up .5s ease;animation-fill-mode:both;
}
.section:nth-of-type(2){animation-delay:.05s}
.section:nth-of-type(3){animation-delay:.1s}
.section .hd{display:flex;align-items:center;gap:12px;margin-bottom:18px}
.section .num{
  width:28px;height:28px;flex-shrink:0;border-radius:10px;
  background:linear-gradient(135deg,var(--acc),var(--acc3));
  color:#fff;font-size:12.5px;font-weight:700;
  display:flex;align-items:center;justify-content:center;
  box-shadow:0 4px 14px rgba(47,129,247,0.35);
}
.section .ico{width:20px;height:20px;color:var(--acc2);flex-shrink:0}
.section .ico svg{width:20px;height:20px}
.section h2{font-size:15.5px;font-weight:600;margin:0;letter-spacing:.2px}
.section .hd .tail{margin-left:auto;font-size:12px;color:var(--dim);
  background:rgba(47,129,247,0.12);padding:4px 11px;border-radius:20px;
  border:1px solid rgba(47,129,247,0.22)}

/* ---------- form ---------- */
.row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.field{display:flex;flex-direction:column;gap:5px;flex:0 0 auto}
.field.grow{flex:1 1 200px;min-width:160px}
.field label{font-size:11.5px;color:var(--dim);letter-spacing:.4px;padding-left:2px;
  display:flex;align-items:center;gap:5px}
input[type=text],input[type=password],select,textarea{
  background:rgba(13,17,23,0.55);border:1px solid var(--bd);color:var(--tx);
  border-radius:10px;padding:10px 13px;font-size:13px;font-family:inherit;
  transition:border-color .18s,box-shadow .18s,background .18s;
  width:100%;
}
input:hover,select:hover,textarea:hover{border-color:var(--bd-hi)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--acc);
  box-shadow:0 0 0 3px rgba(47,129,247,0.18);background:rgba(13,17,23,0.7)}
input[type=text].w1{min-width:240px;width:280px}
input[type=password]{width:160px}
input[type=text].w2{width:78px;text-align:center}

/* ---------- buttons ---------- */
.btn{
  border:0;border-radius:10px;padding:10px 18px;font-size:13px;cursor:pointer;
  font-family:inherit;font-weight:500;color:#fff;
  background:linear-gradient(135deg,var(--acc),var(--acc3));
  box-shadow:0 4px 14px rgba(47,129,247,0.3);
  transition:transform .15s,box-shadow .2s,filter .18s;
  display:inline-flex;align-items:center;gap:7px;line-height:1;
  position:relative;overflow:hidden;
}
.btn::after{content:'';position:absolute;inset:0;
  background:linear-gradient(180deg,rgba(255,255,255,0.12),transparent 40%);
  pointer-events:none;opacity:.7}
.btn:hover{filter:brightness(1.08);transform:translateY(-1px);
  box-shadow:0 6px 22px rgba(47,129,247,0.45)}
.btn:active{transform:translateY(0)}
.btn:disabled{opacity:.4;cursor:not-allowed;filter:none;transform:none;box-shadow:none}
.btn:disabled::after{opacity:0}
.btn.g{background:rgba(255,255,255,0.06);border:1px solid var(--bd-hi);
  color:var(--tx);box-shadow:none}
.btn.g:hover{background:rgba(255,255,255,0.1);border-color:rgba(240,246,252,0.3);
  box-shadow:none;transform:translateY(-1px)}
.btn.d{background:linear-gradient(135deg,var(--danger),#da3633);
  box-shadow:0 4px 14px rgba(248,81,73,0.35);color:#fff}
.btn.d:hover{box-shadow:0 6px 22px rgba(248,81,73,0.5);filter:brightness(1.05)}
.btn.sm{padding:7px 13px;font-size:12px;border-radius:9px}
.btn.icon{padding:8px;width:34px;height:34px;justify-content:center}
.btn svg{width:15px;height:15px;flex-shrink:0}

.hint{color:var(--dim);font-size:12.5px}
.mini{font-size:11.5px;color:var(--dim);line-height:1.75}
.mini b{color:var(--warn2);font-weight:600}
.mini code{font-family:ui-monospace,Consolas,monospace;background:rgba(47,129,247,0.1);
  padding:1px 5px;border-radius:4px;color:#c7d2fe;font-size:11px}

/* ---------- dirs list ---------- */
#dirs{max-height:200px;overflow:auto;border:1px solid var(--bd);border-radius:12px;
  padding:8px;margin-top:14px;background:rgba(13,17,23,0.45)}
#dirs::-webkit-scrollbar{width:8px;height:8px}
#dirs::-webkit-scrollbar-thumb{background:rgba(240,246,252,0.2);border-radius:4px}
#dirs::-webkit-scrollbar-thumb:hover{background:rgba(240,246,252,0.35)}
#dirs .empty{padding:18px;text-align:center;color:var(--dim)}
#dirs label{display:flex;gap:10px;align-items:center;padding:7px 10px;border-radius:9px;
  font-family:ui-monospace,Consolas,monospace;font-size:12px;cursor:pointer;
  transition:background .15s}
#dirs label:hover{background:rgba(47,129,247,0.1)}
#dirs label .pth{color:var(--tx);word-break:break-all;flex:1}
#dirs label .pth .drive{color:var(--acc2);font-weight:600}
#dirs label .badge{margin-left:auto;font-size:10.5px;padding:2px 8px;border-radius:10px;
  background:rgba(63,185,80,0.15);color:#6ee7b7;border:1px solid rgba(63,185,80,0.25);
  white-space:nowrap;flex-shrink:0}
#dirs label .badge.manual{background:rgba(210,153,34,0.15);color:#fcd34d;
  border-color:rgba(210,153,34,0.25)}

input[type=checkbox]{width:16px;height:16px;accent-color:var(--acc);
  cursor:pointer;flex-shrink:0}

/* ---------- warnbox / progress ---------- */
.warnbox{display:none;gap:11px;align-items:flex-start;
  background:linear-gradient(135deg,rgba(210,153,34,0.14),rgba(248,81,73,0.08));
  border:1px solid rgba(210,153,34,0.32);border-radius:12px;
  padding:12px 15px;margin-top:14px;color:#fde68a;font-size:12.5px;position:relative}
.warnbox.show{display:flex}
.warnbox .ic{font-size:16px;line-height:1.2;flex-shrink:0}
.warnbox b{color:var(--warn2)}

.pbar{height:7px;background:rgba(255,255,255,0.06);border-radius:7px;
  overflow:hidden;margin-top:14px;position:relative}
.pbar i{display:block;height:100%;width:0;
  background:linear-gradient(90deg,var(--acc),var(--acc3) 50%,var(--ok));
  transition:width .35s cubic-bezier(.4,0,.2,1);border-radius:7px;
  position:relative;overflow:hidden}
.pbar i::after{content:'';position:absolute;inset:0;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,0.35),transparent);
  animation:shimmer 1.6s infinite}
@keyframes shimmer{from{transform:translateX(-100%)}to{transform:translateX(100%)}}

/* ---------- table ---------- */
.tw{overflow:auto;max-height:52vh;border:1px solid var(--bd);border-radius:12px;
  background:rgba(13,17,23,0.4);position:relative}
.tw::-webkit-scrollbar{width:10px;height:10px}
.tw::-webkit-scrollbar-thumb{background:rgba(240,246,252,0.2);border-radius:5px}
.tw::-webkit-scrollbar-thumb:hover{background:rgba(240,246,252,0.35)}
table{width:100%;border-collapse:collapse;min-width:680px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid rgba(240,246,252,0.07);
  vertical-align:middle;font-size:13px}
th{color:var(--dim);font-size:10.5px;text-transform:uppercase;letter-spacing:.8px;
  position:sticky;top:0;background:#161b22;z-index:2;font-weight:600;
  backdrop-filter:blur(8px)}
th:first-child{border-top-left-radius:12px}
th:last-child{border-top-right-radius:12px}
tbody tr{transition:background .12s}
tbody tr:hover td{background:rgba(47,129,247,0.07)}
tbody tr:last-child td{border-bottom:0}
tbody tr.row-keep td{background:rgba(210,153,34,0.05)}
tbody tr.row-keep:hover td{background:rgba(210,153,34,0.09)}
td.n{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;
  font-weight:600;color:#fff}
td.p{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;
  word-break:break-all;color:var(--tx2);max-width:0}
.pwrap{display:flex;align-items:center;gap:8px;min-width:0}
.ptext{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap;cursor:help}
.ptext .drive{color:var(--acc2);font-weight:600}
.cpbtn{flex-shrink:0;width:24px;height:24px;border-radius:6px;border:1px solid var(--bd);
  background:transparent;color:var(--dim);cursor:pointer;display:inline-flex;
  align-items:center;justify-content:center;transition:all .15s;opacity:.5;padding:0}
.cpbtn:hover{opacity:1;color:var(--acc2);border-color:var(--acc);background:rgba(47,129,247,0.1)}
.cpbtn svg{width:13px;height:13px}

.tag{display:inline-block;padding:3px 10px;border-radius:20px;font-size:11px;
  border:1px solid;font-weight:500;letter-spacing:.2px}
.t-ok{color:#6ee7b7;border-color:rgba(63,185,80,0.4);background:rgba(63,185,80,0.14)}
.t-warn{color:#fcd34d;border-color:rgba(210,153,34,0.4);background:rgba(210,153,34,0.14)}
.t-info{color:#c7d2fe;border-color:rgba(47,129,247,0.4);background:rgba(47,129,247,0.16)}
.t-danger{color:#fca5a5;border-color:rgba(248,81,73,0.4);background:rgba(248,81,73,0.14)}
.t-cover{color:#7ee5c8;border-color:rgba(26,188,156,0.45);background:rgba(26,188,156,0.14)}
tbody tr.row-cover td{background:rgba(26,188,156,0.05)}
tbody tr.row-cover:hover td{background:rgba(26,188,156,0.1)}
.btn.g.act{border-color:var(--acc);color:#c7d2fe;background:rgba(47,129,247,0.18);box-shadow:none}
.sites{font-size:11px;color:var(--dim);white-space:nowrap;overflow:hidden;
  text-overflow:ellipsis;max-width:160px;display:inline-block;vertical-align:middle}
/* 同名种子在别处：温和的琥珀色角标，只提示、不改变判定/勾选行为 */
.dupbadge{display:inline-block;margin-bottom:5px;padding:2px 9px;border-radius:20px;
  font-size:11px;color:#fcd34d;border:1px solid rgba(210,153,34,.45);
  background:rgba(210,153,34,.13);cursor:help;white-space:nowrap;vertical-align:middle}
.dupbadge:hover{background:rgba(210,153,34,.22);border-color:rgba(210,153,34,.7)}

/* ---------- sortable headers ---------- */
th.sortable{cursor:pointer;user-select:none;padding-right:18px}
th.sortable:hover{color:var(--tx)}
th .sort{position:absolute;right:6px;top:50%;transform:translateY(-50%);
  font-size:9px;color:var(--dim);opacity:0}
th.sorted .sort{opacity:1;color:var(--acc)}
th.sorted.asc .sort::after{content:'▲'}
th.sorted.desc .sort::after{content:'▼'}

/* ---------- resizable columns ---------- */
.rsz{position:absolute;right:0;top:0;bottom:0;width:6px;cursor:col-resize;z-index:4}
.rsz:hover{background:rgba(47,129,247,0.35)}
.rsz:active{background:rgba(47,129,247,0.55)}

/* ---------- empty state ---------- */
.empty-state{
  padding:60px 20px;text-align:center;color:var(--dim);
}
.empty-state .icon{font-size:48px;margin-bottom:12px;opacity:.7}
.empty-state .title{font-size:15px;color:var(--tx2);margin-bottom:6px;font-weight:500}
.empty-state .sub{font-size:12.5px}

/* ---------- summary bar ---------- */
.summary{
  margin-top:16px;background:var(--card-hi);border:1px solid var(--bd);
  border-radius:14px;padding:14px 18px;display:flex;gap:14px;
  align-items:center;flex-wrap:wrap;backdrop-filter:blur(14px);
  box-shadow:var(--shadow-sm);
}
.summary .sum-info{font-size:13px;color:var(--tx2);display:flex;align-items:center;
  gap:14px;flex-wrap:wrap;flex:1;min-width:240px}
.summary .sum-info .pill{padding:3px 10px;border-radius:20px;
  background:rgba(47,129,247,0.14);border:1px solid rgba(47,129,247,0.28);
  font-size:11.5px;color:#c7d2fe}
.summary .sum-info b{color:#fff;font-weight:600;font-variant-numeric:tabular-nums}
.summary .sum-info .big{font-size:15px;font-weight:700;color:#fff;
  background:linear-gradient(135deg,#fff,#c7d2fe);
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}
.summary .actions{display:flex;gap:8px;flex-wrap:wrap}

/* ---------- toast ---------- */
#toast{position:fixed;top:24px;right:24px;display:flex;flex-direction:column;gap:10px;
  z-index:100;pointer-events:none;max-width:380px}
.toast{
  background:var(--card-hi);border:1px solid var(--bd-hi);
  border-radius:12px;padding:11px 15px;color:var(--tx);
  box-shadow:var(--shadow-md);font-size:13px;display:flex;gap:10px;
  align-items:flex-start;backdrop-filter:blur(20px);
  animation:toast-in .3s cubic-bezier(.4,0,.2,1);
  pointer-events:auto;
}
.toast.ok{border-left:3px solid var(--ok)}
.toast.warn{border-left:3px solid var(--warn)}
.toast.err{border-left:3px solid var(--danger)}
.toast .ic{flex-shrink:0;font-size:14px;line-height:1.4}
.toast.ok .ic{color:var(--ok)}
.toast.warn .ic{color:var(--warn)}
.toast.err .ic{color:var(--danger)}
.toast .tt{flex:1}
.toast .tt .t{font-weight:600;margin-bottom:2px}
.toast .tt .m{color:var(--dim);font-size:12px;line-height:1.5}
@keyframes toast-in{from{opacity:0;transform:translateX(20px)}to{opacity:1;transform:translateX(0)}}
@keyframes toast-out{to{opacity:0;transform:translateX(20px)}}

/* ---------- modal ---------- */
#mask{position:fixed;inset:0;background:rgba(1,4,9,0.72);display:none;
  align-items:center;justify-content:center;z-index:50;
  backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);
  animation:fade-in .2s}
@keyframes fade-in{from{opacity:0}to{opacity:1}}
#dlg{background:#161b22;border:1px solid var(--bd-hi);border-radius:18px;
  width:min(580px,92vw);max-height:84vh;display:flex;flex-direction:column;
  box-shadow:var(--shadow-lg);animation:fade-up .25s ease;overflow:hidden}
#dlg .hd{padding:16px 20px;border-bottom:1px solid var(--bd);font-weight:600;
  display:flex;align-items:center;gap:10px;font-size:15px;background:rgba(47,129,247,0.06)}
#dlg .hd svg{width:20px;height:20px;color:var(--acc2)}
#dlg.danger .hd{background:rgba(248,81,73,0.08)}
#dlg.danger .hd svg{color:var(--danger2)}
#dlg .bd{padding:16px 20px;overflow:auto;flex:1;font-size:13px}
#dlg .ft{padding:14px 20px;border-top:1px solid var(--bd);display:flex;
  gap:10px;justify-content:flex-end;align-items:center}
#dlg .cr{font-size:11.5px;color:var(--dim);margin-right:auto;word-break:break-all;
  font-family:ui-monospace,Consolas,monospace}
#lst div{padding:7px 10px;border-radius:8px;cursor:pointer;font-size:13px;
  font-family:ui-monospace,Consolas,monospace;transition:background .12s}
#lst div:hover{background:rgba(47,129,247,0.18)}
#dlg.danger .bd .path-list{max-height:240px;overflow:auto;background:rgba(13,17,23,0.5);
  border:1px solid var(--bd);border-radius:10px;padding:8px 10px;
  font-family:ui-monospace,Consolas,monospace;font-size:11.5px;color:var(--tx2)}
#dlg.danger .bd .path-list div{padding:5px 8px;border-radius:6px;color:var(--tx2);
  word-break:break-all;display:flex;gap:8px;align-items:center}
#dlg.danger .bd .path-list div .sz{color:var(--dim);flex-shrink:0;font-variant-numeric:tabular-nums}
#dlg.danger .bd .meta{background:rgba(248,81,73,0.08);border:1px solid rgba(248,81,73,0.22);
  border-radius:10px;padding:11px 13px;margin-bottom:14px;font-size:12.5px;color:#fecaca}
#dlg.danger .bd .meta b{color:var(--warn2)}
#dlg.danger .bd .summary-line{font-size:13px;color:var(--tx2);margin-bottom:10px;
  padding-bottom:12px;border-bottom:1px dashed var(--bd)}
#dlg.danger .bd .summary-line .big{font-size:18px;font-weight:700;color:#fff;
  background:linear-gradient(135deg,#fff,#fca5a5);
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  font-variant-numeric:tabular-nums;margin-right:4px}

/* ---------- 跨站辅种统计面板 ---------- */
.hero .stat.miss .v{color:#fca5a5}
.xpanel{
  display:flex;gap:22px;flex-wrap:wrap;align-items:stretch;
  margin:16px 0 4px;padding:18px 20px;
  background:var(--card-hi);border:1px solid var(--bd-hi);
  border-radius:16px;backdrop-filter:blur(14px);box-shadow:var(--shadow-sm);
  animation:fade-up .5s ease;animation-fill-mode:both;
}
.xgrid{display:grid;grid-template-columns:repeat(4,minmax(86px,1fr));gap:12px;flex:1;min-width:300px}
.xcell{
  border:1px solid rgba(99,102,241,0.2);border-radius:12px;padding:14px;text-align:center;
  background:linear-gradient(135deg,rgba(99,102,241,0.14),rgba(26,188,156,0.07));
}
.xcell .xv{font-size:26px;font-weight:700;color:#fff;font-variant-numeric:tabular-nums;line-height:1.1}
.xcell .xl{font-size:11px;color:var(--dim);margin-top:4px}
.xtopwrap{flex:1;min-width:240px}
.xtitle{font-size:12px;color:var(--dim);margin-bottom:10px;text-transform:uppercase;letter-spacing:.5px}
.xtop{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:7px}
.xtop li{display:flex;align-items:center;gap:10px;font-size:13px}
.xtop .xt{flex:1;color:var(--tx2);word-break:break-all}
.xtop .xn{
  background:rgba(26,188,156,0.15);border:1px solid rgba(26,188,156,0.3);
  color:#7ee5c8;border-radius:20px;padding:2px 10px;font-size:12px;
  font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:600}

/* ---------- 双功能模式切换 ---------- */
.modeswitch{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:18px 0 4px}
.mtab{
  display:flex;align-items:center;gap:14px;text-align:left;cursor:pointer;
  padding:18px 20px;border-radius:16px;border:1px solid var(--bd-hi);
  background:var(--card);color:var(--tx);transition:.18s;
  box-shadow:var(--shadow-sm);font-family:inherit;
}
.mtab:hover{transform:translateY(-2px);border-color:rgba(88,166,255,.45)}
.mtab.on{
  border-color:var(--acc2);
  background:linear-gradient(135deg,rgba(47,129,247,.18),rgba(26,188,156,.08));
  box-shadow:0 8px 28px rgba(47,129,247,.18);
}
.mtab .mi{width:44px;height:44px;flex-shrink:0;border-radius:12px;
  display:flex;align-items:center;justify-content:center;
  background:rgba(47,129,247,.14);color:var(--acc2)}
.mtab.on .mi{background:linear-gradient(135deg,var(--acc),#1abc9c);color:#fff}
.mtab .mi svg{width:24px;height:24px}
.mtab .mt{flex:1;min-width:0}
.mtab .mt b{display:block;color:#fff;font-size:15px;font-weight:650;margin-bottom:4px}
.mtab .mt span{display:block;color:var(--dim);font-size:12px;line-height:1.5}
.mtab .mk{font-size:11px;color:var(--dim);border:1px solid var(--bd);
  border-radius:20px;padding:3px 9px;white-space:nowrap}
.mtab.on .mk{color:#7ee5c8;border-color:rgba(26,188,156,.4);background:rgba(26,188,156,.12)}

/* ---------- 站点视角（跨站覆盖） ---------- */
.svbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.svbar .hint{flex:1;min-width:220px}
.svbar .hint b{font-weight:600}
.svtbl{overflow:auto;max-height:46vh;border:1px solid var(--bd);border-radius:12px;margin-top:14px;
  animation:fade-up .4s ease;animation-fill-mode:both}
.svtbl table{width:100%;border-collapse:separate;border-spacing:0;font-size:12.5px}
.svtbl thead th{position:sticky;top:0;z-index:2;background:#161b22;color:var(--dim);
  font-weight:600;font-size:11.5px;text-align:left;padding:9px 11px;
  border-bottom:1px solid var(--bd);white-space:nowrap;letter-spacing:.3px}
.svtbl tbody td{padding:8px 11px;border-bottom:1px solid rgba(240,246,252,.045);vertical-align:middle}
.svtbl tbody tr{cursor:pointer;transition:background .15s}
.svtbl tbody tr:hover{background:rgba(88,166,255,.07)}
.svtbl tbody tr.on{background:rgba(47,129,247,.16)}
.svtbl tbody tr.on td:first-child{box-shadow:inset 3px 0 0 var(--acc2)}
.svtbl .nm{color:#fff;font-weight:600;white-space:nowrap}
.svtbl .num{text-align:right;font-variant-numeric:tabular-nums;color:var(--tx2);white-space:nowrap}
.svtbl .num.z{color:#f85149;font-weight:600}
.svtbl .num.k{color:#3fb950;font-weight:600}
.svmeter{display:flex;align-items:center;gap:9px}
.svmeter .bar{flex:1;height:6px;border-radius:3px;background:rgba(240,246,252,.08);
  overflow:hidden;min-width:56px}
.svmeter .bar i{display:block;height:100%;border-radius:3px;
  background:linear-gradient(90deg,#1abc9c,#3fb950)}
.svmeter .pc{font-size:11.5px;color:var(--dim);font-variant-numeric:tabular-nums;
  white-space:nowrap;min-width:42px;text-align:right}
.svdet{margin-top:14px;border:1px solid var(--bd-hi);border-radius:12px;
  background:var(--card-hi);padding:14px 16px;animation:fade-up .35s ease;animation-fill-mode:both}
.svdet .dh{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px}
.svdet .dh b{color:#fff;font-size:14px}
.svdet .dh .hint{margin-left:auto}
.svdet .dsub{font-size:12px;color:var(--dim);margin-bottom:10px}
.svdet .dlist{max-height:40vh;overflow:auto;padding-right:4px}
.svrow{display:flex;gap:10px;align-items:flex-start;padding:8px 0;
  border-bottom:1px solid rgba(240,246,252,.045);font-size:12.5px}
.svrow:last-child{border-bottom:0}
.svrow .pth{flex:1;color:var(--tx2);word-break:break-all;line-height:1.55}
.svrow .oth{font-size:11.5px;color:var(--dim);word-break:break-all;margin-top:3px}
.svempty{color:var(--dim);font-size:13px;padding:20px 0;text-align:center}

@media(max-width:680px){
  .modeswitch{grid-template-columns:1fr;gap:10px}
  .mtab{padding:14px 16px}
  .mtab .mk{display:none}
  .svtbl table{font-size:11.5px}
  .svtbl thead th,.svtbl tbody td{padding:7px 8px}
}

@media(max-width:680px){
  body{padding:18px 14px 40px}
  .hero{padding:24px 22px;border-radius:16px}
  .hero .row{padding-right:46px}
  .hero::after{width:36px;height:36px;top:14px;right:14px}
  .hero h1{font-size:22px}
  .hero .stats{gap:14px}
  .hero .stat .v{font-size:18px}
  .section{padding:16px;border-radius:14px}
  .summary{flex-direction:column;align-items:stretch}
  .summary .actions{justify-content:flex-end}
  .xpanel{flex-direction:column;gap:14px}
  .xgrid{grid-template-columns:repeat(2,1fr)}
  #dlg{border-radius:14px}
  input[type=text].w1{width:100%;min-width:0}
  input[type=password]{width:100%}
}
</style></head><body>
<div class="wrap">

  <div class="hero">
    <div class="row">
      <div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-2H5a2 2 0 0 0-2 2z"/><path d="M9 16l2.5-2.5L14 16l4-4"/></svg></div>
      <div class="txt">
        <h1>qBittorrent 孤儿文件扫描器</h1>
        <div class="lead">
          <span>找出「不在做种却还占着空间」的文件</span>
          <span class="dotsep"></span>
          <span>纯本机 127.0.0.1 运行</span>
          <span class="dotsep"></span>
          <span>删除可还原</span>
        </div>
      </div>
      <div class="status" id="stbox"><span class="dot" id="dot"></span><span id="st">未连接</span></div>
    </div>
    <div class="stats" id="herostats" style="display:none">
      <div class="stat"><div class="v" id="hs-count">0 <span class="u">项</span></div><div class="l">孤儿</div></div>
      <div class="stat"><div class="v" id="hs-size">0 <span class="u">B</span></div><div class="l">可释放</div></div>
      <div class="stat"><div class="v" id="hs-cover">0 <span class="u">项</span></div><div class="l">已辅种</div></div>
      <div class="stat"><div class="v" id="hs-tracks">0</div><div class="l">扫描目录</div></div>
      <div class="stat miss"><div class="v" id="hs-missing">0</div><div class="l">种子缺文件</div></div>
    </div>
  </div>

  <div class="section">
    <div class="hd">
      <span class="num">1</span>
      <span class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 12a3 3 0 1 0 6 0 3 3 0 0 0-6 0Z"/><path d="M12 1v6m0 10v6m11-11h-6m-10 0H1"/></svg></span>
      <h2>连接 qBittorrent</h2>
    </div>
    <div class="row">
      <div class="field"><label>Web UI 地址</label>
        <input type="text" class="w1" id="host" placeholder="http://127.0.0.1:8081"></div>
      <div class="field"><label>用户名</label>
        <input type="text" id="user" placeholder="admin" style="width:120px"></div>
      <div class="field"><label>密码</label>
        <input type="password" id="pwd" placeholder="Web UI 密码"></div>
      <div class="field"><label>&nbsp;</label>
        <button class="btn" id="bc" onclick="connect()">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>连接</button></div>
    </div>
    <div class="mini" style="margin-top:14px">
      需要在 qBittorrent「设置 → Web UI」里启用 Web 用户界面。默认端口 8080 或 8081，默认用户名 <code>admin</code>。
    </div>
  </div>

  <div class="modeswitch" id="modeSwitch">
    <button class="mtab on" id="mOrphan" onclick="setMode('orphan')">
      <span class="mi"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg></span>
      <span class="mt"><b>🧹 孤儿清理</b><span>找出「本地有文件、qB 里没种子」的残留，勾选后可移到回收站</span></span>
      <span class="mk">需扫描磁盘</span>
    </button>
    <button class="mtab" id="mSites" onclick="setMode('sites')">
      <span class="mi"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="12" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M8.8 10.8 15.2 7.2M8.8 13.2l6.4 3.6"/></svg></span>
      <span class="mt"><b>🔗 辅种统计</b><span>看某个站的种子被多少别的站辅种，决定哪些能停掉</span></span>
      <span class="mk">只连 qB 即可</span>
    </button>
  </div>

  <div id="modeOrphan">
  <div class="section" id="box2">
    <div class="hd">
      <span class="num">2</span>
      <span class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg></span>
      <h2>扫描目录</h2>
      <span class="tail" id="dirsum"></span>
    </div>
    <div class="row">
      <button class="btn g sm" onclick="detect()">🔍 自动探测</button>
      <button class="btn g sm" onclick="pickDir()">📁 手动添加目录…</button>
      <button class="btn g sm" onclick="addWholeVolumes()">🖴 添加整个卷…</button>
      <button class="btn g sm" onclick="selAllDirs(1)">✓ 全选</button>
      <button class="btn g sm" onclick="selAllDirs(0)">✗ 全不选</button>
    </div>
    <div class="row" style="margin-top:14px">
      <div class="field"><label>扫描范围</label>
        <select id="depth" style="width:auto;min-width:196px">
          <option value="1">卷下第一层（推荐）</option>
          <option value="0">整个盘（最全 · 慢）</option>
          <option value="2">卷下第二层（更聚焦 · 快）</option>
        </select></div>
      <div class="field"><label>只报告大于</label>
        <div style="display:flex;align-items:center;gap:7px">
          <input type="text" class="w2" id="min" value="0">
          <span class="hint">MB 的孤儿</span>
        </div></div>
    </div>
    <div id="dirs"><div class="empty">点「自动探测」从种子位置反推，或「手动添加目录」自定义。</div></div>
    <div class="warnbox" id="vwarn"><span class="ic">⚠</span><div id="vwarnx" style="flex:1"></div></div>
    <div class="row" style="margin-top:16px">
      <button class="btn" id="bs" onclick="scan()" disabled>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>开始扫描</button>
      <button class="btn g" id="bstop" onclick="cancelTask()" disabled>中止</button>
      <span class="hint" id="prog"></span>
    </div>
    <div class="pbar"><i id="pb"></i></div>
  </div>

  <div class="section" id="box4" style="display:none">
    <div class="hd">
      <span class="num">3</span>
      <span class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg></span>
      <h2>扫描结果</h2>
      <span class="tail">勾选要处理的项 · 「已辅种」行仅供核对，不可删除</span>
    </div>
    <div class="row" style="margin-bottom:14px">
      <button class="btn g sm" onclick="sel(1)">✓ 全选</button>
      <button class="btn g sm" onclick="sel(0)">✗ 全不选</button>
      <button class="btn g sm" onclick="selInv()">⇄ 反选</button>
      <button class="btn g sm" onclick="selClean()">✨ 只选可清</button>
      <span class="hint" style="margin-left:8px">显示</span>
      <button class="btn g sm act" id="ftOrphan" onclick="setFilter('orphan')">🧹 只看无辅种</button>
      <button class="btn g sm" id="ftCover" onclick="setFilter('cover')">🔗 只看有辅种</button>
      <button class="btn g sm" id="ftAll" onclick="setFilter('all')">全部</button>
    </div>
    <div class="xpanel" id="xseedPanel" style="display:none">
      <div class="xgrid" id="xstat"></div>
      <div class="xtopwrap">
        <div class="xtitle">Top 站点（按辅种路径数）</div>
        <ol class="xtop" id="xtop"></ol>
      </div>
    </div>
    <div class="tw"><table>
      <thead><tr>
      <th style="width:36px" data-col="chk"><span class="rsz"></span></th>
      <th style="width:88px" data-col="size" onclick="setSort('size')" class="sortable">大小<span class="sort"></span><span class="rsz"></span></th>
      <th style="width:58px" data-col="kind" onclick="setSort('kind')" class="sortable">类型<span class="sort"></span><span class="rsz"></span></th>
      <th style="width:100px" data-col="cat" onclick="setSort('cat')" class="sortable">分类<span class="sort"></span><span class="rsz"></span></th>
      <th style="width:84px" data-col="advice" onclick="setSort('advice')" class="sortable">建议<span class="sort"></span><span class="rsz"></span></th>
      <th style="width:60px" data-col="seeds" onclick="setSort('seeds')" class="sortable">辅种<span class="sort"></span><span class="rsz"></span></th>
      <th style="width:180px" data-col="sites" onclick="setSort('sites')" class="sortable">站点<span class="sort"></span><span class="rsz"></span></th>
      <th data-col="path" onclick="setSort('path')" class="sortable">路径<span class="sort"></span><span class="rsz"></span></th>
      </tr></thead>
      <tbody id="tb"></tbody></table></div>
    <div class="summary">
      <div class="sum-info">
        <span class="pill">共 <b id="sum-total">0</b> 项</span>
        <span class="pill">已选 <b id="sum-sel">0</b> 项</span>
        <span>合计 <span class="big" id="sum-size">0 B</span></span>
      </div>
      <div class="actions">
        <button class="btn g sm" onclick="openSel()">📂 打开位置</button>
        <button class="btn g sm" onclick="doExport()">⬇ 导出脚本</button>
        <button class="btn g sm" onclick="doReport()">📋 HTML 报告</button>
        <button class="btn d" id="bd" onclick="askDelete()" disabled>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
          移到回收站</button>
      </div>
    </div>
  </div>

  </div><!-- /modeOrphan -->

  <div id="modeSites" style="display:none">
  <div class="section" id="box3">
    <div class="hd">
      <span class="num">2</span>
      <span class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4M4.9 4.9l2.9 2.9M16.2 16.2l2.9 2.9M19.1 4.9l-2.9 2.9M7.8 16.2l-2.9 2.9"/></svg></span>
      <h2>站点视角 · 跨站辅种覆盖</h2>
      <span class="tail">只需连接，不用扫描</span>
    </div>
    <div class="svbar">
      <button class="btn g sm" id="bsv" onclick="loadSites()">📊 分析站点</button>
      <span class="hint">点站点行看明细：<b style="color:#fca5a5">孤立</b>=只有这个站在做种，停掉就绝种；被多站覆盖的，停掉本站也不影响资源存活。</span>
    </div>
    <div id="svWrap" style="display:none">
      <div class="svtbl">
        <table>
          <thead><tr>
            <th style="width:150px">站点</th>
            <th style="width:62px;text-align:right">种子</th>
            <th style="width:62px;text-align:right">路径</th>
            <th style="width:62px;text-align:right">孤立</th>
            <th style="width:70px;text-align:right">被覆盖</th>
            <th style="width:88px;text-align:right">平均其它站</th>
            <th style="min-width:130px">覆盖情况</th>
          </tr></thead>
          <tbody id="svTB"></tbody>
        </table>
      </div>
      <div class="svdet" id="svDet" style="display:none"></div>
    </div>
  </div>

  </div><!-- /modeSites -->

  <div class="section" style="margin-top:18px;background:transparent;border-style:dashed">
    <div class="hd" style="margin-bottom:10px">
      <span class="num" style="background:linear-gradient(135deg,#475569,#64748b);box-shadow:none">?</span>
      <h2 style="color:var(--dim)">使用说明</h2>
    </div>
    <div class="mini">
      • <b>两个功能分开用</b>：顶部切换 🧹「孤儿清理」（找本地有文件、qB 没种子的残留，需扫描磁盘）和 🔗「辅种统计」（看某站种子被多少站辅种，只需连接）。<br>
      • 判定标准：qBittorrent 里没有任何种子指向它 = 孤儿。跨站辅种的同名文件只要还有一个种子在，就不会判成孤儿。<br>
      • 「扫描范围」决定从种子位置反推扫描根的层级：<code>卷下第一层</code> 覆盖最全（推荐）；<code>整个盘</code> 最彻底但最慢；<code>卷下第二层</code> 更聚焦、更快。<br>
      • 「辅种」列 = 有多少个种子在引用这条路径，「站点」列 = 这些种子来自哪些 PT 站。有辅种的行会标成 <span class="tag t-cover">已辅种</span>，<b>不可勾选删除</b>。<br>
      • 「移到回收站」走系统回收站，可还原；<b>但回收站有容量上限，超出部分会被 Windows 永久删除</b>，界面会提前警告。<br>
      • 删除前会再核一遍这些路径是否被种子引用，发现冲突会直接阻止，不会误删做种中的文件。<br>
      • 本工具不会自动删除任何东西，所有删除都要你手动确认。
    </div>
    <div class="row" style="margin-top:14px">
      <button class="btn g sm" onclick="quitApp()">⏻ 退出程序</button>
      <span class="hint">用完点这里关掉后台服务（只关浏览器标签页不算退出）</span>
    </div>
  </div>

</div>

<div id="toast"></div>

<div id="mask"><div id="dlg">
  <div class="hd" id="dlg-hd"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-2H5a2 2 0 0 0-2 2z"/></svg><span id="dlg-title">选择目录</span></div>
  <div class="bd" id="dlg-bd"><div id="lst"></div></div>
  <div class="ft"><span class="cr" id="cr"></span>
    <button class="btn g sm" onclick="upDir()">向上一级</button>
    <button class="btn g sm" onclick="closeDlg()">取消</button>
    <button class="btn sm" onclick="chooseDir()">选择此目录</button></div>
</div></div>

<script>
const T='__TOKEN__';
let rows=[], dirs=[], cur='', timer=null;
let filter='orphan';   // orphan=只看无辅种(默认) / cover=只看有辅种 / all=全部
let sortCol='size',sortDir=-1; // 默认按大小降序
const $=i=>document.getElementById(i);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fm=b=>{
  const u=[[1099511627776,'TB'],[1073741824,'GB'],[1048576,'MB'],[1024,'KB']];
  for(const [n,u0] of u)if(b>=n)return (b/n).toFixed(b>=1073741824?2:1)+' '+u0;
  return b+' B';
};
const fmtPath=p=>{
  // 高亮盘符前缀 C:\ D:\ 等
  if(/^[A-Za-z]:[\\\/]/.test(p))return '<span class="drive">'+p.slice(0,3)+'</span>'+esc(p.slice(3));
  return esc(p);
};
// qB 里有同名种子但指向别的路径：只提示，不改判定/勾选
const dupBadge=d=>{
  if(!d || !d.n) return '';
  const ps=(d.paths||[]).join('\n'), ss=(d.sites||[]).join('、')||'未知';
  const tip='qB 里有 '+d.n+' 个同名种子，但都指向别处（不是这一份）：\n路径：'+ps+
    '\n站点：'+ss+'\n本行仍按路径判定为孤儿，请核对后再删。';
  return '<div class="dupbadge" title="'+esc(tip).replace(/\n/g,'&#10;')+
    '">🔁 同名种子在别处</div>';
};
// 仅「确实建议清理」的建议才可被一键/默认勾选；「需确认 / 体积未统计 / 自行判断 / 保留 / 已辅种」一律不自动勾
const cleanable=a=>a==='可清'||a==='可清（未完成）'||a==='优先清';

async function api(p,opt={}){
  const r=await fetch(p,Object.assign({headers:{'X-Token':T,
    'Content-Type':'application/json'}},opt));
  return await r.json();
}
const post=(p,b)=>api(p,{method:'POST',body:JSON.stringify(b||{})});
const getDepth=()=>{const d=parseInt($('depth').value,10);return isNaN(d)?1:d;};

// 双功能模式切换：两个流程互斥，连接区块共用
let curMode='orphan';
function setMode(m){
  curMode=m;
  const orphan=m==='orphan';
  $('modeOrphan').style.display=orphan?'block':'none';
  $('modeSites').style.display=orphan?'none':'block';
  $('mOrphan').classList.toggle('on',orphan);
  $('mSites').classList.toggle('on',!orphan);
  // hero 数据卡只对孤儿流程有意义；辅种流程用站点视角自己的面板
  if(!orphan) $('herostats').style.display='none';
  else if(rows.length) $('herostats').style.display='flex';
  window.scrollTo({top:0,behavior:'smooth'});
}

function setSt(t,on,kind){
  $('st').textContent=t;
  $('stbox').className='status'+(kind?' '+kind:on?' on':'');
}

// toast 系统
function toast(msg, kind='ok', title='', ttl=3500){
  const box=$('toast');
  const el=document.createElement('div');
  el.className='toast '+kind;
  const ic={ok:'✓',warn:'⚠',err:'✗'}[kind]||'•';
  el.innerHTML='<span class="ic">'+ic+'</span><div class="tt">'+
    (title?'<div class="t">'+esc(title)+'</div>':'')+
    '<div class="m">'+esc(msg)+'</div></div>';
  box.appendChild(el);
  setTimeout(()=>{el.style.animation='toast-out .25s forwards';setTimeout(()=>el.remove(),250);},ttl);
}

window.onload=async()=>{
  const c=await api('/api/config');
  if(c.host)$('host').value=c.host;
  if(c.user)$('user').value=c.user;
  if(c.password)$('pwd').value=c.password;
  if(c.minSize!==undefined)$('min').value=c.minSize;
  if(c.depth!==undefined&&c.depth!==null)$('depth').value=String(c.depth);
  if(c.roots&&c.roots.length){dirs=c.roots.map(p=>({path:p,seeds:0,on:true}));drawDirs();}
  initResize();
  updateSortUI();
};

async function connect(){
  $('bc').disabled=true;setSt('连接中…',false,'work');
  try{
    await post('/api/connect',{host:$('host').value,user:$('user').value,password:$('pwd').value});
    let n=0;
    while(n++<60){
      const s=await api('/api/status');
      if(s.task.stage==='connected'){
        setSt('已连接 qB '+s.ver+'（'+s.seeds+' 个种子）',true);
        $('bc').disabled=false;detect();return;
      }
      if(s.task.stage==='error'){
        setSt('连接失败',false,'err');
        toast(s.lastError||'请检查地址、用户名、密码是否正确','err','连接失败');
        $('bc').disabled=false;return;
      }
      await new Promise(r=>setTimeout(r,500));
    }
    setSt('连接超时',false,'err');
    toast('60 秒内未收到 qB 响应','err','连接超时');
    $('bc').disabled=false;
  }catch(e){
    setSt('连接出错',false,'err');
    toast(e.message||String(e),'err','网络错误');
    $('bc').disabled=false;
  }
}

async function detect(){
  setSt('探测扫描目录…',true,'work');
  const d=await post('/api/roots',{depth:getDepth()});
  if(d.error){toast(d.error,'err');return;}
  dirs=(d.roots||[]).map(r=>({path:r.path,seeds:r.seeds,blind:!!r.blind,
                              whole:false,on:!r.suggest}));
  drawDirs();
  $('vwarn').className='warnbox'+(d.warn?' show':'');
  $('vwarnx').textContent=d.warn||'';
  $('bs').disabled=dirs.length===0;
  const nb=d.nblind||0;
  if(dirs.length)setSt('已连接 · 探测到 '+dirs.length+' 个目录'
    +(nb?'（含 '+nb+' 个无种子引用盲区）':''),true);
  if(nb)toast('补充了 '+nb+' 个「无种子引用」目录（旧版探测盲区）。'
    +'灰色卷上的目录默认未勾选，按你的实际数据区勾选后再扫描。','warn','盲区提示',5200);
}

function drawDirs(){
  const box=$('dirs');
  const n=dirs.filter(d=>d.on).length;
  $('dirsum').textContent=dirs.length?('已选 '+n+' / '+dirs.length+' 个目录'):'';
  if(!dirs.length){
    box.innerHTML='<div class="empty">点「自动探测」从种子位置反推，或「手动添加目录」自定义。</div>';
    $('bs').disabled=true;return;
  }
  box.innerHTML=dirs.map((d,i)=>{
    const b=d.whole?'<span class="badge manual">整个卷·慢</span>'
      :d.seeds?'<span class="badge">'+d.seeds+' 个种子</span>'
      :d.blind?'<span class="badge manual">无种子引用·盲区</span>'
      :'<span class="badge manual">手动</span>';
    return `<label><input type="checkbox" ${d.on?'checked':''}
      onchange="dirs[${i}].on=this.checked;drawDirs()">
      <span class="pth">${fmtPath(d.path)}</span>${b}</label>`;
  }).join('');
  $('bs').disabled=false;
}
function selAllDirs(v){dirs.forEach(d=>d.on=!!v);drawDirs();}

// 盲区捷径：把本机所有卷根加入候选（默认不勾选，勾上即整盘扫描）。
// 用于在「完全没有种子引用的整卷」里找孤儿 —— 自动探测的反推逻辑看不到这些卷。
async function addWholeVolumes(){
  try{
    const r=await api('/api/volumes');
    let added=0;
    for(const v of (r.volumes||[])){
      if(!dirs.some(d=>d.path===v)){
        dirs.push({path:v,seeds:0,blind:true,whole:true,on:false});added++;
      }
    }
    drawDirs();
    toast('已加入 '+added+' 个整卷（默认未勾选，勾选后即整盘扫描，较慢）',
          'ok','整卷入口',4000);
  }catch(e){toast(e.message||String(e),'err','添加失败');}
}

async function scan(){
  const rs=dirs.filter(d=>d.on).map(d=>d.path);
  if(!rs.length){toast('至少勾选一个目录','warn','提示');return;}
  await post('/api/scan',{roots:rs,minSize:parseFloat($('min').value)||0,depth:getDepth()});
  $('bs').disabled=true;$('bstop').disabled=false;$('pb').style.width='0%';
  setSt('正在扫描…',true,'work');
  loop();
}

function loop(){
  clearTimeout(timer);
  timer=setTimeout(async()=>{
    const s=await api('/api/status');
    const t=s.task;
    $('pb').style.width=(t.pct||0)+'%';
    if(t.stage==='walk')$('prog').textContent='遍历目录 '+t.cur+' 个 …';
    else if(t.stage==='size')$('prog').textContent='计算体积 '+t.cur+'/'+t.total;
    else if(t.stage==='cover')$('prog').textContent='整理辅种详情 '+t.cur+'/'+t.total;
    else if(t.stage==='delete')$('prog').textContent='移到回收站 '+t.cur+'/'+t.total;
    if(t.running){loop();return;}
    $('bstop').disabled=true;$('bs').disabled=false;
    if(t.stage==='error'){toast(t.msg||'扫描出错','err','错误');$('prog').textContent='出错';setSt('扫描出错',false,'err');return;}
    if(t.stage==='cancelled'){$('prog').textContent='已中止';setSt('已中止',false);return;}
    if(t.stage==='deleted'){
      const r=JSON.parse(t.msg||'{}');
      if(r.fail&&r.fail.length){
        toast(r.fail.length+' 项失败：'+r.fail.map(f=>f.reason||f.path).slice(0,3).join('；'),'warn','删除完成');
      }else{
        toast('释放 '+fm(r.freed||0),'ok','删除完成');
      }
      $('prog').textContent='删除完成';
      setSt('已就绪',true);
      await load();return;
    }
    if(t.stage==='done'){$('prog').textContent='';setSt('扫描完成',true);await load();}
  },600);
}

async function load(){
  const r=await api('/api/results');
  rows=r.rows||[];
  rows.forEach(x=>{if(!x.seeds&&cleanable(x.advice))x.sel=true;});
  draw();
  // 扫完自动切回孤儿模式，避免结果藏在辅种模式里看不见
  if(curMode!=='orphan') setMode('orphan');
  $('box4').style.display='block';
  // 平滑滚动
  setTimeout(()=>$('box4').scrollIntoView({behavior:'smooth',block:'start'}),50);
  // hero 数据卡
  const orph=rows.filter(x=>!x.seeds);
  const cov=rows.filter(x=>x.seeds);
  const total=orph.reduce((a,b)=>a+b.size,0);
  $('herostats').style.display=rows.length?'flex':'none';
  $('hs-count').innerHTML=orph.length+' <span class="u">项</span>';
  $('hs-size').innerHTML=fm(total).split(' ')[0]+' <span class="u">'+fm(total).split(' ')[1]+'</span>';
  $('hs-cover').innerHTML=cov.length+' <span class="u">项</span>';
  $('hs-tracks').textContent=dirs.length;
  $('hs-missing').textContent=r.nMissing||0;
  renderXstat(r.xstat||null);
}

function draw(){
  // 按当前过滤条件挑出要显示的行，同时记住它在 rows 里的原始下标
  let shown=rows.map((x,i)=>({x,i})).filter(o=>{
    if(filter==='orphan')return !o.x.seeds;
    if(filter==='cover')return !!o.x.seeds;
    return true;
  });
  // 按当前排序列排序
  if(sortCol){
    shown.sort((a,b)=>{
      let av,bv;
      switch(sortCol){
        case 'size': av=a.x.size||0; bv=b.x.size||0; break;
        case 'seeds': av=a.x.seeds||0; bv=b.x.seeds||0; break;
        case 'kind': av=a.x.kind||''; bv=b.x.kind||''; break;
        case 'cat': av=a.x.cat||''; bv=b.x.cat||''; break;
        case 'advice': av=a.x.advice||''; bv=b.x.advice||''; break;
        case 'sites': av=(a.x.sites||[]).length; bv=(b.x.sites||[]).length; break;
        case 'path': av=a.x.path||''; bv=b.x.path||''; break;
        default: return 0;
      }
      if(typeof av==='number'&&typeof bv==='number'){
        if(av===bv)return 0;
        return (av>bv?1:-1)*sortDir;
      }
      return String(av).localeCompare(String(bv),'zh')*sortDir;
    });
  }
  if(!shown.length){
    const msg=filter==='cover'
      ?['🔗','没有发现已辅种的路径','这些目录里的文件都没有对应的做种记录。']
      :filter==='orphan'
      ?['✓','没有发现孤儿','你的下载盘很干净——所有文件都在 qB 里有种子指向。']
      :['·','没有扫描到任何内容','换个大一点的目录或调整扫描范围再试试。'];
    $('tb').innerHTML='<tr><td colspan="8"><div class="empty-state">'+
      '<div class="icon">'+msg[0]+'</div>'+
      '<div class="title">'+msg[1]+'</div>'+
      '<div class="sub">'+msg[2]+'</div>'+
      '</div></td></tr>';
  }else{
    $('tb').innerHTML=shown.map(({x,i})=>{
      const cov=!!x.seeds;
      // 已辅种行：整行淡青底色、建议标签用 t-cover，复选框禁用（不可删）
      const cls=cov?'row-cover':(x.advice==='保留'?'row-keep':'');
      const adv=cov?'t-cover':(x.advice==='保留'||x.advice==='需确认')?'t-warn':x.advice==='跳过'?'t-info':'t-ok';
      const cb=cov
        ? '<input type="checkbox" disabled title="已辅种，不可删除">'
        : `<input type="checkbox" ${x.sel?'checked':''} onchange="rows[${i}].sel=this.checked;upd()">`;
      const sites=(x.sites&&x.sites.length)
        ? '<span class="tag t-cover">'+esc(x.sites.join('、'))+'</span>'
        : '<span style="color:var(--dimmer)">—</span>';
      const seeds=cov
        ? '<b style="color:#7ee5c8">'+x.seeds+'</b>'
        : '<span style="color:var(--dimmer)">—</span>';
      return `<tr class="${cls}">
        <td>${cb}</td>
        <td class="n">${x.sized===false?'<span style="color:var(--warn)">未统计</span>':fm(x.size)}</td>
        <td>${x.kind==='dir'?'<span style="color:var(--acc2)">📁 目录</span>':'<span style="color:var(--dim)">📄 文件</span>'}</td>
        <td><span class="tag t-info">${esc(x.cat||'')}</span></td>
        <td><span class="tag ${adv}">${esc(x.advice||'')}</span></td>
        <td class="n" style="font-size:12px">${seeds}</td>
        <td><span class="sites" title="${esc((x.sites||[]).join('、'))}">${sites}</span></td>
        <td class="p">${cov?'':dupBadge(x.nameDup)}<div class="pwrap">
          <span class="ptext" title="${esc(x.path)}">${fmtPath(x.path)}</span>
          <button class="cpbtn" onclick="cpPath(${i},this)" title="复制路径">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
          </button>
        </div></td></tr>`;
    }).join('');
  }
  upd();
  updateSortUI();
}

function picked(){return rows.filter(r=>r.sel);}

function setSort(col){
  if(resizing)return;
  if(sortCol===col) sortDir=-sortDir;
  else{ sortCol=col; sortDir=1; }
  draw();
}
function updateSortUI(){
  document.querySelectorAll('th').forEach(th=>{
    th.classList.remove('sorted','asc','desc');
    if(th.dataset.col===sortCol) th.classList.add('sorted', sortDir>0?'asc':'desc');
  });
}

let resizing=false;
function initResize(){
  const table=document.querySelector('.tw table');
  if(!table)return;
  const ths=table.querySelectorAll('th');
  let idx=null,startX=null,startW=null;
  ths.forEach(th=>{
    const rsz=th.querySelector('.rsz');
    if(!rsz)return;
    rsz.addEventListener('mousedown',e=>{
      e.stopPropagation();
      resizing=true;
      idx=Array.from(ths).indexOf(th);
      startX=e.pageX;
      startW=th.offsetWidth;
      document.body.style.cursor='col-resize';
      document.body.style.userSelect='none';
    });
  });
  document.addEventListener('mousemove',e=>{
    if(idx===null)return;
    const w=Math.max(40,startW+(e.pageX-startX));
    ths[idx].style.width=w+'px';
  });
  document.addEventListener('mouseup',()=>{
    if(idx===null)return;
    idx=null;
    setTimeout(()=>{resizing=false;},0);
    document.body.style.cursor='';
    document.body.style.userSelect='';
  });
}

function upd(){
  const s=picked(),t=s.reduce((a,b)=>a+b.size,0);
  $('sum-total').textContent=rows.length;
  $('sum-sel').textContent=s.length;
  $('sum-size').textContent=fm(t);
  $('bd').disabled=s.length===0;
}

function renderXstat(st){
  const p=$('xseedPanel');
  if(!st||!(st.ncover>0)){
    p.style.display='none';
    return;
  }
  p.style.display='flex';
  const d=st.dist||{};
  $('xstat').innerHTML=
    '<div class="xcell"><div class="xv">'+(d[1]||0)+'</div><div class="xl">辅到 1 站</div></div>'+
    '<div class="xcell"><div class="xv">'+(d[2]||0)+'</div><div class="xl">辅到 2 站</div></div>'+
    '<div class="xcell"><div class="xv">'+(d[3]||0)+'</div><div class="xl">辅到 3 站</div></div>'+
    '<div class="xcell"><div class="xv">'+(d['4+']||0)+'</div><div class="xl">辅到 4+ 站</div></div>';
  const tops=st.top_sites||[];
  $('xtop').innerHTML= tops.length
    ? tops.map(([s,c])=>'<li><span class="xt">'+esc(s)+'</span><span class="xn">'+c+'</span></li>').join('')
    : '<div class="xempty" style="color:var(--dim);font-size:13px">暂无辅种站点</div>';
}

/* ---------- 站点视角：跨站辅种覆盖 ---------- */
let svData=null;

async function loadSites(){
  const b=$('bsv');
  b.disabled=true; b.textContent='⏳ 分析中…';
  try{
    const r=await api('/api/sites');
    if(r.error){ toast(r.error,'warn','未连接'); return; }
    svData=r;
    $('svWrap').style.display='block';
    $('svDet').style.display='none';
    renderSites();
    toast('已分析 '+r.nsites+' 个站点 / '+r.npath_total+' 条路径','ok');
  }catch(e){
    toast('分析失败：'+e.message,'err');
  }finally{
    b.disabled=false; b.textContent='📊 分析站点';
  }
}

function renderSites(){
  const list=(svData&&svData.sites)||[];
  $('svTB').innerHTML = list.length ? list.map(s=>{
    const pct=Math.max(0,Math.min(100,s.pct_covered||0));
    return '<tr data-site="'+esc(s.site)+'" onclick="pickSite(this.dataset.site)">'+
      '<td class="nm">'+esc(s.site)+'</td>'+
      '<td class="num">'+s.nseeds+'</td>'+
      '<td class="num">'+s.npaths+'</td>'+
      '<td class="num'+(s.solo>0?' z':'')+'">'+s.solo+'</td>'+
      '<td class="num'+(s.covered>0?' k':'')+'">'+s.covered+'</td>'+
      '<td class="num">'+s.avg_others+'</td>'+
      '<td><div class="svmeter"><div class="bar"><i style="width:'+pct+'%"></i></div>'+
        '<span class="pc">'+pct+'%</span></div></td></tr>';
  }).join('') : '<tr><td colspan="7"><div class="svempty">没有可用数据</div></td></tr>';
}

async function pickSite(site){
  document.querySelectorAll('#svTB tr').forEach(tr=>tr.classList.toggle('on',tr.dataset.site===site));
  const d=$('svDet');
  d.style.display='block';
  d.innerHTML='<div class="dh"><b>'+esc(site)+'</b><span class="hint">加载中…</span></div>';
  try{
    const r=await api('/api/sites?site='+encodeURIComponent(site));
    const rows=r.detail||[];
    const solo=rows.filter(x=>x.n_others===0).length;
    d.innerHTML=
      '<div class="dh"><b>'+esc(site)+'</b>'+
      '<span class="svtag '+(solo?'solo':'cov')+'">孤立 '+solo+' 条</span>'+
      '<span class="hint">共 '+rows.length+' 条路径 · 按「其它站数」升序</span></div>'+
      '<div class="dsub">孤立 = 只有「'+esc(site)+'」在做种，停掉这个站该资源就没人做种了。</div>'+
      '<div class="dlist">'+ (rows.length? rows.map(x=>
        '<div class="svrow">'+
          '<span class="svtag '+(x.n_others===0?'solo':(x.n_others<3?'mid':'cov'))+'">其它 '+x.n_others+' 站</span>'+
          '<div class="pth">'+esc(x.path)+
            (x.others.length? '<div class="oth">还有：'+x.others.map(esc).join('、')+'</div>':'')+
          '</div>'+
        '</div>').join('') : '<div class="svempty">该站没有路径</div>')+'</div>';
  }catch(e){
    d.innerHTML='<div class="dh"><b>'+esc(site)+'</b><span class="hint">加载失败：'+esc(e.message)+'</span></div>';
  }
}

function setFilter(f){
  filter=f;
  ['ftOrphan','ftCover','ftAll'].forEach(id=>$(id).classList.remove('act'));
  $(f==='orphan'?'ftOrphan':f==='cover'?'ftCover':'ftAll').classList.add('act');
  draw();
}
// 勾选类操作只作用于「孤儿」行；「已辅种」行永远不参与，避免误删
function sel(v){rows.forEach(r=>{if(!r.seeds)r.sel=!!v;});draw();}
function selInv(){rows.forEach(r=>{if(!r.seeds)r.sel=!r.sel;});draw();}
function selClean(){rows.forEach(r=>{if(!r.seeds)r.sel=cleanable(r.advice);});draw();}

async function cpPath(i,btn){
  const p=rows[i].path;
  try{
    await navigator.clipboard.writeText(p);
    btn.style.color='var(--ok)';
    btn.style.borderColor='var(--ok)';
    setTimeout(()=>{btn.style.color='';btn.style.borderColor='';},1200);
  }catch(e){
    toast('复制失败，请手动复制','warn');
  }
}

async function askDelete(){
  const s=picked();if(!s.length)return;
  const q=await post('/api/quota',{paths:s.map(x=>x.path)});
  const total=s.reduce((a,b)=>a+b.size,0);
  let warn='';
  const overflow=(q.vols||[]).filter(v=>v.overflow);
  if(overflow.length){
    warn='<div class="meta">⚠ <b>回收站配额不足</b>：<br>'+
      overflow.map(v=>'&nbsp;&nbsp;'+esc(v.vol)+'盘剩余 '+esc(v.free)+'，本次要删 '+esc(v.size)+
        ' → 超出 '+esc(v.overflow)+' 将被<b>永久删除</b>，不可恢复').join('<br>')+
      '</div>';
  }
  const pathList=s.slice(0,20).map(x=>'<div><span class="sz">'+fm(x.size)+'</span>'+
    '<span style="word-break:break-all">'+esc(x.path)+'</span></div>').join('')+
    (s.length>20?'<div style="color:var(--dim);text-align:center;padding:8px">…还有 '+(s.length-20)+' 项</div>':'');
  showDlg({
    danger:true,
    title:'确认移到回收站',
    body:warn+
      '<div class="summary-line">即将处理 <span class="big">'+s.length+'</span> 项，合计 <span class="big">'+fm(total)+'</span></div>'+
      '<div class="path-list">'+pathList+'</div>',
    okText:'确认移到回收站',
    onOk:async()=>{
      await post('/api/delete',{paths:s.map(x=>x.path)});
      $('bstop').disabled=false;loop();
    }
  });
}

async function doExport(){
  const s=picked();if(!s.length){toast('请先勾选要导出的项','warn');return;}
  const r=await post('/api/export',{paths:s.map(x=>x.path)});
  if(r.error){toast(r.error,'err','导出失败');return;}
  dl(r.text,r.filename);
  toast(r.filename+'（'+s.length+' 条命令），请核对后再运行','ok','已导出');
}
async function doReport(){
  const r=await post('/api/report',{});
  if(r.error){toast(r.error,'err','报告失败');return;}
  await post('/api/open',{path:r.path});
  toast(r.path,'ok','报告已生成',5000);
}
async function openSel(){
  const s=picked();if(!s.length){toast('请先勾选项','warn');return;}
  await post('/api/open',{path:s[0].path});
}
async function cancelTask(){await post('/api/cancel',{});}
async function quitApp(){
  showDlg({
    danger:false,
    title:'退出程序？',
    body:'<div style="padding:8px 0;color:var(--tx2);line-height:1.7">'+
      '会关掉后台服务，下次双击启动脚本重新打开。<br>'+
      '未保存的扫描结果会丢失。</div>',
    okText:'退出',
    onOk:async()=>{
      try{await post('/api/quit',{});}catch(e){}
      document.body.innerHTML='<div class="wrap" style="max-width:560px;margin:80px auto">'+
        '<div class="section" style="text-align:center;padding:48px 30px">'+
        '<div style="font-size:48px;margin-bottom:14px">👋</div>'+
        '<h2 style="font-size:20px;margin:0 0 8px;background:linear-gradient(135deg,#fff,#c7d2fe);'+
        '-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent">已退出</h2>'+
        '<div class="hint">后台服务已关闭，可以关掉这个标签页了。<br>'+
        '需要再次使用请双击「一键扫描.bat」。</div></div></div>';
    }
  });
}

function dl(text,name){
  const b=new Blob(['\ufeff'+text],{type:'text/plain;charset=utf-8'});
  const a=document.createElement('a');
  a.href=URL.createObjectURL(b);a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),3000);
}

// 通用弹窗
function showDlg({title,body,danger,okText='确定',onOk}){
  $('dlg').className=danger?'dlg danger':'dlg';
  $('dlg-title').textContent=title||'提示';
  $('dlg-bd').innerHTML=body||'';
  const ft=$('dlg').querySelector('.ft');
  // 重置 footer
  const cr=ft.querySelector('.cr');if(cr)cr.id='cr';
  // 重写按钮：保留 取消/选择此目录 不变；危险弹窗替换主按钮
  const okBtn=ft.querySelector('button[onclick="chooseDir()"]');
  if(danger){
    if(okBtn){okBtn.outerHTML='<button class="btn d sm" id="dlg-ok">'+esc(okText)+'</button>';}
    const cancelBtn=ft.querySelector('button[onclick="closeDlg()"]');
    if(cancelBtn){cancelBtn.textContent='取消';}
  }else{
    if(okBtn){okBtn.outerHTML='<button class="btn sm" id="dlg-ok">'+esc(okText)+'</button>';}
  }
  $('dlg-ok').onclick=async()=>{closeDlg();if(onOk)await onOk();};
  $('mask').style.display='flex';
}
function closeDlg(){$('mask').style.display='none';}

// ---- 目录选择器 ----
async function pickDir(){
  $('dlg').className='dlg';
  $('dlg-title').textContent='选择目录';
  $('dlg-bd').innerHTML='<div id="lst"></div>';
  // 恢复原始 footer（选择此目录 / 取消）
  $('dlg').querySelector('.ft').innerHTML=
    '<span class="cr" id="cr"></span>'+
    '<button class="btn g sm" onclick="upDir()">向上一级</button>'+
    '<button class="btn g sm" onclick="closeDlg()">取消</button>'+
    '<button class="btn sm" onclick="chooseDir()">选择此目录</button>';
  $('mask').style.display='flex';
  await ls('');
}
async function ls(p){
  const r=await api('/api/ls?path='+encodeURIComponent(p));
  cur=r.path||'';$('cr').textContent=cur||'（本机）';
  $('lst').innerHTML=(r.error?'<div class="hint">'+esc(r.error)+'</div>':
    (r.dirs||[]).map(d=>`<div onclick="go(this)" data-p="${esc(d.path)}">📁 ${esc(d.name)}</div>`).join('')
    ||'<div class="hint" style="padding:14px;text-align:center">没有子目录</div>');
}
function go(el){ls(el.dataset.p);}
function upDir(){
  if(!cur){ls('');return;}
  const p=cur.replace(/[\\\/]+$/,'');
  if(p.length<=3){ls('');return;}
  const i=Math.max(p.lastIndexOf('\\'),p.lastIndexOf('/'));
  if(i<=0){ls('');return;}
  if(p.charAt(1)==':'&&i===2){ls(p.slice(0,3));return;}
  ls(p.slice(0,i));
}
function chooseDir(){
  if(!cur)return;
  if(!dirs.some(d=>d.path===cur))dirs.push({path:cur,seeds:0,on:true});
  drawDirs();closeDlg();toast(cur,'ok','已添加目录',3000);
}

// 键盘快捷键
document.addEventListener('keydown',e=>{
  if(e.key==='Escape' && $('mask').style.display==='flex')closeDlg();
  if(e.key==='Enter' && document.activeElement&&/(INPUT|TEXTAREA)/.test(document.activeElement.tagName)===false){
    if(!$('bc').disabled)connect();
  }
});
</script></body></html>"""


def main():
    import argparse
    ap = argparse.ArgumentParser(description="qBittorrent 孤儿文件扫描器（网页界面）")
    ap.add_argument("--port", type=int, default=0, help="指定端口")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = ap.parse_args()

    old = find_existing()
    if old and not args.port:
        print("=" * 62)
        print("  程序已经在运行了，直接打开：" + old)
        print("  若页面打不开，先结束后台的 python 进程再重试。")
        print("=" * 62)
        if not args.no_browser:
            webbrowser.open(old)
        return 0

    port = args.port or pick_port()
    if not port:
        print("找不到可用端口（18100-18139 都被占用了），请用 --port 指定。")
        return 1

    httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
    SRV["httpd"] = httpd
    url = f"http://127.0.0.1:{port}/"
    print("=" * 62)
    print("  qBittorrent 孤儿文件扫描器 —— 网页界面")
    print("=" * 62)
    print(f"  地址：{url}")
    print("  只监听本机 127.0.0.1，外部无法访问。")
    print("  用完请在页面上点「退出」，或直接关闭这个窗口。")
    print("=" * 62)
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
