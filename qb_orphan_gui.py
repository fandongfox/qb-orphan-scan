#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
qBittorrent 孤儿文件扫描器 —— 图形界面版

面向普通用户：双击运行，填一次 qB 地址，勾选目录，点扫描，勾选要清的项，删。
底层扫描逻辑全部复用 qb_orphan_scan.py（同一份代码，命令行版与界面版结果一致）。

依赖：Python 3.8+ 标准库（tkinter）。无需第三方包。
"""

import io
import os
import queue
import subprocess
import sys
import threading
import time
import traceback

# pythonw.exe / PyInstaller --noconsole 下 sys.stdout 可能是 None，
# 而扫描核心里有 print()，不兜住会直接崩。
if sys.stdout is None:
    sys.stdout = io.StringIO()
if sys.stderr is None:
    sys.stderr = io.StringIO()

# 让同目录的 qb_orphan_scan.py 可被 import（源码运行与打包后都成立）
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import qb_orphan_scan as core  # noqa: E402

import tkinter as tk  # noqa: E402
from tkinter import ttk, messagebox, filedialog  # noqa: E402

IS_WIN = os.name == "nt"

# Windows 高分屏下 tkinter 默认会被系统拉伸成模糊位图，这里声明 DPI 感知
if IS_WIN:
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

APP_TITLE = "qBittorrent 孤儿文件扫描器"
FONT = ("Microsoft YaHei UI", 9) if IS_WIN else ("Helvetica", 11)
FONT_B = ("Microsoft YaHei UI", 9, "bold") if IS_WIN else ("Helvetica", 11, "bold")
FONT_BIG = ("Microsoft YaHei UI", 13, "bold") if IS_WIN else ("Helvetica", 14, "bold")
FONT_MONO = ("Consolas", 9) if IS_WIN else ("Menlo", 10)

CHECK_OFF, CHECK_ON = "☐", "☑"


# ============================== 回收站 ==============================

def _report_dir():
    """HTML 报告该写到哪：优先程序所在目录，写不进去就退回桌面 / 临时目录。
    （exe 装在 Program Files 时程序目录是不可写的，必须兜住）"""
    here = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else _HERE
    cands = [here, os.path.join(os.path.expanduser("~"), "Desktop"),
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


def to_trash(path):
    """把文件/目录移入回收站（失败返回错误信息字符串，成功返回 None）"""
    path = os.path.abspath(path)
    lp = core._lp(path)          # Windows 长路径前缀，绕过 MAX_PATH 260
    if not os.path.exists(lp):
        return None  # 已经没了，算成功

    if IS_WIN:
        import ctypes
        from ctypes import wintypes

        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [
                ("hwnd", wintypes.HWND),
                ("wFunc", wintypes.UINT),
                ("pFrom", wintypes.LPCWSTR),
                ("pTo", wintypes.LPCWSTR),
                ("fFlags", ctypes.c_uint16),
                ("fAnyOperationsAborted", wintypes.BOOL),
                ("hNameMappings", ctypes.c_void_p),
                ("lpszProgressTitle", wintypes.LPCWSTR),
            ]

        FO_DELETE = 3
        FOF_ALLOWUNDO = 0x0040
        FOF_NOCONFIRMATION = 0x0010
        FOF_NOERRORUI = 0x0400
        FOF_SILENT = 0x0004
        FLAGS = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT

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
        # 注意：SHFileOperationW 即使删除成功也常返回非 0（如 rc=2），
        # 判断成败唯一可靠的依据是目标是否还在。
        return None if not os.path.exists(lp) else "系统拒绝删除（可能文件被占用）"

    # macOS / Linux：移动到回收站目录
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


# ============================== 主界面 ==============================

class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.cfg_path = core.config_path()
        self.cfg = core.load_config(self.cfg_path)
        self.rows = []          # 扫描结果（只含孤儿；已辅种行单独放 covers）
        self.covers = []        # 已辅种（被种子引用，不可删）——仅用于出报告
        self.roots = []         # 选中的扫描根目录
        self.sd = set()         # 种子目录
        self.sf = set()         # 种子文件
        self.seed_index = {}    # 路径 → 引用它的种子（辅种详情）
        self.missing = []       # 种子在、文件没了
        self.busy = False
        self.html_path = ""
        self.sel_vars = {}      # 结果表勾选状态 {iid: bool}

        root.title(APP_TITLE)
        root.geometry("1000x720")
        root.minsize(880, 620)

        self._style()
        self._build_conn()
        self._build_roots()
        self._build_result()
        self._build_status()

        self.root.after(80, self._poll)
        self._log("就绪。填入 qB 的 Web UI 地址后点「连接」。")

        # 已有配置就直接预填，省得每次输
        if self.cfg.get("host"):
            self.var_host.set(self.cfg["host"])
        if self.cfg.get("user"):
            self.var_user.set(self.cfg["user"])
        if self.cfg.get("password"):
            self.var_pwd.set(self.cfg["password"])

    # ---------------- 样式 ----------------
    def _style(self):
        st = ttk.Style()
        try:
            st.theme_use("vista" if IS_WIN else "clam")
        except Exception:
            pass
        st.configure("TButton", font=FONT, padding=4)
        st.configure("TCheckbutton", font=FONT)
        st.configure("TLabel", font=FONT)
        st.configure("TLabelframe.Label", font=FONT_B)
        st.configure("Treeview", font=FONT_MONO, rowheight=23)
        st.configure("Treeview.Heading", font=FONT)
        st.configure("Accent.TButton", font=FONT_B)
        st.configure("Danger.TButton", font=FONT_B)

    # ---------------- ① 连接区 ----------------
    def _build_conn(self):
        f = ttk.LabelFrame(self.root, text=" ① 连接 qBittorrent ", padding=10)
        f.pack(fill="x", padx=10, pady=(10, 6))

        self.var_host = tk.StringVar(value="http://127.0.0.1:8081")
        self.var_user = tk.StringVar(value="admin")
        self.var_pwd = tk.StringVar()

        ttk.Label(f, text="地址").grid(row=0, column=0, sticky="w")
        ttk.Entry(f, textvariable=self.var_host, width=34, font=FONT_MONO).grid(
            row=0, column=1, sticky="w", padx=(6, 16))

        ttk.Label(f, text="用户名").grid(row=0, column=2, sticky="w")
        ttk.Entry(f, textvariable=self.var_user, width=14).grid(
            row=0, column=3, sticky="w", padx=(6, 16))

        ttk.Label(f, text="密码").grid(row=0, column=4, sticky="w")
        ttk.Entry(f, textvariable=self.var_pwd, width=16, show="•").grid(
            row=0, column=5, sticky="w", padx=(6, 16))

        self.btn_conn = ttk.Button(f, text="连 接", command=self.do_connect,
                                   style="Accent.TButton")
        self.btn_conn.grid(row=0, column=6, sticky="w", padx=(4, 10))

        self.lbl_state = ttk.Label(f, text="● 未连接", foreground="#c0392b")
        self.lbl_state.grid(row=0, column=7, sticky="w")

        ttk.Label(f, text="提示：qBittorrent → 设置 → Web UI → 启用 Web 用户界面"
                         "（默认端口 8080，用户名 admin）",
                  foreground="#7f8c8d").grid(row=1, column=0, columnspan=8,
                                             sticky="w", pady=(8, 0))
        f.columnconfigure(7, weight=1)

    # ---------------- ② 扫描目录 ----------------
    def _build_roots(self):
        f = ttk.LabelFrame(self.root, text=" ② 选择要扫描的目录 ", padding=10)
        f.pack(fill="both", padx=10, pady=6)

        top = ttk.Frame(f)
        top.pack(fill="x")

        self.tree_roots = ttk.Treeview(
            top, columns=("cnt",), show="tree headings", height=5, selectmode="none")
        self.tree_roots.heading("#0", text="目录")
        self.tree_roots.heading("cnt", text="种子数")
        self.tree_roots.column("#0", width=760, anchor="w")
        self.tree_roots.column("cnt", width=100, anchor="center")
        self.tree_roots.pack(side="left", fill="both", expand=True)
        self.tree_roots.bind("<ButtonRelease-1>", self._toggle_root)

        sb = ttk.Scrollbar(top, orient="vertical", command=self.tree_roots.yview)
        self.tree_roots.configure(yscroll=sb.set)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="全选", command=lambda: self._select_roots(True)).pack(side="left")
        ttk.Button(bar, text="全不选", command=lambda: self._select_roots(False)).pack(
            side="left", padx=(6, 0))
        ttk.Button(bar, text="手动添加目录…", command=self.add_root).pack(
            side="left", padx=(6, 0))

        ttk.Label(bar, text="  聚合层级").pack(side="left", padx=(18, 0))
        self.var_depth = tk.StringVar(value="1")
        cb = ttk.Combobox(bar, textvariable=self.var_depth, width=3,
                          values=("0", "1", "2"), state="readonly")
        cb.pack(side="left", padx=(4, 0))
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_roots())

        ttk.Label(bar, text="  只报告大于").pack(side="left", padx=(16, 0))
        self.var_min = tk.StringVar(value="0")
        ttk.Entry(bar, textvariable=self.var_min, width=6).pack(side="left", padx=(4, 0))
        ttk.Label(bar, text="MB 的孤儿").pack(side="left", padx=(4, 0))

        self.btn_scan = ttk.Button(bar, text="开始扫描", command=self.do_scan,
                                   state="disabled", style="Accent.TButton")
        self.btn_scan.pack(side="right")

    # ---------------- ③ 结果 ----------------
    def _build_result(self):
        f = ttk.LabelFrame(self.root, text=" ③ 扫描结果 ", padding=10)
        f.pack(fill="both", expand=True, padx=10, pady=6)

        self.lbl_sum = ttk.Label(f, text="尚未扫描", font=FONT_B)
        self.lbl_sum.pack(anchor="w", pady=(0, 6))

        top = ttk.Frame(f)
        top.pack(fill="both", expand=True)

        self.tree_res = ttk.Treeview(
            top, columns=("size", "kind", "path", "cat", "advice"),
            show="tree headings", selectmode="none")
        for c, w, a in (("size", 90, "e"), ("kind", 55, "center"),
                        ("path", 520, "w"), ("cat", 130, "w"), ("advice", 100, "center")):
            self.tree_res.heading(c, text={"size": "大小", "kind": "类型",
                                           "path": "路径", "cat": "分类",
                                           "advice": "建议"}[c])
            self.tree_res.column(c, width=w, anchor=a)
        self.tree_res.heading("#0", text="")
        self.tree_res.column("#0", width=34, anchor="center")
        self.tree_res.pack(side="left", fill="both", expand=True)
        self.tree_res.bind("<ButtonRelease-1>", self._toggle_res)
        self.tree_res.tag_configure("keep", foreground="#7f8c8d")

        sb = ttk.Scrollbar(top, orient="vertical", command=self.tree_res.yview)
        self.tree_res.configure(yscroll=sb.set)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="全选", command=lambda: self._select_res(True)).pack(side="left")
        ttk.Button(bar, text="全不选", command=lambda: self._select_res(False)).pack(
            side="left", padx=(6, 0))
        ttk.Button(bar, text="反选", command=self._invert_res).pack(side="left", padx=(6, 0))
        ttk.Button(bar, text="打开完整 HTML 报告", command=self.open_report).pack(
            side="left", padx=(16, 0))
        ttk.Button(bar, text="导出删除清单…", command=self.export_list).pack(
            side="left", padx=(6, 0))

        self.btn_del = ttk.Button(bar, text="删除勾选项（移入回收站）",
                                  command=self.do_delete, state="disabled",
                                  style="Danger.TButton")
        self.btn_del.pack(side="right")

    # ---------------- 状态栏 ----------------
    def _build_status(self):
        f = ttk.Frame(self.root, padding=(10, 0, 10, 10))
        f.pack(fill="x")
        self.pb = ttk.Progressbar(f, mode="determinate", maximum=100)
        self.pb.pack(fill="x")
        self.lbl_log = ttk.Label(f, text="", foreground="#555", anchor="w")
        self.lbl_log.pack(fill="x", pady=(4, 0))

    # ================= 日志 / 进度 =================
    def _log(self, msg):
        self.lbl_log.config(text=msg)
        self.root.update_idletasks()

    def _state(self, text, color="#2c3e50"):
        self.lbl_state.config(text=text, foreground=color)

    def _progress(self, value=None, mode=None):
        if mode:
            self.pb.config(mode=mode)
            if mode == "indeterminate":
                self.pb.start(12)
                return
            self.pb.stop()
        if value is not None:
            self.pb.config(value=max(0, min(100, value)))

    # ================= ① 连接 =================
    def do_connect(self):
        host = self.var_host.get().strip().rstrip("/")
        user = self.var_user.get().strip()
        pwd = self.var_pwd.get()
        if not host:
            messagebox.showwarning(APP_TITLE, "请填写 qB 的 Web UI 地址，例如 http://127.0.0.1:8081")
            return
        if not host.startswith(("http://", "https://")):
            host = "http://" + host
            self.var_host.set(host)

        self._set_busy(True)
        self._state("● 连接中…", "#e67e22")
        self._progress(0, "indeterminate")
        self._log(f"正在连接 {host} ...")

        threading.Thread(target=self._t_connect, args=(host, user, pwd),
                         daemon=True).start()

    def _t_connect(self, host, user, pwd):
        try:
            qb = core.QBClient(host, user, pwd)
            qb.login()
            ver = qb.version()
            ts = qb.torrents()
            self.q.put(("connected", (host, user, pwd, ver, ts)))
        except core.QBError as e:
            self.q.put(("err", f"连接失败：{e}\n\n请检查：\n"
                              f"• qBittorrent 是否在运行、Web UI 是否已启用\n"
                              f"• 地址端口是否正确\n• 用户名密码是否正确"))
        except Exception:
            self.q.put(("err", "连接失败：\n" + traceback.format_exc()))

    def _on_connected(self, data):
        host, user, pwd, ver, ts = data
        self.cfg.update({"host": host, "user": user, "password": pwd})
        core.save_config(self.cfg_path, self.cfg)

        self.sd, self.sf, self.missing = core.seed_paths(ts)
        self.seed_index = core.seed_index(ts)   # 辅种详情：路径 → 引用它的种子
        self.nseed = len(ts)
        self._state(f"● 已连接  qB {ver}", "#27ae60")
        self._progress(0, "determinate")
        self._log(f"已连接 qBittorrent {ver}，共 {self.nseed} 个种子，"
                  f"去重后路径 {len(self.sd) + len(self.sf)} 个")

        # 跨机保护：qB 跑在别的机器上时，本机路径大多不存在 → 会全误判为孤儿
        allp = list(self.sd) + list(self.sf)
        tot = len(allp)
        ok = sum(1 for p in allp if os.path.exists(core._lp(p)))
        if tot and ok / tot < 0.5:
            if not messagebox.askyesno(
                    APP_TITLE,
                    f"⚠️ 警告：{tot} 个种子路径中只有 {ok} 个在这台电脑上存在。\n\n"
                    f"看起来你连的 qBittorrent 跑在另一台机器（比如 NAS）上。\n"
                    f"这种情况下本机扫描会把所有文件都判成孤儿，结果没有意义。\n\n"
                    f"建议：在这台电脑上用「手动添加目录」指定要扫的目录，\n"
                    f"或者到 qB 所在的那台机器上运行本工具。\n\n"
                    f"仍要继续吗？"):
                self._set_busy(False)
                self._log("已取消。请用「手动添加目录」指定本机目录后再扫描。")
                return

        self.refresh_roots()
        self._set_busy(False)
        self.btn_scan.config(state="normal")
        self._log("已根据种子位置列出目录。勾选后点「开始扫描」。")

    # ================= ② 目录 =================
    def refresh_roots(self):
        for i in self.tree_roots.get_children():
            self.tree_roots.delete(i)
        if not (self.sd or self.sf):
            return
        try:
            depth = int(self.var_depth.get())
        except Exception:
            depth = 1
        seed_roots, blind_roots = core.detect_roots_ex(self.sd, self.sf, depth)
        detected = core.merge_detect(seed_roots, blind_roots)
        blind_paths = {str(b).lower() for _, items in blind_roots.items()
                       for b, _ in items}
        allp = list(self.sd) + list(self.sf)
        for vol, items in sorted(detected.items()):
            for r, n in items:
                cnt = sum(1 for p in allp
                          if p.lower().startswith(r.lower() + os.sep)
                          or os.path.dirname(p).lower() == r.lower())
                blind = r.lower() in blind_paths
                media_blind = blind and core.is_media_like(
                    os.path.basename(r.lower().rstrip(os.sep)))
                if blind:
                    label = ("盲区·媒体样(默认扫)" if media_blind
                             else "盲区·非媒体(默认不扫)")
                else:
                    label = f"{cnt} 个"
                # 非媒体样盲区（如 VMware / 360Downloads）默认不勾选，
                # 避免误扫软件盘；真需要时用户手动勾上即可。
                default_on = (not blind) or media_blind
                mark = CHECK_ON if default_on else CHECK_OFF
                self.tree_roots.insert("", "end", iid=r,
                                       text=mark + "  " + r, values=(label,),
                                       tags=("on",) if default_on else ("off",))
        nblind = sum(len(items) for items in blind_roots.values())
        if nblind:
            self._log(f"已补充 {nblind} 个「无种子引用」目录（旧版探测盲区）；"
                      f"仅媒体样默认勾选，非媒体的（如 VMware）默认不勾，按需勾。")

    def _toggle_root(self, ev):
        iid = self.tree_roots.identify_row(ev.y)
        if not iid:
            return
        on = self.tree_roots.tag_has("on", iid)
        self.tree_roots.item(iid, text=(CHECK_OFF if on else CHECK_ON) + "  " + iid,
                             tags=("off",) if on else ("on",))

    def _select_roots(self, on):
        for i in self.tree_roots.get_children():
            self.tree_roots.item(i, text=(CHECK_ON if on else CHECK_OFF) + "  " + i,
                                 tags=("on",) if on else ("off",))

    def add_root(self):
        d = filedialog.askdirectory(title="选择要扫描的目录")
        if not d:
            return
        d = core.norm(d)
        if d in self.tree_roots.get_children():
            return
        self.tree_roots.insert("", "end", iid=d, text=CHECK_ON + "  " + d,
                               values=("手动",), tags=("on",))
        self.tree_roots.see(d)
        self.btn_scan.config(state="normal")

    def selected_roots(self):
        return [i for i in self.tree_roots.get_children()
                if self.tree_roots.tag_has("on", i)]

    # ================= ③ 扫描 =================
    def do_scan(self):
        roots = self.selected_roots()
        if not roots:
            messagebox.showwarning(APP_TITLE, "请至少勾选一个要扫描的目录。")
            return
        try:
            minmb = float(self.var_min.get().strip() or 0)
        except Exception:
            minmb = 0.0

        self.roots = roots
        self._set_busy(True)
        self.btn_del.config(state="disabled")
        for i in self.tree_res.get_children():
            self.tree_res.delete(i)
        self.lbl_sum.config(text="扫描中…")
        self._progress(0, "determinate")
        self._log(f"扫描 {len(roots)} 个目录，正在遍历 …")

        threading.Thread(target=self._t_scan, args=(roots, minmb * 1024 * 1024),
                         daemon=True).start()

    def _t_scan(self, roots, min_bytes):
        try:
            def cb(stage, cur, total, msg):
                self.q.put(("prog", (stage, cur, total, msg)))

            rows = core.scan(roots, self.sd, self.sf, min_bytes,
                             progress=cb, seed_index=self.seed_index)
            self.q.put(("rows", core.classify(rows)))
        except Exception:
            self.q.put(("err", "扫描出错：\n" + traceback.format_exc()))

    def _on_prog(self, d):
        stage, cur, total, msg = d
        if stage == "walk":
            self._log(f"遍历中（已扫 {cur} 个目录）：{msg}")
        elif stage == "size":
            pct = (cur / total * 100) if total else 0
            self._progress(pct)
            self._log(f"计算体积 {cur}/{total}：{msg}")
        elif stage == "cover":
            self._log(f"整理辅种详情 {cur}/{total}：{msg}")

    def _on_rows(self, rows):
        # rows 里既有孤儿、也有「已辅种」行（被种子引用）。
        # 结果表只放孤儿（可删）；已辅种行只进 HTML 报告，绝不进可勾选列表 ——
        # 这样「删除/导出」永远碰不到做种中的文件（安全底线）。
        orphans = [r for r in rows if not r.get("seeds")]
        covers = [r for r in rows if r.get("seeds")]
        self.rows = orphans
        self.covers = covers
        self.sel_vars = {}
        for i in self.tree_res.get_children():
            self.tree_res.delete(i)

        for idx, r in enumerate(orphans):
            iid = f"r{idx}"
            keep = r.get("advice") == "保留"
            self.sel_vars[iid] = not keep
            self.tree_res.insert(
                "", "end", iid=iid,
                text=CHECK_ON if not keep else CHECK_OFF,
                values=(core.fmt(r["size"]),
                        "目录" if r["kind"] == "dir" else "文件",
                        r["path"], r.get("cat", ""), r.get("advice", "")),
                tags=("keep",) if keep else ())

        total = sum(r["size"] for r in orphans)
        clean = sum(r["size"] for r in orphans if r.get("advice") != "保留")
        extra = f"    已辅种 {len(covers)} 项" if covers else ""
        self.lbl_sum.config(
            text=f"孤儿 {len(orphans)} 项，合计 {core.fmt(total)}     "
                 f"建议可清理 {core.fmt(clean)}{extra}")
        self._progress(100)

        # 生成 HTML 报告（同命令行版，方便细看/存档；含「已辅种」明细）
        try:
            self.html_path = os.path.abspath(os.path.join(_HERE, "qb_orphan_report.html"))
            core.build_html(orphans, covers,
                            [{"name": n, "path": p} for n, p in self.missing],
                            self.cfg.get("host", ""), self.roots,
                            getattr(self, "nseed", 0), len(self.sd) + len(self.sf),
                            self.html_path)
            self._log(f"扫描完成，孤儿 {len(orphans)} 项，已辅种 {len(covers)} 项。"
                      f"HTML 报告：{self.html_path}")
        except Exception as e:
            self._log(f"扫描完成（HTML 报告生成失败：{e}）")

        self.btn_del.config(state="normal" if orphans else "disabled")
        self._set_busy(False)

        if not orphans:
            messagebox.showinfo(APP_TITLE, "没有发现孤儿文件，你的下载目录很干净。")

    # -------- 结果表勾选 --------
    def _toggle_res(self, ev):
        iid = self.tree_res.identify_row(ev.y)
        if not iid:
            return
        cur = self.sel_vars.get(iid, False)
        cur = not cur
        self.sel_vars[iid] = cur
        self.tree_res.item(iid, text=CHECK_ON if cur else CHECK_OFF)
        self._update_del_label()

    def _select_res(self, on):
        for iid in self.sel_vars:
            self.sel_vars[iid] = on
            self.tree_res.item(iid, text=CHECK_ON if on else CHECK_OFF)
        self._update_del_label()

    def _invert_res(self):
        for iid in self.sel_vars:
            v = not self.sel_vars[iid]
            self.sel_vars[iid] = v
            self.tree_res.item(iid, text=CHECK_ON if v else CHECK_OFF)
        self._update_del_label()

    def _picked(self):
        idxs = [int(iid[1:]) for iid, v in self.sel_vars.items() if v]
        return sorted(idxs)

    def _update_del_label(self):
        idxs = self._picked()
        size = sum(self.rows[i]["size"] for i in idxs)
        if idxs:
            self.btn_del.config(
                text=f"删除勾选项（移入回收站）  {len(idxs)} 项 / {core.fmt(size)}")
            self.btn_del.config(state="normal")
        else:
            self.btn_del.config(text="删除勾选项（移入回收站）", state="disabled")

    # ================= 操作 =================
    def open_report(self):
        if not self.html_path or not os.path.exists(self.html_path):
            messagebox.showinfo(APP_TITLE, "还没有生成报告，请先扫描。")
            return
        try:
            if IS_WIN:
                os.startfile(self.html_path)
            elif sys.platform == "darwin":
                subprocess.run(["open", self.html_path])
            else:
                subprocess.run(["xdg-open", self.html_path])
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"打不开报告：{e}")

    def export_list(self):
        idxs = self._picked()
        if not idxs:
            messagebox.showwarning(APP_TITLE, "请先勾选要导出的项。")
            return
        p = filedialog.asksaveasfilename(
            title="保存删除清单", defaultextension=".txt",
            initialfile="待清理清单.txt",
            filetypes=[("文本文件", "*.txt"), ("批处理", "*.bat")])
        if not p:
            return
        lines = [self.rows[i]["path"] for i in idxs]
        try:
            if p.lower().endswith(".bat"):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("@echo off\nchcp 65001 >nul\n")
                    for x in lines:
                        f.write(f'rmdir /S /Q "{x}" 2>nul\n')
                        f.write(f'del /F /Q "{x}" 2>nul\n')
                    f.write("echo 完成 & pause\n")
            else:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(f"# qB 孤儿文件清理清单  {time.strftime('%Y-%m-%d %H:%M')}\n")
                    f.write(f"# 共 {len(lines)} 项\n\n")
                    f.write("\n".join(lines))
            messagebox.showinfo(APP_TITLE, f"已导出 {len(lines)} 项到：\n{p}")
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"导出失败：{e}")

    def do_delete(self):
        idxs = self._picked()
        if not idxs:
            return
        size = sum(self.rows[i]["size"] for i in idxs)

        # 二次确认：删之前再核一遍这些路径有没有被种子引用
        stale = []
        for i in idxs:
            p = self.rows[i]["path"].lower()
            if p in {x.lower() for x in self.sd} or p in {x.lower() for x in self.sf}:
                stale.append(self.rows[i]["path"])
        if stale:
            messagebox.showerror(
                APP_TITLE,
                "⚠️ 检测到以下路径现在已被种子引用，已停止删除：\n\n"
                + "\n".join(stale[:10])
                + ("\n…" if len(stale) > 10 else "")
                + "\n\n可能在这些文件扫描之后又被加回 qB 了，请重新扫描。"
                + "未删除任何文件。")
            return

        preview = "\n".join("  • " + self.rows[i]["path"] for i in idxs[:8])
        if len(idxs) > 8:
            preview += f"\n  …以及另外 {len(idxs) - 8} 项"

        if not messagebox.askyesno(
                APP_TITLE,
                f"即将把 {len(idxs)} 项（{core.fmt(size)}）移入回收站：\n\n{preview}\n\n"
                f"• 删除后可在回收站还原\n"
                f"• 回收站有容量上限，超大文件可能被系统直接永久清除\n"
                f"• 此操作不可撤销（回收站清空后）\n\n"
                f"确认删除吗？"):
            return

        self._set_busy(True)
        self._progress(0, "determinate")
        threading.Thread(target=self._t_delete, args=(idxs,), daemon=True).start()

    def _t_delete(self, idxs):
        ok, fail = 0, []
        for n, i in enumerate(idxs):
            p = self.rows[i]["path"]
            self.q.put(("delprog", (n, len(idxs), p)))
            try:
                err = to_trash(p)
            except Exception as e:
                err = str(e)
            if err:
                fail.append((p, err))
            else:
                ok += 1
        self.q.put(("deldone", (ok, fail)))

    def _on_deldone(self, d):
        ok, fail = d
        self._progress(100)
        self._set_busy(False)
        msg = f"完成：{ok} 项已移入回收站，释放空间可到回收站查看。"
        if fail:
            msg += "\n\n以下项删除失败（可能正被 qB 或其他程序占用）：\n" + "\n".join(
                f"  • {p}  ({e})" for p, e in fail[:10])
        messagebox.showinfo(APP_TITLE, msg)

        # 删完顺便把已删的从列表里去掉
        gone = []
        for iid, on in list(self.sel_vars.items()):
            idx = int(iid[1:])
            if on and not os.path.exists(core._lp(self.rows[idx]["path"])):
                gone.append(iid)
        for iid in gone:
            self.tree_res.delete(iid)
            self.sel_vars.pop(iid, None)
        self._update_del_label()
        self._log(f"已删除 {ok} 项" + (f"，{len(fail)} 项失败" if fail else ""))

    # ================= 事件轮询 =================
    def _poll(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "connected":
                    self._on_connected(data)
                elif kind == "rows":
                    self._on_rows(data)
                elif kind == "prog":
                    self._on_prog(data)
                elif kind == "delprog":
                    n, tot, p = data
                    self._progress(n / tot * 100 if tot else 0)
                    self._log(f"删除中 {n}/{tot}：{p}")
                elif kind == "deldone":
                    self._on_deldone(data)
                elif kind == "err":
                    self._on_error(data)
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _on_error(self, msg):
        self._progress(0, "determinate")
        self._set_busy(False)
        self._state("● 未连接", "#c0392b")
        self._log("出错了，详见弹窗")
        messagebox.showerror(APP_TITLE, msg)

    def _set_busy(self, b):
        self.busy = b
        st = "disabled" if b else "normal"
        self.btn_conn.config(state=st)
        self.btn_scan.config(state=st if b else
                             ("normal" if (self.sd or self.sf) or
                              self.tree_roots.get_children() else "disabled"))
        self.btn_del.config(state="disabled" if b else
                            ("normal" if self._picked() else "disabled"))


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
