#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
qBittorrent 孤儿文件扫描器 —— 通用版

回答一个问题：盘上哪些文件已经不在做种，却还占着空间？

特性：
  - 零第三方依赖，Python 3.8+，Windows / Linux / macOS 通用
  - 自动从 qB 种子路径反推扫描根目录，不硬编码盘符
  - 配置持久化，第二次起一条命令直接跑
  - 输出可视化 HTML 报告（勾选 → 生成删除脚本，不自动删）

用法：
  python qb_orphan_scan.py                 首次会交互式配置
  python qb_orphan_scan.py --reconfig      重新配置
  python qb_orphan_scan.py --roots F:\\PT  手动指定扫描根（可多个，跳过探测）
  python qb_orphan_scan.py --no-html       只输出文本
  python qb_orphan_scan.py --min-size 500  只报告大于 500 MB 的孤儿（默认 50）
"""

import argparse
import json
import os
import re
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

IS_WIN = os.name == "nt"
CONFIG_NAME = ".qb_orphan_config.json"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " \
     "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
SKIP_NAMES = {".ds_store", "thumbs.db", "desktop.ini", ".part", "pagefile.sys",
              "hiberfil.sys", "swapfile.sys", "system volume information",
              "$recycle.bin", ".qb_orphan_config.json", "qb_orphan_report.html"}
# 下载器未下载完成的临时文件后缀
PARTIAL = {".!qb", ".!ut", ".!bt", ".part", ".crdownload", ".opdownload",
           ".aria2", ".unconfirmed", ".torrent.part"}
PARTIAL_BASE = (".!qb", ".!ut", ".!bt", ".part")


# ============================== 基础工具 ==============================

def fmt(b):
    if b >= 1024 ** 4:
        return f"{b / 1024 ** 4:.2f} TB"
    if b >= 1024 ** 3:
        return f"{b / 1024 ** 3:.2f} GB"
    if b >= 1024 ** 2:
        return f"{b / 1024 ** 2:.1f} MB"
    return f"{b / 1024:.0f} KB"


def norm(p):
    """归一化路径：统一分隔符、去掉末尾分隔符"""
    if not p:
        return ""
    p = p.replace("\\", os.sep) if IS_WIN else p
    p = os.path.normpath(p)
    while len(p) > 3 and p.endswith(os.sep):
        p = p[:-1]
    return p


# ------------------------------ 长路径支持 ------------------------------
# Windows MAX_PATH 默认 260 字符：超过后 isfile/getsize/walk 会直接失败，
# 导致「目录里明明有文件却被算成 0 字节 / 种子被误判为缺失」。
# 用扩展长度前缀（长路径前缀）绕过限制。非 Windows 平台原样返回。

def _lp(p):
    """给路径加上 Windows 长路径前缀，绕过 MAX_PATH 限制。非 Windows / 空路径原样返回。

    关键：必须先用 normpath 把正斜杠统一成反斜杠，再拼前缀；否则像
    前缀+ "E:/x/y" 这种混用分隔符的路径依然会报 WinError 3。
    拼上前缀后不可再 normpath（会破坏前缀的「不做解析」语义）。
    """
    if not IS_WIN or not p:
        return p
    p = os.path.abspath(os.path.normpath(p))
    if p.startswith("\\\\?\\"):
        return p
    if p.startswith("\\\\"):                 # UNC: \\server\share
        return "\\\\?\\UNC\\" + p[2:]
    return "\\\\?\\" + p


def _unlp(p):
    """剥掉长路径前缀，还原成普通路径；用于展示给用户、以及与种子路径集合比对。"""
    if not p:
        return p
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


def ps_quote(s):
    """把字符串包成 PowerShell 单引号字面量（内部单引号翻倍）。

    生成的删除命令用 `Remove-Item -LiteralPath <本函数结果>`，
    单引号字面量不解析变量/通配符，配合 -LiteralPath 正好安全处理
    带 `[]`/`*`/空格 的种子文件名；
    路径需先经 _lp() 变成全反斜杠的长路径形式。
    """
    return "'" + str(s).replace("'", "''") + "'"


def vol_root(p):
    """返回路径所属的卷/盘根，如 F:\\ 或 /"""
    if IS_WIN:
        m = re.match(r"^([A-Za-z]:[\\/])", p)
        return m.group(1) if m else None
    return "/"


def list_volumes():
    """列出本机所有可用卷"""
    if IS_WIN:
        out = []
        for c in string.ascii_uppercase:
            root = f"{c}:\\"
            try:
                if os.path.exists(root):
                    out.append(root)
            except OSError:
                pass
        return out
    return ["/"]


def dir_size(p):
    tot = 0
    for dp, _, fn in os.walk(_lp(p), onerror=lambda e: None):
        for f in fn:
            try:
                tot += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return tot


# ============================== qB Web API ==============================

class QBError(Exception):
    pass


class QBClient:
    """
    qB v5 有 CSRF + Host 校验：必须带 Referer 与浏览器 UA，
    且 SID cookie 要手动从 Set-Cookie 提取（自动 cookiejar 常常收不到）。
    """

    def __init__(self, base, user, pwd, timeout=20):
        self.base = base.rstrip("/")
        self.user = user
        self.pwd = pwd
        self.timeout = timeout
        self.sid = ""

    def _req(self, path, data=None):
        url = self.base + path
        headers = {"Referer": self.base + "/", "User-Agent": UA}
        if self.sid:
            headers["Cookie"] = self.sid
        body = None
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(url, data=body, headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            raw = r.read()
            for sc in (r.headers.get_all("Set-Cookie") or []):
                kv = sc.split(";")[0].strip()
                if kv.upper().startswith("SID="):
                    self.sid = kv
            return raw

    def login(self):
        try:
            ret = self._req("/api/v2/auth/login",
                            {"username": self.user, "password": self.pwd})
            txt = ret.decode("utf-8", "replace").strip()
        except urllib.error.HTTPError as e:
            if e.code == 403:
                raise QBError("登录被拒(403)：qB 已临时封禁本机 IP，"
                              "请在 qB 设置里把本机加入 IP 白名单，或等待封禁解除")
            raise QBError(f"登录失败 HTTP {e.code}")
        except urllib.error.URLError as e:
            raise QBError(f"连不上 qB：{e.reason}\n"
                          f"  请确认 qB 正在运行，且已开启 Web UI（设置→Web UI→启用）")
        if txt and txt.lower() not in ("ok.", "ok"):
            raise QBError(f"用户名或密码错误（qB 返回：{txt}）")
        if not self.sid:
            raise QBError("登录未返回 SID，可能 qB 版本过旧或 Web UI 未正确启用")
        return True

    def version(self):
        return self._req("/api/v2/app/version").decode().strip()

    def torrents(self, timeout=120):
        old = self.timeout
        self.timeout = timeout
        try:
            return json.loads(self._req("/api/v2/torrents/info?limit=0").decode("utf-8"))
        finally:
            self.timeout = old


# ============================== 配置 ==============================

def config_path(explicit=None):
    if explicit:
        return explicit
    return os.path.join(os.getcwd(), CONFIG_NAME)


def ask(prompt, default=""):
    s = f"{prompt}" + (f"  [默认: {default}]" if default else "")
    try:
        v = input(s + "\n> ").strip()
    except EOFError:
        return default
    return v or default


def load_config(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(path, cfg):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        print(f"  [!] 配置保存失败：{e}")
        return False


def interactive_config(old, host_hint="http://127.0.0.1:8081"):
    print("\n" + "=" * 70)
    print("  首次使用 —— 配置 qBittorrent Web UI 连接")
    print("=" * 70)
    print("提示：Web UI 需在 qB「设置 → Web UI」里启用。\n")
    cfg = dict(old)
    cfg["host"] = ask("qB Web UI 地址（含端口）", old.get("host") or host_hint)
    cfg["user"] = ask("用户名", old.get("user") or "admin")
    cfg["password"] = ask("密码", old.get("password") or "")
    return cfg


# ============================== 扫描根探测 ==============================

def _seed_content_path(t):
    """取一个种子对应的本机路径：content_path 优先，回退 save_path + name。

    seed_paths / seed_index 都必须走这一个函数，保证两处判定完全一致。
    """
    cp = norm(t.get("content_path") or "")
    if not cp:
        sp, nm = norm(t.get("save_path") or ""), t.get("name") or ""
        cp = os.path.join(sp, nm) if sp and nm else ""
    return cp


def _iter_seed_paths(torrents):
    """产出 (种子, 归一化路径)，路径为空的种子直接跳过。"""
    for t in torrents:
        cp = _seed_content_path(t)
        if cp:
            yield t, cp


# 常见 PT 站：域名关键字 → 友好名。按关键字长度从长到短匹配，先命中先用。
SITE_NAMES = {
    "ptchdbits": "CHDBits", "chdbits": "CHDBits",
    "m-team": "M-Team", "mteam": "M-Team",
    "pandapt": "熊猫PT", "pterclub": "PterClub",
    "zmpt": "织梦PT", "zhuimeng": "织梦PT", "zhumeng": "织梦PT",
    "hxpt": "好学PT", "haoxue": "好学PT",
    "hdhome": "HDHome", "hdkyl": "麒麟PT", "hdsky": "HDSky",
    "hdtime": "HDTime", "hdchina": "HDChina", "hdcity": "HDCity",
    "hdatmos": "HDAtmos", "hddolby": "HDDolby", "hdarea": "HDArea",
    "hhanclub": "憨憨", "hdfans": "HDFans",
    "springsunday": "春天", "keepfrds": "FRDS", "frds": "FRDS",
    "totheglory": "TTG", "ttg": "TTG", "ourbits": "OurBits",
    "ubits": "UBits", "btschool": "BTSchool", "ptcafe": "PTCafe",
    "crabpt": "螃蟹PT", "13city": "13City", "agsvpt": "AGSVPT",
    "tangpt": "糖果PT", "soulvoice": "SoulVoice", "longpt": "龙PT",
    "cspt": "CSPT", "qingwapt": "青瓦PT", "t-baozi": "包子PT",
    "baoz": "包子PT", "rousi": "肉丝", "ptsbao": "烧包",
    "discfan": "DiscFan", "nanyangpt": "南洋PT", "lemonhd": "LemonHD",
    "pthome": "PTHome", "pttime": "PTTime", "haidan": "海胆",
    "opencd": "OpenCD", "sunnytk": "SunnyTK", "leniter": "Leniter",
    "dmhy": "动漫花园", "iyuu": "IYUU", "hxptorg": "好学PT",
}
_SITE_KEYS = sorted(SITE_NAMES.items(), key=lambda kv: -len(kv[0]))

# 常见的前缀，用于兜底时把域名主体抠出来
_HOST_PREFIX = ("tracker.", "announce.", "www.", "pt.", "on.", "tr.", "t.", "bt.")


def _site_of(t):
    """从种子的主 tracker 猜站点名。

    只用 torrents/info 自带的 tracker 字段，不额外逐个调 trackers 接口
    （1765 个种子逐个请求会非常慢，主 tracker 已经够用）。
    """
    url = (t.get("tracker") or "").strip()
    if not url:
        return "未知"
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        host = ""
    if not host:
        return "未知"
    for key, name in _SITE_KEYS:
        if key in host:
            return name
    # 兜底：抠出域名主体，如 tracker.example.com → Example
    body = host
    for pre in _HOST_PREFIX:
        if body.startswith(pre):
            body = body[len(pre):]
            break
    body = (body.split(".")[0] or host).strip()
    if not body:
        return "未知"
    return body[:1].upper() + body[1:]


def seed_paths(torrents):
    """从种子列表提取本机实际路径（content_path 优先，回退 save_path+name）"""
    dirs, files, missing = set(), set(), []
    for t, cp in _iter_seed_paths(torrents):
        # 用长路径前缀判断存在性，避免 >260 字符的种子被误判为「文件已丢失」
        if os.path.isdir(_lp(cp)):
            dirs.add(cp)
        elif os.path.isfile(_lp(cp)):
            files.add(cp)
        else:
            missing.append((t.get("name", ""), cp))
    return dirs, files, missing


def seed_index(torrents):
    """建立「路径 → 引用它的种子」索引，用于展示辅种详情。

    返回 {小写路径: {"path": 原始大小写路径, "seeds": [种子信息, ...]}}
    种子信息含 name / hash / site / state。

    路径提取规则与 seed_paths() 共用 _iter_seed_paths()，两处不会打架。
    """
    idx = {}
    for t, cp in _iter_seed_paths(torrents):
        key = cp.lower()
        info = {"name": t.get("name", ""),
                "hash": t.get("hash", ""),
                "site": _site_of(t),
                "state": t.get("state", "")}
        slot = idx.get(key)
        if slot is None:
            idx[key] = {"path": cp, "seeds": [info]}
        else:
            slot["seeds"].append(info)
    return idx


# ------------------------------ 同名种子提示 ------------------------------
# 只加提示、绝不改判定：任何被 qB 种子指向的路径仍然是 covers（seeds>0），
# 「名字相同但路径不同」的文件依旧是孤儿、依旧可以被勾选删除。
# 用户混淆的场景：qB 里有个同名种子指向 E:\PT发布，磁盘上 F:\PT\保种 还有一份。

# 比对时允许剥掉的扩展名：单文件种子常把扩展名写在种子名里，
# 目录型种子则是裸目录名；两边都做同一套归一化后就能对上。
_NAME_DUP_EXT = {".mkv", ".mp4", ".m4v", ".avi", ".ts", ".m2ts", ".mov",
                 ".wmv", ".flv", ".rmvb", ".iso", ".vob", ".webm",
                 ".flac", ".ape", ".wav", ".mp3", ".m4a", ".dsf", ".dff",
                 ".torrent", ".srt", ".ass", ".ssa", ".nfo"}


def _name_key(s):
    """把种子名/路径末段折成可比较的名字键（小写、去临时后缀、去媒体扩展名）。

    对「The.Movie.2012.mkv」和「The.Movie.2012」这样的组合返回同一个键；
    非媒体扩展名（如 .txt）保留，避免把不同文件误当成同名。
    """
    s = _unlp(str(s or ""))
    s = s.replace("/", os.sep).replace("\\", os.sep).rstrip(os.sep)
    base = os.path.basename(s).strip().lower()
    if not base:
        return ""
    # 下载未完成的临时后缀：.mkv.!qB / .part / .!ut ...
    changed = True
    while changed:
        changed = False
        ext = os.path.splitext(base)[1].lower()
        if ext in PARTIAL:
            base = os.path.splitext(base)[0].strip()
            changed = True
    ext = os.path.splitext(base)[1].lower()
    if ext in _NAME_DUP_EXT:
        base = os.path.splitext(base)[0].strip()
    return base


def _same_path(a, b):
    """两条路径是否指向同一处（忽略大小写、分隔符差异与长路径前缀）。"""
    return norm(_unlp(str(a or ""))).lower() == norm(_unlp(str(b or ""))).lower()


def annotate_name_dups(rows, idx, max_paths=5):
    """给「无辅种的孤儿行」附加 nameDup 提示：qB 里有同名种子，但指向别处。

    入参 idx = seed_index() 的返回值；rows 会被原地修改。只处理 seeds==0 的行，
    指向本行路径的种子一律排除（那种情况本来就是 covers，不该提示）。
    返回被标注的行数，便于自测/统计。

    写入字段：r["nameDup"] = {"n": 同名种子数, "paths": [其它 content_path...],
                              "sites": [站点名...]}；paths 去重后最多 max_paths 条。
    """
    if not idx or not rows:
        return 0

    # 名字键 → 种子记录。同一个种子可能同时由「种子名」和「content_path 末段」
    # 命中，用 seen 防止它在同一个键下被重复计数。
    by_name = defaultdict(list)
    for slot in idx.values():
        cp = slot.get("path") or ""
        for sd in slot.get("seeds") or []:
            rec = {"path": cp, "site": sd.get("site") or "未知",
                   "name": sd.get("name") or "", "hash": sd.get("hash") or ""}
            keys = set()
            for src in (cp, rec["name"]):
                base = os.path.basename(
                    _unlp(str(src or "")).replace("/", os.sep).replace("\\", os.sep)
                    .rstrip(os.sep)).lower()
                if base:
                    keys.add(base)
                k = _name_key(src)
                if k:
                    keys.add(k)
            for k in keys:
                bucket = by_name[k]
                mark = (rec["hash"] or (rec["name"], cp))
                if any(existing["_mark"] == mark for existing in bucket):
                    continue
                item = dict(rec)
                item["_mark"] = mark
                bucket.append(item)

    n_hit = 0
    for r in rows:
        if r.get("seeds"):
            continue
        row_path = r.get("path") or ""
        keys = set()
        base = os.path.basename(
            _unlp(str(row_path)).replace("/", os.sep).replace("\\", os.sep)
            .rstrip(os.sep)).lower()
        if base:
            keys.add(base)
        k = _name_key(row_path)
        if k:
            keys.add(k)
        if not keys:
            continue
        matches, seen = [], set()
        for key in keys:
            for rec in by_name.get(key, ()):
                if _same_path(rec["path"], row_path):
                    continue     # 指向本行的种子 = covers，不是「同名在别处」
                mark = rec["_mark"]
                if mark in seen:
                    continue
                seen.add(mark)
                matches.append(rec)
        if not matches:
            continue
        paths = []
        for rec in matches:
            p = rec["path"]
            if p and not any(_same_path(p, x) for x in paths):
                paths.append(p)
            if len(paths) >= max_paths:
                break
        sites = sorted({rec["site"] for rec in matches if rec["site"]})
        r["nameDup"] = {"n": len(matches), "paths": paths, "sites": sites}
        n_hit += 1
    return n_hit


def _depth_target(p, vol, depth):
    """把路径 p 按 depth 折算成扫描根。
    depth=0 → 卷根本身（F:\\）
    depth=1 → 卷下第一层（F:\\PT）        【默认，覆盖最全】
    depth=2 → 卷下第二层（F:\\PT\\刷流）
    """
    if depth is None or depth <= 0:
        return norm(vol)
    rel = os.path.relpath(p, vol)
    parts = [x for x in rel.split(os.sep) if x and x != "."]
    if os.path.isfile(_lp(p)):
        parts = parts[:-1]                     # 单文件种子取它所在目录
    if len(parts) <= depth:
        return norm(vol if not parts else os.path.join(vol, *parts))
    return norm(os.path.join(vol, *parts[:depth]))


def detect_roots(seed_dirs, seed_files, depth=1):
    """
    从种子路径反推候选扫描根：{卷: [(根目录, 种子数), ...]}

    策略：向上聚合到「卷根下第 depth 层」，而不是下钻到种子目录本身。
    理由：孤儿的本质是"没有种子引用的东西"，只扫种子所在目录会漏掉
    「整个目录都没种子」的大块残留 —— 而那往往才是主要空间占用。
    """
    by_vol = defaultdict(list)
    for p in list(seed_dirs) + list(seed_files):
        vr = vol_root(p)
        if vr:
            by_vol[vr].append(p)

    result = {}
    for vr, paths in sorted(by_vol.items()):
        cnt = Counter()
        for p in paths:
            cnt[_depth_target(p, vr, depth)] += 1
        # 去掉互相包含的项（保留更上层的那个）
        final = []
        for r, n in cnt.most_common():
            if any(r.lower().startswith(k.lower() + os.sep) for k, _ in final):
                continue
            final = [(k, c) for k, c in final
                     if not k.lower().startswith(r.lower() + os.sep)]
            final.append((r, n))
        result[vr] = sorted(final, key=lambda x: -x[1])
    return result


# ---------------------------------------------------------------------------
# 盲区补充探测
# ---------------------------------------------------------------------------
# detect_roots() 只从「种子路径」反推扫描根。任何没有任何种子引用的目录/整卷
# 都不会出现在候选里 —— 而这些目录里的文件恰恰 100% 是孤儿候选。真机上这导致
# 整卷 Y:\（保种/刷流/电影/…）和 E:\电影、E:\电视剧 等兄弟目录完全扫不到。
# 下面这组函数补上这个盲区：只做「枚举每卷第一层目录」（O(目录数)，不递归），
# 思路与性能都安全；具体筛选逻辑拆成纯函数，便于单测。

# 系统/软件/回收站类目录：自动补盲区时永不加入候选，避免把 C:\Windows 塞进来
BLIND_SKIP_NAMES = {
    "windows", "program files", "program files (x86)", "programdata",
    "users", "boot", "efi", "recovery", "documents and settings", "$recycle.bin",
    "system volume information", "perflogs", "config.msi", "inetpub",
    "intel", "360recyclebin", "360rec", "360downloads", "onedrivetemp",
    "windowsapps", "wpsystem", "$360section", "360sandbox", "dds",
}

# 没有任何种子引用的卷上，只补「看起来像 PT/媒体资料」的目录名，
# 避免把整卷的软件安装目录一股脑塞进候选。种子卷不做此过滤（全部补）。
BLIND_MEDIA_HINTS = (
    "pt", "保种", "刷流", "种子", "电影", "电视剧", "剧集", "音乐",
    "有声书", "评书", "漫画", "电子书", "小说", "资料", "发布", "下载",
    "看书", "学习", "游戏", "云盘", "incomplete", "nas",
    "download", "media", "movie", "music", "video", "torrent", "yszl",
    "backup", "cache", "cloud",
)


def is_media_like(name):
    """纯函数：目录名是否像 PT/媒体资料目录（用于无种子卷的保守补盲区）。"""
    low = (name or "").lower()
    return any(h in low for h in BLIND_MEDIA_HINTS)


def seeded_volume_keys(seed_dirs, seed_files):
    """纯函数：返回至少被一个种子路径引用过的卷键集合（小写、带尾分隔）。"""
    keys = set()
    for p in list(seed_dirs) + list(seed_files):
        vr = vol_root(p)
        if vr:
            keys.add(vr.lower().rstrip(os.sep) + os.sep)
    return keys


def enumerate_first_level(volumes=None):
    """枚举每个卷的第一层目录（不递归，快）：{卷键: [目录路径, ...]}。

    卷键形如 "E:\\"（小写、带尾分隔），与 seeded_volume_keys() 一致。
    """
    vols = list(volumes) if volumes is not None else list_volumes()
    out = {}
    for vol in vols:
        key = vol.lower().rstrip(os.sep) + os.sep
        dirs = []
        try:
            entries = list(os.scandir(_lp(vol)))
        except OSError:
            out[key] = dirs
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            low = e.name.lower()
            if e.name.startswith(".") or low in SKIP_NAMES or low in BLIND_SKIP_NAMES:
                continue
            dirs.append(norm(os.path.join(vol, e.name)))
        out[key] = dirs
    return out


def unreferenced_first_level(dirs_by_vol, seed_paths, seeded_vols=None):
    """纯函数：挑出「本地存在、但没有任何种子引用」的第一层目录。

    dirs_by_vol: {卷键: [目录, ...]}（来自 enumerate_first_level）
    seed_paths:  种子路径可迭代对象
    seeded_vols: 有种子引用的卷键集合；None 时从 seed_paths 推断

    规则：
      - 有种子引用的卷：该卷所有未被种子引用的兄弟目录都补进来
        （它们和种子在同一批 PT 数据区，几乎必然是孤儿所在）；
      - 完全无种子的卷：只补名字像 PT/媒体资料的目录，避免候选被软件目录淹没；
      - 以上两种情况都会再排除系统/软件/回收站目录（BLIND_SKIP_NAMES / SKIP_NAMES），
        即使调用方直接传入未过滤的目录也不会把 C:\\Windows 之类补进候选。

    返回 {卷键: [(目录, 0), ...]}，与 detect_roots() 同结构。
    """
    sl = [str(p).lower() for p in seed_paths]
    if seeded_vols is None:
        seeded_vols = set()
        for p in sl:
            vr = vol_root(p)
            if vr:
                seeded_vols.add(vr.lower().rstrip(os.sep) + os.sep)
    seeded_l = {str(v).lower().rstrip(os.sep) + os.sep for v in seeded_vols}
    out = {}
    for vol_key, dirs in sorted(dirs_by_vol.items()):
        picked = []
        seeded = str(vol_key).lower().rstrip(os.sep) + os.sep in seeded_l
        for d in dirs:
            dl = str(d).lower()
            # 目录本身是种子内容路径，或种子在它下面 → 已被引用，不补
            if any(p == dl or p.startswith(dl + os.sep) for p in sl):
                continue
            if not seeded and not is_media_like(os.path.basename(dl.rstrip(os.sep))):
                continue
            # 二次过滤：纯函数自身也必须免疫系统/软件目录，不能只靠调用方
            # enumerate_first_level() 先过滤。否则一旦种子落在 C:\...\Downloads，
            # C:\Windows / C:\Users / Program Files 会被当成「有种子卷的兄弟目录」补进来。
            base = os.path.basename(dl.rstrip(os.sep)).lower()
            if base in BLIND_SKIP_NAMES or base in SKIP_NAMES:
                continue
            picked.append((d, 0))
        if picked:
            out[vol_key] = picked
    return out


def merge_detect(seed_roots, blind_roots):
    """纯函数：把盲区根并入种子根，结构仍为 {卷键: [(根, 种子数), ...]}。

    同一路径去重；种子数多的排前面，同数按路径字典序，保证输出稳定可测。
    """
    out = {}
    key_map = {}
    for v, items in seed_roots.items():
        disp = v
        key_map[disp.lower()] = disp
        out[disp] = list(items)
    for v, items in blind_roots.items():
        disp = key_map.get(str(v).lower(), v)
        bucket = out.setdefault(disp, [])
        seen = {str(r).lower() for r, _ in bucket}
        for r, n in items:
            rl = str(r).lower()
            if rl not in seen:
                seen.add(rl)
                bucket.append((r, n))
    for v in out:
        out[v].sort(key=lambda x: (-x[1], str(x[0]).lower()))
    return dict(sorted(out.items(), key=lambda kv: str(kv[0]).lower()))


def detect_roots_ex(seed_dirs, seed_files, depth=1, volumes=None,
                    include_blind=True):
    """detect_roots() 的增强版，返回 (种子根, 盲区根) 两个同结构 dict。

    include_blind=False 时盲区根为空（保留旧行为，供回归对照）。
    """
    seed_roots = detect_roots(seed_dirs, seed_files, depth)
    if not include_blind:
        return seed_roots, {}
    dirs_by_vol = enumerate_first_level(volumes)
    blind = unreferenced_first_level(
        dirs_by_vol,
        list(seed_dirs) + list(seed_files),
        seeded_volume_keys(seed_dirs, seed_files))
    return seed_roots, blind


def choose_roots(detected, seed_dirs, seed_files, depth=1, non_interactive=False,
                 blind_set=None):
    """把探测结果呈现给用户并让其确认

    blind_set: 属于「盲区补充」的根路径小写集合，仅用于展示标注。
    """
    blind_set = blind_set or set()
    cands = []
    for vr, items in sorted(detected.items()):
        for r, n in items:
            cands.append(r)

    def is_media_blind(r):
        """盲区根里「名字像媒体资料」的才默认勾选，其余（VMware 之类）默认不选。"""
        return r.lower() in blind_set and is_media_like(
            os.path.basename(r.lower().rstrip(os.sep)))

    def default_cands():
        """种子根 + 媒体样盲区；非媒体样盲区需显式按编号/路径选择。"""
        return [r for r in cands
                if r.lower() not in blind_set or is_media_blind(r)]

    if not cands:
        print("\n  [!] 未能从 qB 种子路径推断出任何本机目录。")
        print("      常见原因：qB 跑在另一台机器（NAS）上，路径对本机不可见。")
        print("      请用 --roots 手动指定本机要扫描的目录。")
        return []

    def show():
        print("\n" + "=" * 70)
        print(f"  扫描根目录探测结果（聚合到卷根下第 {depth} 层）")
        print("=" * 70)
        i = 0
        idx = []
        for vr, items in sorted(detected.items()):
            print(f"\n  卷 {vr}")
            for r, n in items:
                i += 1
                idx.append(r)
                if r.lower() in blind_set:
                    tag = ("盲区·媒体样(默认扫)" if is_media_blind(r)
                           else "盲区·非媒体(默认不扫)")
                else:
                    tag = f"{n} 个种子"
                print(f"    [{i:>2}] {r}    （{tag}）")
        return idx

    idx = show()
    if non_interactive:
        print("\n  非交互模式：采用种子目录 + 媒体样盲区（非媒体盲区需 --roots 指定）")
        return default_cands()

    print("\n  直接回车 = 扫描种子目录 + 媒体样盲区（非媒体盲区按编号选）")
    print("  支持：编号(如 1,3,5) / 新路径 / all / d2(改聚合层级) / d0(整个盘)")
    while True:
        try:
            sel = input("> ").strip()
        except EOFError:
            sel = ""
        if not sel:
            return default_cands()          # 直接回车 = 安全默认
        if sel.lower() == "all":
            return cands                    # 显式 all = 连非媒体盲区一起扫
        m = re.fullmatch(r"[dD](\d)", sel)
        if m:
            depth = int(m.group(1))
            sr, br = detect_roots_ex(seed_dirs, seed_files, depth)
            detected = merge_detect(sr, br)
            blind_set = {r.lower() for _, items in br.items() for r, _ in items}
            cands = [r for _, items in sorted(detected.items()) for r, _ in items]
            idx = show()
            continue
        out = []
        for part in sel.split(","):
            part = part.strip().strip('"')
            if not part:
                continue
            if part.isdigit() and 1 <= int(part) <= len(idx):
                out.append(idx[int(part) - 1])
            elif os.path.isdir(_lp(part)):
                out.append(norm(part))
            else:
                print(f"  [!] 忽略无效项：{part}")
        if out:
            return out
        print("  没有有效选择，请重新输入（或回车全选）")


# ============================== 核心扫描 ==============================

# 辅种路径的目录体积最多算这么久（秒）；超预算的只标「体积未统计」，
# 免得扫整盘时光算种子目录体积就卡上几分钟
COVER_SIZE_BUDGET = 20.0


def scan(roots, seed_dirs, seed_files, min_bytes, progress=None, seed_index=None):
    """扫描孤儿，并（可选）整理辅种详情。

    progress(stage, cur, total, msg) 为可选回调，
    stage ∈ {walk(遍历，total=0 表示未知), size(算体积), cover(整理辅种), done}。

    seed_index 为 seed_index() 的返回值。传入时额外产出「被种子引用的路径」，
    这些行 seeds > 0、绝不允许删除，只用于核对辅种情况。
    孤儿行（seeds == 0）的逻辑与体积阈值过滤保持原样。
    """
    known_d = {p.lower() for p in seed_dirs}
    known_f = {p.lower() for p in seed_files}

    # 祖先集合：这些目录下"有种子内容"，可以继续下钻
    occupied = set()
    for k in known_d | known_f:
        p = os.path.dirname(k)
        while p:
            if p in occupied:
                break
            occupied.add(p)
            npd = os.path.dirname(p)
            if npd == p:
                break
            p = npd

    orphan_dirs, orphan_files = [], []
    seen = [0]

    def emit(stage, cur, total, msg=""):
        # 不做异常兜底：允许回调抛出中断异常（用户点「中止」时 GUI 靠这个停下）
        if progress:
            progress(stage, cur, total, msg)

    def walk(root):
        root = norm(root)
        if not os.path.isdir(_lp(root)):
            print(f"  [!] 目录不存在，跳过：{root}")
            return
        stack = [(root, False)]
        while stack:
            cur, covered = stack.pop()
            seen[0] += 1
            if seen[0] % 200 == 0:
                emit("walk", seen[0], 0, cur)
            cl = cur.lower()
            if cl in known_d:
                continue
            new_cov = covered or (cl in known_d)
            try:
                # scandir 用长路径前缀（能读进 >260 字符的深层目录）
                entries = list(os.scandir(_lp(cur)))
            except (PermissionError, OSError):
                continue
            if not new_cov and cur != root and cl not in occupied:
                n = sum(1 for e in entries if not e.name.startswith("."))
                orphan_dirs.append((cur, n))
                continue
            for e in entries:
                try:
                    isdir = e.is_dir(follow_symlinks=False)
                except OSError:
                    continue
                # 记录/比对一律用「不带前缀」的普通路径，避免 \\?\ 泄漏到结果与 UI
                full = os.path.join(cur, e.name)
                if isdir:
                    if e.name.lower() in SKIP_NAMES:
                        continue
                    stack.append((full, new_cov))
                else:
                    if covered or new_cov:
                        continue
                    if e.name.lower() in SKIP_NAMES or e.name.startswith("."):
                        continue
                    if full.lower() in known_f:
                        continue
                    if os.path.dirname(full).lower() in known_d:
                        continue
                    orphan_files.append(full)

    for r in roots:
        print(f"  扫描中：{r} ...")
        emit("walk", seen[0], 0, r)
        walk(r)

    print("  计算目录体积 ...")
    nwork = len(orphan_dirs) + len(orphan_files)
    rows = []
    for i, (p, n) in enumerate(orphan_dirs):
        emit("size", i, nwork, p)
        s = dir_size(p)
        # 非空目录却算出 0 字节：多半是长路径/权限导致内容没读到，
        # 绝不能当「空目录」给可清建议 —— 标 sized=False，无论阈值都列出来交人工确认
        if s == 0 and n > 0:
            rows.append({"path": p, "size": s, "items": n, "kind": "dir",
                         "sized": False})
            continue
        if s >= min_bytes:
            rows.append({"path": p, "size": s, "items": n, "kind": "dir"})
    for j, f in enumerate(orphan_files):
        emit("size", len(orphan_dirs) + j, nwork, f)
        try:
            s = os.path.getsize(_lp(f))
            ok_size = True
        except OSError:
            s, ok_size = 0, False
        if ok_size and s < min_bytes:
            continue
        # 读不到体积的行（sized=False）永远列出，交人工确认
        rows.append({"path": f, "size": s, "items": 0, "kind": "file",
                     "sized": ok_size})

    for r in rows:
        r["seeds"] = 0
        r["sites"] = []
        r.setdefault("sized", True)
        # 供导出脚本生成「支持长路径」的删除命令（\\?\ 全反斜杠形式）
        r["lp"] = _lp(r["path"])

    # ---------- 辅种详情：被种子引用的路径也产出行 ----------
    cover_rows = []
    if seed_index:
        roots_l = [norm(r).lower().rstrip(os.sep) for r in roots]
        cand = [(k, v) for k, v in seed_index.items()
                if any(k == r or k.startswith(r + os.sep) for r in roots_l)]
        dir_keys = {k for k, v in cand if os.path.isdir(_lp(v["path"]))}
        budget = time.time() + COVER_SIZE_BUDGET
        for i, (key, slot) in enumerate(sorted(cand, key=lambda kv: kv[0])):
            emit("cover", i, len(cand), slot["path"])
            # 父目录已经在结果里时，跳过它下面的条目，免得重复计数
            if any(key != dk and key.startswith(dk + os.sep) for dk in dir_keys):
                continue
            p = slot["path"]
            if os.path.isdir(_lp(p)):
                kind, items = "dir", 0
                try:
                    items = len(os.listdir(_lp(p)))
                except OSError:
                    items = 0
                if time.time() > budget:
                    size, sized = 0, False
                else:
                    size, sized = dir_size(p), True
            else:
                kind, items = "file", 0
                try:
                    size, sized = os.path.getsize(_lp(p)), True
                except OSError:
                    size, sized = 0, False
            sites = sorted({s["site"] for s in slot["seeds"] if s.get("site")})
            cover_rows.append({
                "path": p, "size": size, "items": items, "kind": kind,
                "seeds": len(slot["seeds"]), "sites": sites,
                "verdict": "有辅种", "sized": sized,
                "seedNames": [s["name"] for s in slot["seeds"][:8]],
            })

    allrows = rows + cover_rows
    # 孤儿排前面（主场景），组内按体积从大到小
    allrows.sort(key=lambda x: (1 if x.get("seeds") else 0, -x["size"]))
    # 只加提示：同名种子指向别处时给孤儿行标 nameDup，判定/可删状态不受影响
    if seed_index:
        annotate_name_dups(allrows, seed_index)
    emit("done", nwork, nwork, "")
    return allrows


def classify(rows):
    """按扩展名粗分类，给用户删留建议"""
    VIDEO = {".mkv", ".mp4", ".ts", ".m2ts", ".avi", ".rmvb", ".iso", ".mov",
             ".wmv", ".flv", ".m4v", ".webm", ".mpg", ".mpeg", ".bdmv", ".vob"}
    AUDIO = {".flac", ".ape", ".wav", ".mp3", ".aac", ".m4a", ".dsf", ".dff",
             ".opus", ".ogg", ".wv", ".tta"}
    SUB = {".srt", ".ass", ".ssa", ".vtt", ".sub", ".idx", ".sup"}
    IMG = {".jpg", ".jpeg", ".png", ".bmp", ".gif", ".webp", ".tiff"}

    for r in rows:
        p = r["path"]
        covered = bool(r.get("seeds"))
        # 体积没统计出来（非空却 0 字节 / 长路径·权限读不到）：绝不建议清理，交人工确认
        if not r.get("sized", True):
            r["cat"] = "体积未统计"
            r["advice"] = "需确认"
            r["covered"] = covered
            if covered:
                r["advice"] = "已辅种"
            continue
        if r["kind"] == "dir":
            ext = ""
            try:
                for f in os.listdir(_lp(p)):
                    e2 = os.path.splitext(f)[1].lower()
                    if e2 in VIDEO or e2 in AUDIO or e2 in PARTIAL:
                        ext = e2
                        break
            except OSError:
                pass
        else:
            ext = os.path.splitext(p)[1].lower()
        # 未下载完成的临时文件优先判定（.mkv.!qB / .part / .!ut ...）
        if (ext in PARTIAL
                or os.path.splitext(p)[0].lower().endswith(PARTIAL_BASE)
                or p.lower().endswith(PARTIAL_BASE)):
            r["cat"] = "下载未完成残留"
            r["advice"] = "可清（未完成）"
            continue
        if ext in VIDEO:
            r["cat"], r["advice"] = "视频/原盘", "可清"
        elif ext in AUDIO:
            r["cat"], r["advice"] = "音乐", "可清"
        elif ext in SUB:
            r["cat"], r["advice"] = "字幕", "可清"
        elif ext in IMG:
            r["cat"], r["advice"] = "图片", "可清"
        elif ext == ".torrent":
            r["cat"], r["advice"] = "种子备份", "保留"
        elif ext in {".nfo", ".txt", ".url", ".json", ".db"}:
            r["cat"], r["advice"] = "元数据", "可清"
        else:
            r["cat"], r["advice"] = "其他", "自行判断"
        # 目录名带刷流/发布等关键词的提示
        low = p.lower()
        if "刷流" in low or "brush" in low:
            r["cat"] = "刷流残留"
            r["advice"] = "优先清"

        # 有辅种的行只用于核对，永远不给「可清」建议（安全底线）
        r["covered"] = covered
        if covered:
            r["advice"] = "已辅种"
    return rows


# ============================== 跨站辅种统计 ==============================

def cross_seed_stats(covers):
    """汇总跨站辅种统计（纯函数，便于单测，不依赖 I/O）。

    入参 covers：build_html 里的「已辅种路径」列表，每行含
      "sites": [站点名, ...]（同一条覆盖路径内的站点已按 set 去重）
    返回 dict：
      "dist":      {1: n1, 2: n2, 3: n3, "4+": n4}
                   —— 按「该路径被几个不同站点引用」分组；>=4 归入 "4+"
      "top_sites": [(站点名, 路径数), ...] 降序，取前 12
                   —— 路径数 = 引用该站点的 covered 路径数
      "ncover":    covered 路径总数
      "nsites":    不同站点总数
    """
    dist = {1: 0, 2: 0, 3: 0, "4+": 0}
    site_count = Counter()
    for r in covers:
        sites = set(r.get("sites") or [])
        n = len(sites)
        if n >= 4:
            dist["4+"] += 1
        elif n in dist:
            dist[n] += 1
        for s in sites:
            site_count[s] += 1
    return {
        "dist": dist,
        "top_sites": site_count.most_common(12),
        "ncover": len(covers),
        "nsites": len(site_count),
    }


# ============================== 站点视角：跨站覆盖 ==============================
#
# 用途：回答「我这个站的种子，被别的站辅种得怎么样？」
#   —— 用来决定能否停掉某些站的做种（内容还有别的站在做 = 可以放心停）。
#
# 判定基准：某条路径的「其它站数」= 引用该路径的站点集合去掉本站在之后的个数。
#   0  → 只有本站做种（孤立：停掉就没人做了）
#   1/2→ 还有别的站兜底
#   >=3→ 归入 "3+"（停掉影响很小）

def _path_site_map(idx):
    """把 seed_index 折成三张表：路径→站点集合、站点→路径集合、站点→种子数。"""
    key_sites, site_paths, site_seeds = {}, {}, Counter()
    for key, slot in idx.items():
        names = set()
        for sd in slot.get("seeds") or []:
            s = sd.get("site") or "未知"
            site_seeds[s] += 1
            names.add(s)
        key_sites[key] = names
        for s in names:
            site_paths.setdefault(s, set()).add(key)
    return key_sites, site_paths, site_seeds


def site_coverage(idx, others_top_n=8):
    """按站点汇总跨站辅种覆盖情况（纯函数，便于单测，不依赖 I/O）。

    入参 idx = seed_index() 的返回：{小写路径: {"path":..., "seeds":[{site,...}]}}

    返回 {"sites": [...], "npath_total": N, "nsites": M}
    每个站点一项：
      site        站点名
      nseeds      该站种子数
      npaths      该站引用的去重路径数
      solo        只有该站在做种的路径数（停掉就绝种）
      covered     至少还有 1 个别的站兜底的路径数
      pct_covered covered / npaths 的百分比
      avg_others  平均其它站数
      dist        {0: n0, 1: n1, 2: n2, "3+": n3}，按其它站数分组
      others_top  [(站名, 共同路径数), ...] 该站最常被哪些站一起做种，降序前 N
    """
    key_sites, site_paths, site_seeds = _path_site_map(idx)
    out = []
    for s, keys in site_paths.items():
        dist = {0: 0, 1: 0, 2: 0, "3+": 0}
        cot = Counter()
        tot = 0
        for k in keys:
            others = key_sites.get(k, set()) - {s}
            n = len(others)
            if n >= 3:
                dist["3+"] += 1
            else:
                dist[n] += 1
            tot += n
            for o in others:
                cot[o] += 1
        npaths = len(keys)
        solo = dist[0]
        out.append({
            "site": s,
            "nseeds": site_seeds.get(s, 0),
            "npaths": npaths,
            "solo": solo,
            "covered": npaths - solo,
            "pct_covered": round((npaths - solo) * 100.0 / npaths, 1) if npaths else 0.0,
            "avg_others": round(tot * 1.0 / npaths, 2) if npaths else 0.0,
            "dist": dist,
            "others_top": cot.most_common(others_top_n),
        })
    out.sort(key=lambda r: (-r["nseeds"], r["site"]))
    return {"sites": out, "npath_total": len(idx), "nsites": len(out)}


def site_detail(idx, site, limit=None):
    """列出某站引用的全部路径，按「其它站数」升序 —— 最孤立的排最前。

    limit 只截断返回条数，不改变排序。
    """
    rows = []
    for key, slot in idx.items():
        seeds = slot.get("seeds") or []
        by_site = {}
        for sd in seeds:
            by_site.setdefault(sd.get("site") or "未知", []).append(sd)
        if site not in by_site:
            continue
        others = sorted(set(by_site) - {site})
        rows.append({
            "path": slot.get("path", ""),
            "n_others": len(others),
            "others": others,
            "n_seeds": len(seeds),
            "mine": [{"name": x.get("name", ""), "hash": x.get("hash", ""),
                      "state": x.get("state", "")} for x in by_site[site]],
        })
    rows.sort(key=lambda r: (r["n_others"], r["path"].lower()))
    return rows[:limit] if limit else rows


# ============================== HTML 报告 ==============================

HTML_TPL = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>qBittorrent 孤儿文件报告</title>
<style>
:root{
  --bg:#0d1117;
  --card:rgba(22,27,34,0.65);
  --bd:rgba(240,246,252,0.08);
  --tx:#e6edf3;--dim:#7d8590;
  --acc:#2f81f7;--acc2:#58a6ff;
  --ok:#3fb950;--warn:#d29922;--danger:#f85149;
  --purple:#a371f7;--teal:#1abc9c;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{
  min-height:100vh;
  background:
    radial-gradient(at 15% 0%,rgba(99,102,241,0.18) 0%,transparent 45%),
    radial-gradient(at 85% 0%,rgba(168,85,247,0.12) 0%,transparent 45%),
    radial-gradient(at 50% 100%,rgba(20,184,166,0.08) 0%,transparent 45%),
    var(--bg);
  color:var(--tx);
  font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;
  padding:32px 28px 60px;
  -webkit-font-smoothing:antialiased;
}
.hero{
  position:relative;overflow:hidden;
  background:linear-gradient(135deg,rgba(99,102,241,0.18),rgba(168,85,247,0.12) 50%,rgba(20,184,166,0.08));
  border:1px solid rgba(99,102,241,0.25);
  border-radius:18px;padding:36px 36px 32px;
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
}
.hero::after{
  content:'';position:absolute;top:22px;right:22px;width:48px;height:48px;
  background:url('data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAPIAAAFJCAYAAAChEnCmAAEAAElEQVR4nMT9B5wcxZU4jr/umd1VQAGRswETbIMNJuecs+Gczuezz5ejv8bnhHHO4HA+x7tztsk5CBRAiBwFIiMhJJRzWIVNM13/z6v3Xr1X1T27K2b9/5W9aGa6u7rCy6myRrMB1BwAZPyZPjn+kPHveoe/4r+55Hvoi3/KQpfad9qypC95d3hfBuD8D8536PvUV5jx080Vs9A7qCP+kvvPzhX6rA7YjEIWovUcSvP3f9S/9OmHHxZFx0Ujxnn7xaYh+ufweRlzOh1ZHf7XXguf38o1HkCOa4R7QvdlZlxhr2Q/kvWnZ/C/srPxGtGdTd7Y5N3mAQt1vk9ZFxl0lifwB9pHCUblmoWa8ucYdpL1Elzw/RTcnZkdf3TOrK15TTwffS/e739N4Ivuwt9kvuEF8X1ZBrQSeEH+TZdGLiXTlK2iD2GXYwz0+5S8NPqmC2Sv6QgYJOwGOAtQ9oVVvbtBvuKXIkaIjOZDy5E8W2pDIXU8Lif9ZxWLVAJHBV4kMvRsBdCE/uQRS6SSMcqrqsYfhpFshO+PuzdrTgQ+AsWKz0iEUsBUxA7kNswhK43f74PsfWnvwg0Qr3U6WRfel2VIHAUfFKJj/NFnwyczRuwtvC2CEyFKjHC2U36ff9r8XsXjwpTCrAqCASSq/poyHbsceWniAZArFi7QWr03blXAbxemCvjjRS81u2rmt8ARwvWhEMv2gZuaRxTN/yVz1fHlBAgGV+LrKSeOx6MEtEzUSqN2YXUN0UpJO3OFFH6jzhn4/L1mjVJgC5tt5CAPbHmgsfG6mEkZoLRwEfDSMCVFYovo8bXoYUHQiLbIaMpcFyr3wH4XxoDEMdmEUh88tfDupH+/tuVxGOjSkYbbLXLzSpl3q8QzCIS02Gv8uR4osYfQzBLa+E5DxeJOkUJYxLbilh2Q5ULagZ90oGxGJHHcRxiQ/M4iG7+LesuZUtHE42XNfR/UDW9AgF0SkWTpY4mIxGL6q3nKSLOoAiL5nFJL6Z/fL2uIRCQS87TPWPIx62WJR8Rxed4WEgTR45sNpFioseKa6T9AGqMo90+rz4iejtGSbBY/gzQSEUhZyfI8/d2yWK5qTSyPFTUsM/NJ3yOfy4AdQNqojzRmImJCSPRJs978YBDzDdGxTUafezUFX1QYQmxnZh9OSEKKe2EVFNbrfmAZchwRM2t0GTctbKZMjBA+ixBCBkAbW0m9k98E3eKl180JOkNEkRjRIrghwApIEbAlQS7/EedI80Ck1I5YBDRiq8yBpowPCILiWulcI9HcP2/Zh1OgkFl6gqkbSP+lexQg4jEEwm/Fass5HfVvOXcWkXYlcGGN+BklAhVSjSGM9N0SJ1oXEnvxFzNP/3s6TnleUE/frVxc3xOYskzM76sdM++BEHnHQO3XVx5GwoswLLAro4+JB45doE37bIJziAco0ibsOSGsAQkDtxVYYJ1aYCFaXxwbabUKaywVBpwS+KFxCdh4GDbQQ0vrIGs00eggHaLhS4Aj47UXYMVfcHIWzHmBS3irAB8TKcVEmggPlsctlDboYxlOuBY2S4GVrlngIuIi4hP+zs9ldn7ECRWNFACJg5hx+uey0sbo3HHT8QfuHwHfr5twctzFRllXZGnF+fHzGC2YBD1RnmsaxpKIWoZwWR1WJRkZv32J9G8AOgK2POY+AsQRd2S44PGovsv3iGjj/7H94/MxU7C8Jwb4hMNFurA8VTf82hkipQapWMS0BJfhOrOGJ7M+fugoickaCbwIPIosIONUVUEIHMGv2aNwB0l3uscMz+EOlDDl/oJ0e/9eS0TomhC5eoyFtYSzxQPUXqwWwFRYqEcEbErrosWUQQgV9WthF0sARO7DZhAr4tQWIS3S4f2yUHYElhvrxpE4h0Oomm9VX0RVo/Fkdrzp2iknIVEwkRqi8Qug8eZVceOob1kDK2XYZrhYQBT7TrsvyXhK6waVa1Hu36xZxGWECFStszAAJXChRVJJzv1bmMjNGK1FW95rzVT1cv8lPGgmaiMSbrsWujZERBHh5Fo6fkt8UtgVomckjDBeKwW4CljUa1nTc2RLNQUo7cvselqzeooQ5WdiRLair5jp7eCF2+v9ZO7nBYqMKxahCZBIJcApsMAjTCGZtHIvEc3URmAXX8QmdcEYMdoyxnSVSl8S7hZvAROFCreZN8iJxcuKwOra0Q234rrdeJSKqvbJ9lnuP9p/w71D/wwvKMlEDN+Lqna903VI/QEWJuKeUoQJv5kOKhlFJvsm46+8sYJgJYzEJSpcwnnlLQRPqlrE60/2AqXFQmzysipkxmftQKU1CYZavVYXPVgEQrMcaqMW6hnhaQwyccfRcCL9WRc3BraYctpX6CZHpv6wKIrMtNjGyRH0qwRQonlkyb3xO2P9zL7eSgxsLEvnH3S4lDBaApSMzyJWQCpLdyxEip4Zr3mjMQDr12+Evv4et8P222ednV0KI7Z/252lqSXESqYeIXes62qnZs28yKtEuhKnomYRON1zJrreHSMEWFoJpfVT0DAsslqDpmUMch+vbfCMsT3CEDpXuV6x0dOrUaUZ6x7TO6ztwroq5SeBD2Vcdqz+SWMsj5hxmJblPtF44mnIb7GRyt5t74rFiFKvvIIxcphxGmoZbbb4PCJki1vM+ZKP4ScUdYjAKLfUecXok0gtHLQirodqV4Dl+bL2LazN9j26TRVcHKDRaMKKlSvd5Ml3u1tuvmXhokWLXH9/Py/nYP0bIhcCD9Lb0n2NV1fJsAU23ed0xSp2Pfmc7p6FU+t/hor9Kw8zlkximNe/qsCfaot0/EIh2lXX0jklz1RNM/o9QexoG2j8deEl9D2ytZsbhdMRVdDAJCuSGl2Lr1u/YuSCKO0ZclPRQexo5Rm8bp9JaXq6QdKVUN2Yn6u4hWNtKsKWFlBRRYz9lvPS/aiLsYspUFghcKK3pbuVhEYIl4w4ouiLqVsp2RsWy/H/zcLBhu5ueOaZZ+BjH/uYf3rChPHujDPGuJ122jnLczRWmv7NXumSG8nArpd9N6sIpBqRRdXOm1aC1oRERF0DJdLi2rFQIoOxBjdo/Zlhz5mfY6t0xeM8Zv0tRSy5biU0wzX9vaSuRNvFUkqAgWj9LMNILNiCoCJdqJsift4bvCzFsfwsg6woyGAg1lKyuMUkosyFjYWz4p20Xux8NwAdrJlCEGRdS/tEupeGCKp+rK9TaSB2fShSCgraLVI9i0UZMXIxUFt+G/bZcDFDJnSu+hpDMtSVV5KIZU3thkYgGfcfI5qdDYeY8o1berbA88/Pdscec1y0Y9OnT3VHHnl0ts02Y3kOVuyt6j+2SkfN2BKs7z7MPdnjSt7g+2UPCbtdTK+Rf1QHJoOL31ktWGfBmxBZk4cl2JMhTpiWlRv1HZZQqVpY5r+p2C7rJ3uX4FnybByi2Wqu9GsugEwhYOXOo2bjx8J9OCGiuC7cwkQhsnQKd9QNcd61Upg5qXAWbs/xOgJEjf9UFKJoGb7ZWymNASGMTacvAXYpNyQimFpiBcHtBsXUkCZbREaR0ob69WgmV6xvWgBOOV28q3xfoHrpmlIfaLRcsmSpe+SRh19Nt+3BB2fet2jxItcs2LjjX1MVRKJziFtiseaNJv4j+09AF4iEGKy9W07CBWXebGDl9SQ4YZ8tP8i7w8SgymJe3tMs+kv33erFlrfZ+eIv6mJVbiD3GAkR91SkOj/HRhlpw7baaDB8v3ElGbhJ51RiPkGStESJ/upV7iXDo5JWQaETM5nySUNFA/IPhtjyHUoLGyNHel8sBmbBsGDvk3utMSEef8zvq+YZzzCeY7w+SlHlv7XkLjuuKjeMHau9XjUumueq1SvgzrvufP0/P/3Zd6Qj/trXvnn6NuPGvTRumw+63XffnTsQF0lVf+nndIz2GrssLcfzlE36T/c06ctIdvHsZEfUlZOCdiDGYImvcC87P/pN5JcYRm1/wkTKexrdyZZ6fW8rBihrk0oBZf4et3TNdPRK0OV5hl8SrbXT8DBbBknkFDIgrLA8JPoSW5aJMwtos5UxIJHZWKG4ItKE/nX5VNRJRLcK/hSGbMRPWcySmFdaymSRS+tvExUMwknCRTrikNliwYGeC+vCnZf0u2DtTQFOuTdyhu7ujXDDjTds/vu/+weUnVu2n//sJ2ved+ll2+2www78riTqq9S/zFHDZlW81cAXi8Z0I133nNb/aOddAfAsVWl0gg3tZNE77KfAgd2rnLtR63C6z4IyLpWChku0Q0SgReR0yVRCCmthdF4Ce8P4Ki3ucc9hhQWIDEGT1fKXmkWDFXRV8EO0Soq4FsY1q0wRM8Tj8veA2CYaJhM3EevBlqNb15F0Gb5WLV2RTEkIhdW/q7hJulkWkA1SR1FW5v7gVjL92zWR6Yf7VesLn/xrxf+dSg6CPOm77frTKAea/TDj/pnurLPObAWNUbv1llvc2eeclXV1jVZDWbqusuhhoK0arYVGIdFeUFw6dtLkcZo9Dj54s5+l5Aq7J7EXJEZgFZed+T3mcBZuUkJQRUYtsphAF0PHw20xM6efmSkFYT9xaRLMW8kllUZLXdLTFs9kjIGxqKk4tpKGQaSm+HTk8oz8ZIwDYrUOVp3YChin5NF9upm8wIj0Jowvpl8q3MRxLkrXoywUDywyDn1H5K1KASCJUgujY0Ocfaveo9QWN5XC62SaFmKtZGGfNetv+w+bqPwPbQxvzH/DTZs25XoYZrvkfe/LXn31FRcbpazoYQHf6r9mIe19Id5aiB5TsCJdIztvu6OsQ0d3KjLHUgqjR/CgKKPJ7CuiVEUxGpl1NIbTgGDJOtEbxOhlRhd8ivKowhSEtxmkdMkcEJ790sj4q6IPUzzjZ+RKNCR6NlfuY/8xHUepghXvsZgS7lcOG1Ea7itCMTarW3qbDKn0zXI3b6Sy2BgWKPEplyhpuiGppTvdfLssaf8JK05IjwV1mr8YaEx2S6l/+27TP9uniqKA7o3dcM/kyQuuvvr7H4StaJPvnvzUypUrg9hPa2KIbXCFmf0IsGjFQhV9LUFStSYhguH3mOPGKxcDmkFfMw7pN1jUQMciBCWes9IfgUHtLk4xTFvsgKy8yxLnrMxO9L8JsYs2PZqljs0+J79GYMvjahbNAI8aFmY7bFUaQA0DNttF9OIo8iWqypGsrB+ITRtTf7WmzMl7tYMIOaLfqziAvcVct4axCBHTpbTidAXnMogWj7Aqoicdhemj1L/xZ5r+cY03btoEMx64311y0ftaQeCg7Te//bW75OJLsm22GQd5XgWg1gduR5xSREv67D7TtQhNI7Fa+uedjHJ1U4HXEPqAyDZazOkoQzfJeD2+x3tSYg2RjzcmMGXCZI285bClIKkETg3q3eF3hMoxYa7ldS2vuW26BoTI/oUcI1sSJ+00yilUOnk2bpgMFK10IO4G/IepaEBkNTxIEoI623WhyHqpyRm51VuSUMcILFkPjd9tK0vIwlWF68nvEpyfXrOAId/ZNx3sA+JeETHN6sWt+mj97sIB9PRsgZdeetEdddQxbwmJpT3yyCPu4IMPysaOHWtEM8nqwlem0VkyZkkMsOsnd4p+KHAgbiVrzZb7eV2CL1/gy6Z/xiSb9pP7KGWsOd0D6UfFIAPbEgSkCKfliexe2WviBrQ4IvCie01wqskcqWqAuEAzobRacuCJ3GFdZGZe4d/0vZrGKk5F8iFX1juyA3IV1ziU0eMmDqym+kmoUpGzD1hexwsT4pjlTwcsOoqdmP8tQ1cOOxJs/34BmYAEv50AH/+FdwuAmP4DpU9FdenfXkvmll4L9FUIk/om/ebZdajso/W1gUYD3pg/3113ww3XQpvtuOOOy+bPn+8G+gc4sq4squq7DWKJP9+kAtp76VPBNg5ZB9kfy21qBIgh/VOUDkwfJAIolmIVPGvxGAMuZ+zjVj93NP7IkmL8uLzOYm3JfK0NdVQpy5Lx2wAQgVHcX/qT/j2rCdKHji+DDp90SJeojA8Nwb4jDb1Nx2++MywKWUq2WKRy/q/PBZaEf1ncONgifb7EGQ166gK3ahpk8tZYzlD9Gwo7ZD+tfs+H7F+lCktVS0KYuWZbFVUGWLlihXtg5gPLf/j9H34YRqBNnTrl5RUrlpeVSpsSGDX7PfWf2muELERLCanL/aTBHun7BLlbX6t+N0TcMr4WM6PWe1zlSaja4/L+ZsPuvyz5Dm8Pyn0H0Vq6Kw02KMCSqB8vhHhDtdKFvocIo6Xu1GfQBoxOYs1d+kkGXNE/95P61ELJIjsH+VbyY7NEUBK/ZJ7xu+NVshKKFdM4LLHE1YS2S/+2zyp/bvxu7G7z5i1w9+S73Qc/8IG2ROq0XX/9te6ss87Oxo+fYFx4Zq52TVp9ll1z6S4mHNVfV5GdSgjxquh/kkw3G65YFeMAyR7ze4NKXpY0QwsfExhluCwRXm8TUoSl6SrskZPGujDN49K7V1nsO+K5W3E8its31VJiPGFjl/aklzXPUnSTKthBli4itqbz2bVTN0e6kOazAE1YMzV3UFNdURHBVruMeX9Yk5T5VebdJghehcgthl3dP69VWLvUaBUTnEH7N8uyafMmeOCBB9yFF1w4okgs7fbbbnMnn3JyNm7cuKQMryEywbZgk+zTME+xhKv4K6CYRmZJF4SLsSEsIDKXv6lq1YZmZ7g4f7IIExHl4Yl8tqplHpUy0ldSqR62NbHeanDTjjrJw6+6ydgZ+HuoYBMSRZh1yc+EyIKIEBt9ogUIK25eb2KdI44jdYitjlG1G4ZjCaVmv7OQE/9fjKMOMcdVFuaYUIRxVWVJVRJn+2N5US1yq8UxJlI06higAzcpFWlIxhRxuZS4ZdA/0A/PzHrWHXtMe8atodrDDz/kDjv8sKyrcxRLS2bfLHGKyv+klnndU+XGtlEAiYbSxmTb7rv2Z39L7mzhTXC818qwq/bYSFURoqRSiIHIKkSWWfCeaS0zYRDV/UdZdCaoRiEphq8wXstwOBYikCZdOgklk+6UKlQ6+IOnmrOVTNJEuSlax7+ZoHtZ18Cg7aKbROxoI/hbVOxMANBG0BgmGbo2ItlQJWbtQkdVG6UIoMC6dGJLxVCIqpQ2avkSHq+1Saxavco98ujDc+DP3B599NEXVyxf6acm2Wu67mYfImkjmUvgqrZOiPGRskisxj+5kiUqVhXRk58U0EMuBsSJqr43I+HF+yxDHGqjFdi0orUdrRm1yYHVtw3Wv12TMKAIR+yf9piWfmKJuyxaCzMjihEoXhARtZPqiNN0E+w9cfKDa5VZYymPUDqDhzHHNlSLubCVDcruJ9OC1bwUbzqI6GuT4USSYX5sqG4IUUQLJQ8zUgOsjpz0H0Qrl8GWnk1w79Sp7rL3XfZn5cbSrr/+enfuOed4l5TnaIH7JhQwykNPJZFEZeFGqIaOQ8s1CXljwmi4VYnsq24arMuOrlABenZLBq5oRl0lpZmPNh6CJJKq5BxDECr6iLh7y/5j+5BdHX3ISBC8lmI+LSdZeh1ZjowZDpxUUUkRjMolXwTpjMbQop+0OG7M+WnQogLEBi/9V0uGyuSr43CMkSEqGZwYZYxYFnyLpn8CqCrLtaK5rg/3HwAhIRC2npd5Z7Pp4LnZz7kjDj/i/y9ILO2RRx50RxxxVFavIxGyHFiKEZistUi6sMPkInFRQQK71kbPDoxP3FlkWCUpx4aHSDcitsdrBiEcNoUhhRPqi8YVl8qK+Xnw6abjD8QbqvfR9B8P2orkhmma/vX95WIU9hpJABxfLnOgHFUVG+JAsZgqRgSEV9+Gb+i9yc5FzyiipABQUYPMTCQ2pqVXaY21MAKtY8wRlHPqVx1GzOsVkVXXI/0oJjLxMse/x6qxpeiCBK56jSAHLFO8atVq2HWXXeD/i/bGG/N8ymNHBxZatROx4YxSfCCRZNI4+qjKZsSWTB/SP/4uwT72mlwXju1vjH7PkmzzMMaSgErvxsyxGKZSG4rNFQgPluHbcPLwu4pheqslSNw/STxlEVwlFKjUqe15YryyccK1LpYOTn/hTyZRPDbTU9K41sjgz6I7M9LTbyz++MBhLSkac9mUEjtTplTu140Koq0sYJTQjt8pyoh6Vl+1ztP4yYMo3KzoX2JxZI52Dez4U187/+YT0fW7X5dAIDLA1NJ1a9fDn/50zWvw/1H73W9/M2PVqhUOa4DFIIULg1lNAqTpHBPAFCOl7HV0bwtfPibphzXSmAVB1zQem5ohkOFeUyIqst00Ud5J4LYsCdJzKQxZxG3l55VSvdJ36/4L5/xflNMQcCphDCKSBzjSz8FqrYQhja22AxAfKXcc3Dl285L7WQSNUdIOznC5IBrFFNqm6CtFtr/Z9ym9LlPPMk3XkFL5NbWYE4eJhR0hVRIvTHMUa3ksWcS5u/EaSV8iRRCB27BhAzz86EPugvP+PK6m4bZrr/mTO/3M07NJk7bj+UlrMZeo4ggiu0Qf6WkfKpUIO6mSZuwOxWRcm9R3ju8pN4EJuwdqrQirX6qVZUsdyTir3FYV3p2WrkzLaKxHJ15Hu0Q2o7BKUg4YosYuG6xeMd5KTSJexlbNJkFUURlZVNtb3KdM0F4TRG6hFPBqRFdVpqkcZRkgyHXkkZifrZqziPERoFtJpaQvVTAxFqd6enrg+RdedMccffT/p0hs630dfsSR2fhx45UUBn1e9EhZcCWTkR4cGcOqpL7Yt68kO9YjndERPXc1p0Rkti++L+q/9Mk2i0Dco+yfRdgUGc0+62zsXBOoYvFaCb0l/CluaJFLHUosTtu+IxKjCJKydQPYRhSJAkaiZmUEK5pr31YzsS4HEW8thxcRyW6/3EM1odJNUUoaxDHjoqAcZw2TD6J+acRx/5b722BTO4NYMjHrkUJciNdmt5UDwLOq58yZ42655eaboc32v7/8xeYrr/zC1Hb7Of30M7NXXn7J9ff3MUAZQPYL0Mrg1apEUav1MQiQ3KdngVnSLN8iNExgr/x7CpmqTvG1IOWmKJ/2X6UGJsgeXJ8Symn7adV/eQ4BV/gnkiDkEeqf/T0x8lahcrwwsZBVAaWlp9LNLC9BBYtK+rfCdflW6j9MP96x+KlEHVG0br24FmFlIQMyV+2n7cta1+R7uJf5TFH44nkPzJy54KrvXXUZtNE++5nLbznnnHPGXHbZ+8+AEWgzZsx4ZuHCN12zKWeDyRwSKceGWoXifuZ7JeFPoKxycysQM6ntnWkP0RCq91TlwHKLy+uWWxTkYN4lZy/rEb0UCGcZkn2/+cdWBEpDTgOYpEkcOlU/k9iPHC9EKtKWhVvletULEr3W9J9y+yrqOUgLsob2X55+TOHikcTkpzzGWFD2343oxzJYuYOhvkfjj6+tXbcOpk6d6j70wQ+1LVJPmzbFnXD8iYAeiTvvvB0++MEPt93nb379q+Z5559f22H7HcoXS9uW5uu2aOnGBctsDCP0zd4ors50nxzfURXGm74wHnh4xnfKYm2CMKV5VgKe+THQ65izRjhUcm8ZAc4GKFYEI7cQrW0T0aGV+GDfmsKIPEMnzlnxWWln2heYrKqqzU+QMonWKiOxnUM6Lsvd47R1ec5WoIrIXmX/ciEpiZNE38RALj5rtos3C3jppZdGBIl/8YufrzviiMN8sYCOjhqceOIJ8K1vfu3pdvv9+N98ojZr1rOu0WjE8pTdzmiRynussmFFwEiL5yloxIYspgxG4Syu8MJ3lgyodmzWc5HAdhhPBQ7EgJ08zuOWyDhPFJRLl0ei/Ws0X6xy2aaEzmZehTMuU0E6pVqSTxqH16WoGOdUxu6hlCPGZjV+LtTVrvoz+cWOsoEoIJ512HDEJ1uao/Q4mxPMf2HwKZm1udFV6XcVmx7NO13LimCBkLfq0Rg2bOiGu++afDu02a6+6ruvXHrZpRNHjd7Ggze6NbbbbhJ84EMfPgxGoJ199tnZ0mVLDSQLd0xIabhs1i7kJae5tVYcT09TMFRC9j5q5vzojPv3ud4SkKHCd3hzhvWtkrxif/g43xnV/5L4/nT8dnxVzb6b9jgN8iCGLwEwakDUKt1pmqZRITz48qmevA5sVky5ry64CM+JaSj4jO0m2k+SqC2TEe2VltUCvW4KVQtRipOFBWBiwxQP7cgkhEmVBbxqFsonl1uCYjeGx+EL4yX927GEKhiWKMk4JBm+6hmVSGKKb/309DsSo/UbNsJVV191x3e/+52LoY125RevmHrmWWcfiKV7qH/0xdI5uzvvtDPMnHnfEHLu8Npee70tW7FiuZaUtWf8ylxDPHOrNZImMMQSCochWnGU1lvL0RpemxDdlIMK15I/amLMsvsi2UoSExCYTsRYqvuP99g2vsePXYp2pFxfmBeOQbl+YFChb4tnVg5VoZ1XoZqypL+WDVJV8oUdroTzVfduNYbIjh1x2IqxRa/mHFE+RyiGVh2XXqsWxOOurSLAPnaxSITHmIr6a4lVWji9lfeiJSJu2d3djemDze98+9sXQpvtpJNOOmPPPffwHEcAxwOmc17MPvDAd8B11/1xRJD5jttv34A1wwofGWXYhMzZNyZ6gbFatUMrZ0bVWyJ2kMJbeJFyUruHLomwEhiyUpf/x8Kb2ZpIOrPvywbv38+xvMcx5Jq1KTHymNCFpawYQ6UGw+tsovYNtRBiErioULVUsGYgNjqEmPKj90T9m40KFSW9IFgSs2htRUyWfpLQDE9hq/ScVtE3sbgSMC8kg8u9LEP4qDSjI9nu6YZk7aoIhFqp/fp4f3EfPP/8C+7jH/+bilO9t65d86c/uHe+810watRow88op1ciocaO3QYOOeRQ+P73v9t2tNg//OM/TXju2edcXx+d8hhlu6Vxtun+VyIMsUlF0/RkEYt0se0lQi4Qycq+XD5L4I6V3mTIRprkEsaRPznKZqsav32/+cxYGeOuitOWiFihWhlJmknl4j4CMRm8Xk3UyhoB/1ImEea+NPIq6dNScnOfunY4sD1svugRZr1a9u8GkRz0ubBYZtHLfbSgEa3GEeCoKi0S624NwJIlS9xJJ51ULRZsRfv2t771zJFHHQXbTprk65lJ9QhaNyOI5jXYeedd4bjjjt8fRqCdeNLJ2ZIli93AQL+8IbnDrl1CPGN/S/RUbBKKiWQcfVDxqqz8jphrp+O0RKdVHL95JpqGCYRJ8LclqFQSsYo+o882CTR1tomMGWp2JYsaCtfJ7ZYuxLFdQkfKAoudu+3fbpC9JrpuvICkA8s1OxkzzqhguYpkFgxSCuf/mAtTQTwzVv4SpGkLdOlUSteq1A/doGajCUuXLnPT75u2GkagXXTRRe/ddZfdoFZLzzpibmREzI7OTtj37W+H6dOnjIiIfe89dy9dunSJt2SHd0dRbElxPJsSGZlj47rS4XxpYVd8D00lqSdu+4cykOs1Mg4RPDCxS56U+6rxILlW6r/MkKr7GOa1iv5jIifrQPflVWGXST5I0ix6cAVAsSCbywTjsjxxnEzZDRU3QUdLiWPRCVpS7XgmRoxP5uDdEv6UR3NDadKmjxKVMV/CdGwVDfPHP+E6r1m3Fh5+5GH4l3/+1wqH7Na1Rx99xO31tr2go7OD6yKYNfLDMwDr47gLGDN6LLz7Pe+Bm2++sW1k/rd//9RujzzyCKxduxYKVG+i9alAiKrytVaEtevP3Cvmwpb1WYSAwL2i/hO2o1GDQksqiHNoVf3bLwLoVmWguYbbbabcsPsXONL+Yw9PfISOELW8HDqmPev8SqaB8vsj4Le/lbOnWkkYul1lMad8ezy5eLtkq1O6K/+yFTEK2k+JihUNzUZZbmKzVqJnbPSTjqq/vx9eeukV91cf+auK2W9d+/nPf7rmvYe+x3NZPaLEztWWBLae3wJGjx6NIjZ881vfaNu//JGPfDR79ZWXHc4tzNu/WyK7bGWZiMoPrq4kBJ+O95EKMkksO6R7mBJ8e11sMynEp3s/mB6V9j+c5/RNQzfTf9JdKciKX5mL6NpqODG/s8p+9URsrmQ8cBH1ygQjHmaMeFV26LL4TplH6jGUa6nPMvV5Vo2z6nurMZfHH/dvo5symDf/DTfjgfvugxFo55573qS81mXWTMZB7pyYwBp3n3d31DwyX3ThRSPiX54xY+aM+fMXmI0abF1TkTEF/ipXzmB7VbUH1e8OGVCVsQGD9ZmOv4r52e/tCjtVMJpKp/I5ykcmMVnRRr+XB2r5K7l9okTniANLtJbwRmPRDjWyy8OPgzlkPhwdE6SRxHruJRIbjSpzSMdvczrT9UrcCEn/5c+Wa9tXxJuNn9auXw8zZjyw+htf+8bp0GZ75JGH3Y47bp+EEQrn4wLF4aC5WPSjXGskuDXYbbdd4Lbbb21bxP7q17526swHHljrz5MKvmT8Mx6DUtWIBFgDbbR7QKmdemZS6Ji7SPp3Q3BH36ekVvK7Ss+bd1mPRKv+SziXnkPG96b522F4LcYZYNRV2A2SWzUgxK5wDIDiHhqMG+uRZFZkpd8LdPLbvGmTeUSNgyPkaBG6KUhOgbuXLMAGgaMPKcVUx3oQSiKkq+g/9JM2c8pEuCwnZghwxeV68CNaqe+66y73r//8L23rxbfddqt717sOgnpHZ8JZrPrDx9a0at7FAlCvd8Hhhx0Gv/zlzza0O65/+ud/3u6uu+7s27JlC+nLVkqwxM3scSyiVu0zX9dUn3Qiyea7qB9bWsevjTlAUBlBaqBNOHMrhLPW6tIzRrUK16vwLEXoBMnT/nndytZ1I1NXGxWsllmlM9tFNKlgyVpHBVgqJ8j98dfy9GMJIV42CYPTp6zQbTcp5uDpwg4W5z3YBg6yoRhf1WjCU0897T720Y8ORzkatP38Zz9dc+SRR8I224wx66bShwtn8woCVAE5h/bxvRMmjIcTTzxp/Ne+9uWH2x3fJz7xt12PPfa4GxhoJEUP03UxTCHljC2kqIjjRXtizmIKrykzHRujbPfTFL80z4s1WNYs7d+OLV3nFlVP0vFnVTBUJaqn700NeNTyFMAtyFcZuFo3nnjiuqKx2zOJ001N/6Q3Rn9LsVK8MWON1spuUHLVggxZLVORLclusu8ud1fhftJHi8LB4sWL3d133303tNmuuOLzk48+5phJ222/XbJGMceIbQo4btXTVa2x7pcMdt11NzjhhBOOgxFoU+699/oFCxY4Df43mGLFZrtZVqwd7FpVSxFCWoUYSi3pp5UEltL7dGDB9VnRf+U16dAN3X/FGlWV/LU9s/spfplFOP/fEptPjVIxn055tS3tZwPE7TvtfwOXrRRNYkCNJQBDjMLRIem49UlbUCBetXRzU7dSIgImQ5NoMKz2MW3a1O5vf+tb50Ob7eSTTzlnn332gVpOB5zFayf1sqvmgM0aM0V800PT8loOBxx4INxww3WDyOPDa1d//wcfnDZtylKMXENCFlWfrRyPfWU19CixFQSyEtLg/Uv2k/aalLgtyZCxdKeXUrXAjDPqplVl1a3sP9SIt7gf40HkNqZyuFLqlcQCrbFFWy3ATouiJ9VVLwwP0Dc+qjUUxI1FHrrLFM/jXREUVFLC4phQlRBSJ6PQelLlLGgZgxHH/GuUaNB/LcU095tjYvXIFNt/+dgZvAV1xZdffdkdefhRwxFnBm233nqzO/Gkk2HC+PE8Zz12xJs5Coqr9t+Z4OA+USw0GrfwM68Fp8rRoOkoHln1tWvWwJQp93T/wz/804R2x/zYo49i2Gi2zbixnMJnOFmIDE5DHl18T0pMwxYme5AlCbyhMZTwNb3Ep0QG4cvuuel/uGdGybvDva1qdtkEHNu/PBczH/rFYqLpPxpEgfH0hMTymDVv68KKmCLxu1BxrwzUygTiFrKHcMkz5awjcYRJiGZYhEiEtSlqGvXlbxWROFl8IRN2DYL80LJ/Myd/KQWeItbv+DNyxv6BBrw+740RQeLf/Ob/msceewxMGI9ZTXZ++C+WqsVx4Hm/uoLq/kO3U42PNpX9kSQFfEaKSpAxcPvtt4eTTj55/FVXffuldsd9zLHHZq++9rLr7cMSQWxwDPtjRRl2B4VrFuD5t5K51hDZsBwu6YM+p/m81NRdKe+TSq+V/cv+y37bsVSKyGm6Y1qhNoVtZs7GO0vk2nZcloAVB+W08HQsQ7ZUHElnNdhzdjDD6X9rcKHVuLinxIXVXv926fRzs9mEBQvmu1tvu/khaLP9539+6oZTTz0933bbSQlxSfOby4ZKTTUtjz9LzwjmPjAja6eddobzz7/onTAC7YYbbrh27py5rjEgpWfLYykjLrwFGMoqc5WHhsdW/ccMphpe2+1/6PtaF9qIm999KdIdXpIcJqX/lYdSnaaqoE/6cj18tUxhpFcxiMnZU7x4yaFa4XT3qLi85JOWFyN9pwgveqIE9yfHg2inZk3MtRJ9YQGIRT48a/jee+8tPv7xT7Sd1fTsrGfcAQfuB51do4K6E4xIPhWwbuo0qx4vZ0bRuOl0wFAokWuRB3+vyTrjQ598BNqrr70IJxx/atsSxY//+0dLLrjgwl333GMvLyio1CTlbCsXtSRgxnBTLZLG3wmug0ETW5pEYZBK64obSW7Q2SficUk8j/uPpVH5LrelJsryc9WFs/gXOsQtZtXVQf/63SZbWfoe7jeZS2WqaV1F6XVKYqg8KK40Hntfyql0clGiRBDXkwB99MvZA8pkc0pjsf0bXdu4o3r7+uG52S/ASCDxjTfe6Pbb/wDo6BwVYqZbjUtL/Zp14sIKsWEsFBfSW40Fm/Y2h86OUXDA/gd6sb7defz7v31yt1lPz/I2A5Uf6b30vYICh3WtggeLDPI93TvpP1H1gi6b7LPpf1j8UsaX4g4M1n/F9dBScbk89nhMUjqIa6m7KB+5NNIW36XjFkBu9Iw05D26tUwCwlMB2QL11mwX65OmPFIJHpHwUIncqlr9eCF0ZlWZS2Zk9loLOtNoDMDs555z55x9dttcDHOGTzzxRBgzBo83tSKwGZ8HkKrqJnSfHkXCq5XkjVOzCQRx9FVX1xg48cST86985UsPtDufSy+7LHvyySdcX19vC+6bAnsVog7V3CAqmUUIzZkPcQ8JN7aQMRQelN8xnPvi/mIJ2OYk63Ftpf6DOZt+V5nU/FFpz2pSWV7WVhxUCo8l2xTi6c2gKx/n8i6cpWLLHpcXuioaZgjaOmhxPHlZRd+RJVOL6KHvdOrUKW3rxV+68srp5517wf477LC9VnMsrY8Fkjh0MAYKKomktFOIn94TFdIzXBuf2mGHneCcc845CUagTbn3npvnvPaqw0KD2mzuthl9NGc7uTRMcigdMovhryVNUJdWnCpbhcxx/2XcTQlmKsHJX3pPPO+qLa/m5YSredVgBXHkQbRs+7/oXdWTjDhwWj3DjsouRuUQ02djSksbYzl0FSUevH/tI33eIkj6/jLtWL+hG2Y++GDvl7/8lROhzXba6aefts+++0avpKN5ZHSDraWJqZZTICIcKc9BqWUKkc7X2t5///3htttuGQxbhtW+d9X3L5s+ffqcVatXGU7YCj5awYK5HiGOtAqukTxr0VSbcuJqGpJInoP0H99vO6q41zCnsvQpt9g4+Xgm+hZ74mnaWXo0ZMLdbVJCNPnoiw1Qt24eKnhGSRfMmYVLyysxJlsiwtKMqvAOUzGxag6SeB3EYomLlvGkVRKlfzvhshmB6aD/F5Pqn312lvu7v/270dBmu+aaP7p3v/vdXCSA9NWICfGY/dr79cEYAN0Hs696dlFyxq+WVNLiitYrLzHv9N6GX96DDz4YfvzjHy5qd36Xf/ozBzz66EOur7fHIDHvyaBSh+xnckZxqfietITbVfYvjdaCuk3Z3lb23/IdVfU7DJ4lrCRGV+ueS4Zt8CAvH2mZEJwqqsYD8f8ryStkFQ29VtHy6DfTfyRy2BEn2SgpgfOPJJEw0ZCFpLWKi27B/KNnDFHjDxhHvWz5Mnfaqae13MLhth/+6Afzjz/+RBiPQR8SVpmIaorUSlXTuKVo8FwlNPbhyzo2yuI1W7eRm4tKUzQz2Hbb7eDY447f/fNf+M+72p3npZd+IJs3b54/5ZGGUlEJM+W2YUqGKJVEclfxtlbSGF0ruyEp0KaUYt5SHhm8/1jsLuOZ7V9R2qKzjdmI38q8OjyfiNZVo7a/VQ04Tn9MY0HL31r1nwDboM+kzVD3yv6hov8IWyvelQ/aP242Vsb46U/+q+1zmn7wg6vmnnfuuW/bZZcdo9KwgYiV3B32d3MtmlveIjwzNUTb/otypB5T9D333AvOPffC82AE2kEHvyfr7l7nRXd9d9V80ua28pqr6LMVnOgz5dQfeabVu9M5pNmCVeNM319+JibPKaeJn/dyI/kZ1aAUo6MRXYUrBA4l9XqFZqgrRzlHuWl1Tn0u1UPILWSP8my1KFXX04mW6VlUb9hy6cgdkWTw8DUMnFi1aiXcdffdfd/73g/aOqcJ2yknn/r23XbdHWp5hz+JnhBIaxlLOmhU6sqvT52j05I5hdaqXrlmP1F/qOaIq0oInrk/y7y4v/fee8Pdd905FFUdVrv+2uuWrVm9hiUo64qy8GD2Mbomc7OSVl7BIRMXlvRhuKPGLWj/WRUDi2p0G3gq9Z+O0yxXyRVlr8U1wDWsNC6OEeIUE4nT7PpgQn5ZfNNvtvhe+oiILyUlM4geRECMNTU6Ec08a3WLqACbyPoStZVcT95X7t9cS6cb3qF94FMbN3bDc8895/72E5/AEh1ttdtvu9W9be+9YdToUVEyiRRtEACJyaNy5JIMxJfQQEZEtUzs4lBWu5Mpx7eJIRmMGTPGJ1f89Kc/XtHuvP/13/9jl2eeecpt2LC+nNFj170ElgaO4mMhIIaxVkQ+7SO+pNF/g71bWsossiH7j34YtP8qSVT7j0rSU80uRkUTdRPCGCPAZy4Q4LqqKBi0yIRK7iuFSaZrY5AtUNGq+bXqpFXfafnerSu+h5/wRML5C+a7++6bfiO02X7wg6vnHnHkETB2G04sCKwhfnccFVdxLpFIQeEIEjEMpbmy8jgfzF7xznhFtZ65tPHjJ8Cxxx6/46c//f+ua3f+5553QTZ//htuYGDAmEasjtwK6O1m2WspPCQc3c510P5bXasiFLY/gy/RHIbbf2s8U4yK61/Lw6YGbQVSBDHB/qD3Wv6Q0iL7SLCCBtFDr0lRtfIk03dW6S3ysy2Olz7SojjecPv3H+VALeePPn3ooYeXXnXV998PbbYLzr/w7dtvv4MpZVt+dTz2igUsfW4h0QSpIytbYiOBpyoZQci9g1q9BrvuujtccsmlH4ARaDNm3P/qokULnXeXVcYuJMUooj1thbguRpJW+7rVbST6Hw7zccPgznErBxEP9kwLM76VZqsf14fKYrhQmdj9VKJWJUqRikqtmqXcxv1UoujyvtTFQZ/9OU3r18ODDz8M//5v/74btNkeemim22effaFeRz031b8yE4NrQzD1UDnSaWv6e0ReU0CwehZyYspppnxsSReUZ+3cpSiB+csKX373oIMOgj/+6fftYIVvn/70Z9/x4IMzG+uwpC7lWlZwXzsm+7nq9a58Xwl+qvZ4uM1CeEX/oQCAgamW42vRDB4E+dYmgaU4wQ7digEa9mkXNKlFJO4njb6KBy4B/rGIzX+mbq/+JtS2YrFC7G0Vl6r4bvsPEVp2/K36T+OW6UtvXy88+fST7qMf+chb2f2o/fFPf3BHH3VMOBZLhTUz5so5yuFxgmCYSxzvrBKFVHQTrixJF7IOpoCdJBVEy6pRvLTHlMradFgc/xL44Y+unt/uevzN3/xdx2OPP+56tvQkVWH4xVUSgl+wKjGPW2QZNFsWGTiHkHJKsGhaVArZgoQhyq1wK+0/crla92oiVbnWeFAuvlfiWKnl03RcQdWqgjjDU5F9ouq+CgAscSpLjVNSa0Wdrem/SjGI12H+G/PdOWed0zYSf+ub33z6xONP4qT/8ru1yDw2yl4yNN4gquQU23GLRTpJYA+ys0tcUHkS2WbJbq3ChcJjdDl01PGvBmefdfbbLr/8k9e0uy4XXHBhNmfu3IpKNgnrCS3dYxdlcpWfabV1Feytsv/U/VQhKjKAlyPHKuAU3gqetWDHpYLWVZOPzPpV1El+s0eUQutBR47xwUSP9J1p/7YfI04Oq/8qHaRZeY4ttk1bNsLkKXfPgRFoZ5xx2mHbbT8JmkXTV9cMKYeCqGG9xf1kENS3goM5KHJLR4n34yHkzYrKG/xbcNPUjHsL+6ACBPQZbRYDJZ+pZk01oV4HqNXoKNA99tgDTjv9lA+NxNpMvvuOJzZ0r2txVbiYcKRkz116vGvVHpePKB0a7tL+YRA8MHszaBsKz2Ar8czKTXZwJQJlKIP5s9yfnq7IdIoIiH1HBaWxfadHBLUmRlvZf+q2SOYc+cwxN7cBd9892f3n5Z85ANps99xzl9tv//193S3cOCxCQEkE9miQhFBxFlPYXjY80XDjCNu4ZS0DW+iKmadRd2yxexoJlQeSPvO8Rno9qlSopdc64L2HHgG/+92vq7Bjq9oXr/zK0TfecOPGzT2bq+qxmjmYKbYCuKwFHa90K9m+DQIPp/9SP4Nde2t4ppddy2s5ZSElb3RDFx0LaW/+/ykVE4BBX2baHw84zCeiBP6aa3ktGU/4XCqtmfTf6og827+ZA0+tt7cXHn/iMffBD3yolVw27Hbjjde7Qw491Bx9moErCmg0+qHZxIqbQrRkoFYXpnUJCGiotkVNuoeKuitBwo6jldcILsPFSKNiB0cUn61cEJG4o6MTarlUJaF70CV13HEnwE9+8l/L2l2nv/+Hfxo3fdpU14clgqqSOvz0eX6pruvsLLNB4NcNIaHJJe4/G6r/1GUW40H8jrj/KOy2Mgc7KgpfmdwySEBIFVZUtGD0CiBE31s6ibNhBXLGI2qxyIP037qZ96TEIvoNfJWMBW++6U46sf2jT3/83/+95LDDD4dtJ06KaZDLoFkUgHWgNVwx1rACYkYjlSAaRTjh00GHjqK87PqVgVm8BXGgCIv5PNgsz6Beq0O91mF0dLR+U9t5553xPKmdr7jic5PbXa+LL740e+211zwyl0GxwiCZpT2k8GKknIAMrYj7cGGtqqWFt7Kt6D/h1unQW7xP+KkxdlW8q+rPiNO+2JwcSF7i9yImpCIKI3PqykofLY2lSmxq3X/JVRb6qFhA0z9yN9RfV61e7WY++GA3jEA78cQTdt1h+x2iKDix5+Naoq480BBkFrIod2lN46j5qUgIq+GcfFErV1YVVpcwUEsgUiAyHCRzngvXahwSGqQyXjPPIHPYfY894ORTTj1nJNZs6pQpL65audINNNgyX5Gc07r43nBF8MqL5jbTp4W59P6S27Wq/yo8M4FY0V/1vSU84P6ltq1pZe4Xn38sAKXKvKbUWapu+osIjYoYynUUGCJRytQRbE2WWvc/+EZV3GdE9+7ujVjtA/7pH/6x7bKw902f5vbaa08vklq9L1SW5Pk2GwM+JVJKEsdFyeI4XNKnKatJXH4YjhlJd3hNIr2MsaFcxlgJQKgUIneygQx1+nqthiVXjaHFGOg4zRSPbH3HgQfC73//20H5yHDaZz77uYOfeuopWLN2TawvlwBaJpyKnKlBqKL4fSV+tRK10/5jPKiE0UH7t31ik8wzU5et8j7Ti4F5Gw1QfqBS1NcvcsyLhJDpc1wcrkTlhdsojMZuNPlSsQnRuKLsgdYrF/n67HOpOK3fkTO+8tor7vzzz3+r8lVo115znTv8iKNgNMZR2zGZBfVZx1nuuTGWC0IDmEg4SqAthVSjlKYfWu5ji+9J/rGdLP/bEhHkPtoDfHe9XvNW6ojh2ft4bPjPxIkT4ZRTT4GrvndV2yV1L73sL7LZz83i/OUwwVhaaGm3dYn4XIFoEZza/odoFmaiqjopTZH+U29Laykg7GuoP54irR2jInySNW9b9W8Uo1ujLB2PxFpb2tYJtpkzUS3gyvrD9p2ke1HBgPQ+27+IjUligwkpbF1fOK6NraJTBgsWvOnuvvueKdBm++pXvvzgpZddSskQQVRhyaZAWQxrUpt3cyndgYF+ANfkn/C/NnyzxpUz8V/6nTLE0siwnO/je+UkP0mYiGqTUfUXsmuwa0qeA4COji5vmc7QwCXJKf6+uvnTfUSuvd2kifAfn/yXESmpe/bZ52Wzn5stRySYKyliYLOwbI6SDfuc3hNnFg3ef/qXb0X/VZlZ0uLf1dZk8IdJvn1W7pGstRbF91IHOGF9kRyDGqZsRYJAgaI7Kjhsel+Fol9+0yB5oemzlhJWcfn4nTj+pcuWunvumbzwW9/4xtnQZrvo4ktOwKAPPdXBwoblykKASL1A8bqnr4fDFeVkCCEBFVKODzu1c9X1sdtO2VQMDKELzSWPyu5gsIpz3s3kObF3NWmPoZRuZWw0AWCzAfDoow+2LWJjmzpt6kOvv/66U4OgjCVdk2IYcGTXqAoequ7dmv7B9D9YfnR6r5Uw9T4rbCmeIVzIkcXUSLROxWfTmTC7lmGjLedkJt6yf1fp2o1olGtl/Ys6LH0dcsGNOwPv6unZgucOwyf/45N7QZvtrrvudJi7q+YmNV4Fd5x/N6+RHPeJVmC0ZA80oL8fLba2FJH90wPlg6U5LJh1QdnSRvKfNF+5ek3zWs0f3YrWapVe0oqPDIRclzmEcPqjdB3st99+cN11f2obmb/85a+e+ODMmb2bNm7UWJdovK2aVbNa3dMChtww+zcaT/WLLIEcvP8gnofvaU+m8md4kmwliWJR7RrTRKrqAaouJ/qcBZy0/xQqk0UJP5Uws8V96QKm5MA8V5IKlOu99PLL7v1/8YFqxWUr2k9+8t/LDj30UBg9ugsyfw6xWSeDiBRZZUV8nQMyHrRkN9DBbAI4aEktJLc4ypZrc0nNY3raBpwI5UwLxEuUGZ6d3AEYt4JziDiRIK2PFlN1gdIdzXhcBqNHj4EjjjgSvvu9b7/Q7rr+7d/9/ejHHnuE354WIZBm6noJFxCDX9RK2FcNo61qagf1cBAYrWxlPCv3r++M4wpaERS6VxTdBO4t5VaMFqAMNqM00qTyJVWRKvJ76hpJBzzM/mGI/iPcFg6lpzEuXbbM3T15ctulbL/xja8+fvrpp+684w47aE6wzCRsipmnAGOaOuj15QL6+zCEk5AjjD9an4qQVQaOKF0lqvVluQ8XdzDEAIeNIjVlZVWve2Wt5TA/G4CSw8477wKnnXraQZ/7/GfuaHN54exzzsvmzp3jvEEwIEErUdH8O2TxvSoYGqz/5F3D6r8VnlW8QxJbBom60P0ksq3HLkbAIv/EHHV4MlJCcVo9VBIvBus9QYC0j6oKf9GtiWgjv7oCNm7cBPfdfx98dQRK2Z5x+hlH7YulbMWwlLjZSA2VKKWYE8YLj+Jp4YNS0PgVTsm0p9UH45Q1CkIF9+D+S9Nnn7WLLaSYG93ZWceQv2AAC2+V/QpzkHC0VBqi+8RucsABB8AZZ5xxAYxAu/32W59fuXIV4CmiEW2EwThWKo0lw404Y4wH5f6z4fUfwVlaOLFKWI1hPH694F+q2ui/nu1Kva60znBZetWqErSx6WyHQvWhxYRQOyyITsPpN51cq99isaW3tx+ef+F597GP/nXbIvWdd97uj3ghi768g6yKYjHWDcfFRgQUBCbdWYkn69QOoK+31xvAVDnUWothl4TJRsXnJXNKuK4CjPrrdX28nuXjqDsh9yGYMtRyqAGBk+lfUJ0D5Ol/lN3lbXZZBgfsfwBcOwL68mc/+4X3PPTQg27z5k3q83Z2LokIZsM4A1wVW8dYQv8VBfWqqteUXFrmenxjck32wuIZ1a4LDKuCcTFJZ6BLr6RiaktKVJJdzS2pq8mKMYNcG7L/pI+yA6+6f5E0MZpqoAkrVqxyJxx/YttI/Mtf/nLDYYcdTqVsfROXg9Snlvpbknlkgz1M8YBQ50GNXGip7e9r+HjsKEXOb1itYn1oSwMNF6CVPOZQx8tarPGZOtTQSl2XPvEKJXdoTLbOKfQh6haPQ3EB/eFcBKGowfjx28J7Dz0UvjcCR7Z+4AMfzBa+ucANDOCRrRZ57TrYZtY27I9ILGkxi6pr0ndVjWt73fSfUaVpN1jxvWGI2TaSTu8ol9IKIytXsxysDSUKt1rQqnveSv9D9THUPBwsX74MXU0roc326U9/6rozzzhjvIRgKresklJSN0N1Trc1RmV5DZqNBjQGMLkCkYOpti9Unz5mivFbcd1KAqHZVHR0NVF+sYKM9BePOa7vYpMrUnel/CtnLQHstPOucM7Z54+If/nGG26ctmTJEheqirwlGBoMRloh7db0rytQft3W4lkVIdH9zQLFrpLzU71AqLmpYGGleS9SVqoSFqi2rn9FSq62b7NgWvXT6h1e9Cxg+YrlbsoIHX360ksvuL333gc6O7tMWVoHhYhXEjrpwx1JrEXYQ9HTYWCIiKFGBETXDblMNUIrz2rQ2dXpQz3pKXwG75HTKGTTs+jIGLlGvkcWq41ohr5uTIboQCt1TvowoZ3cL8TJhHmGA+R4/MFfLllxMna5rvuIev+8eXPh6KOOblsS+uEPvj/v4osv3mevvd6WxdFvfma8F/LuClisyvwbtKX9pHCq/UtBJiWMQoBtRluL/kWsYTwIyk8Q78vx80OQnZSzVSGMDqrSHOZa6BGQpmXJINP3DkH1Qv9mEaJ32XcUsGnTJnj8iSdH5OjT+++7z71tr72hs7NTReVgZc5YjFZDkgwuhFcEiZ+SEWiUiEyoZ4sETqKeF7HZ+EVNjsuxReuEM6YwkaTHodjH+4W1tAMS+8syVj5SRtxPQWaOj3ghvI2FPv3M88m0b6z3tc8++4yIf/n/feryfR988CFYuWqVUVWSogKqh8Sf7SINu9n++fmSMCVoZ6Rc/w8TRCGmLftPubBcqfbgiJCdV1KYlgRjMDO7efdbpbURIJnFT9WfSm5c1QyRcQD9A/3w4ksvuvddfEnb3OCXv/j5hkMPPQS6RqG/WAbF6CHSijfcmQU17rZYy9HIq1QHIkSgT4UP4ezzMdlEsCWex+qJMm+1kktNtXApBKBk0FGvQ87RWymBtlpYrALENcUElERfI+knjjWShjPt7BwFRx19NFx55RentrsPf/2xj2XPPz/bbemx8dgyjvDSrSi+Nxz6kiBbBKPkTkzLq2db844KPEvJI/2mMGeK72nWBe2/cBKDWCKWmYoRlC7HgPFWi+OlRCTaESN2V/bfYoFLhc8cvLlwkXtg5sznoM325S9/6f6TTjpp/PgJ47hyqIzfHmIq1DuFIgoCEcRR4Kd/JbvMorh/0mceZVA0MH+5H4pC9WXbN0VWmfVNWwjwoPxij8QWGCsIAhnZOJLMnC4iS1xiShX9CEMX7o3nSZ1+xulnwAi0mTMfuAf9y6omVsGR/J4WJLD/2octrKec0vafiudVBRz5SpJ2EPeRjMXgmRDdmMjH3NoXqC9lICWcLGb1EV8forW6oSXLb9G/e+v9c5ebNm3Eo0/7v/C5LxwKbbZzzzn7lL332ZsD1oUDqeCsL06LwSXihZE+om0JxE1EW9a0fMwzngDZpJTHjIrHV8XcoZ4ddjISvZmC1zCrqa7BXdHK0bspXVIO27ZNOUG58b052TRS0ka3YMRbDu9617vglltualvE/uY3v33ujPvuf2PVSrFdpl0OR4xMP6dIO9y+htuq1q/FUrTkziIQZJAhZR/q6WDDCSJVelKEHVSqdifyfkTGW4k2Vb8Xw+yf/8P9o1SBJxk8/uQT7qQT2q/2Mfnuu93pZ5wOtZpEuDLQB8QJYW9BorGSjc27Vt89GovMwe7+AxZxw9hrNDohwSA9lbhOE/K8DqPGjPaZSwH5ZAz+VhoDGXULo+aSUbKrqwZ5Vud1ovGLRIDGK8pqYpNNeC+PIcyNEdrofcGwlfWDK2RsVKgPEVgNNrSPrmjAjTfcsOnv//6fxrW7N9f+6Y/uoosvziTjrFypRvTbhHrJ+kW/GWkqAbGKH8zv0s9QoKZ9BJQYdv9lPBjU2NUyWSLtV0n/IPfYQVSIH1V9DNl/Ko5bhKEFQpfNwkWLRgSJf/ObXzUPP+Jwn1AQ15PWIgiWs2qzREbF5cCJXRojDXFanPErkyif+aNrenswS6pZkswIYRMDo4wvB68X13JEYgHUlBMIgVJE1QFwyqoY2kT0juRFbLJGTDy8YBDr4PiHkWQnnnjyNt/+1tefgTbbh/7yI9kLL7wQsqTK2hWrNi2bhSF77lUytRRRKyTvwZtQvcFwYLh4wBKWDsyONL3RtkjAr5hY6a1DUKhWs09Xpqp/GLR/jFdeu24NXHfdtU9Amw0NM0ceeWQ+YaIUDUkK1Mlnk7aoCJuUOhUuGD7XKuantaljEsHla7PM+5f7+weg8G6stGxxoucyYca0RPQZD77HSV1sL3+n5VoFMRIOlFmOa9fIVnzR31EF2GGHHeGYY094L4xAu+H6G65du2YdVyetmlsYfDS2ahiqgvWtgdOhnq0az2D9V+EZX2m6ZrA3yg0iHukBXy2Q0FJq/09KCEz1Q/k5NWSFQ68sIMgYLSLYU9tt//b9+hz+s6F7I0y/f7r7i/dd1jY3fuSRh9173oNW6lEstauf1HtZC0FbQ839qDG8kjkcA776Z8mHHIpZsLGGxGvJLiJxFI9VlYsiIntpNSugs3O0j8rCpH66l2tY+6fVdYTXPTeuYeBHAUUIv5SD2nDc9CyJ97g/GNPMYr8fHl6jzC36zkXyg79algDLFrFIHURysimo3YXmhx8xjfTxxx6F973vL9req5/99Mer/vIvP7rDuPHjKdGniov5MVu4rRDDg7tOCHRVibu32r95zt+r6kb51uT5CjzzSkwUsjos8cDcaCXMElVLTfOm8zTzKXrUUJvwfNaif2txFcoPsHnzZpg9e/aIIPE990x273znO2GUT01UzhhGGwAzpsK6/OmiCua2uJTupFVxpKgeGznIBoBRXw1wFNgcvIraNQaUoJW6xqVs5TVVEliS2ujPYU7Haa63IPKxgayC8Iqoy8A+evRoeM8hh8Kvf/0rrI7fVvvnf/n3HZ548nHX3b2B1yQdZgUcVU/CCEJpnfRBumun/wp8Hw6eeadG2nt87GlVzxWct9QSYC0BQqtJV/XfqiJIkjjNrbenD15+5RV38knt68U/+tEP5mNO7bhxSN2FwlrxskosIy5Ev2oCRDRuNPz4YI5qIde6+GOkSFx2PlgErdgDvvpnTEzIQEUiNSIxx3kHrcoSJd1LCj6wgRW2UX+lwgUJLGipXtu/gQmzafTfDCZtOwmOOfaY+hVf/Py90GY788yzsxdemO02bd4cvSVulcDJbbASQPKXVLhJeY3/3Kr/oZBd+pc9GFz0Zu/kMNvWiPsR4A51X9ZG/3HDOtGLlixyDzww40UYgXbhhRe+DZMhQkaQ4VQhnS/BUzHqiAgdJUT4Rt/LjiM7QY6GYu6l+2SynfwP1G+TXVLqhQh3eySmKphDBPJZGOVc5cg/FeEjc2rzcJDsfDRbaxdpLEEZmSXLYbvttoPzz7/gLBiBdt9902cufHOh89lj9r0tmZRdiLRZ4p0KXy36GS48v9XnzH2SY8ecWIoHDNYhA+Vgoka4LxV97WFi6Yja7x+RpntjN8ye/Sx89jOfOxjabFOmTHF77rmX97dG4291BhVbRS3ihqwgrv8droVTFS0ns+sjfzEBoLOhpOCergMSDUJmDhThXGKfmoiBHxESp7WnJNjAcuBW5dwkKYRSNENwiOlPkyxjaUWu2oAGjcOmhmmUeNzsH/7wh7eCAlH7yle+cfKzzz4L69atG0RlbAVfQ70+a8G1s2Fy3mH2H+FB6/GrwhRRzxSDt4a0VNxX6r/VO1p0lx5hY+81Ejb6i1966SX3/r/4YNsi9c9+9vM1J510Ehefk19bJYUQ8MbldOwAjVgZzSFmVVpUPil3a1w7McLgf1S8o5K6mPI4EASdGIlF7JXXD7anMXGtqh8loYQxY5YfDBdPFqyUIC+cnNcAk0NOP+MM+PznP9d2VZG/+uhHM7SV9EgI52DS4pB48FZqdg2j/2G/L+1MWyJrJbpM6bSGYcRah/tKq9ZiRm+l/5RrUT94xMvtt99+I7TZvve977zwoQ+9fxJWyrCvVACVNbKcrYpa6WT8U1YfNpzd+dK2xN2Iy6Xpgbo2VKCNiANFXWkBQ2+jbjaoqkjRBPQy1fI0DDTWh6M/GZOvJ8Z3B0IhpXTt2mvqIlm2SVoIRfPN6ZbKq/GT0eUjPVtRHI1ff/OJT1zwuc/9523t68tnZbNnP18GRD+XqmqXMtEWVTOHq4+GtWrVv13H9vAsbw2AqdaetqoBDnZvVd+p3ljVf7r+WWXPa9ethWuuuWbm1Vd9//3QRvvc5z5z23nnnXfQuHHjknfZXF9OQginO0hxAAVEBdgYUETAIJcPB02EzbalbGOxWyOiJDoK39AolbP1iY94ymOjj4I+Ahrb0niyjvoO6SPOo9bCe7qDzrhnqOpnGFuGYj0hKf1uixBUwYBEi3HKZJgLjWW77XaACy686CIYgXbsscdmc1+fa2PszGZYwmy3PC3ckLYWiJheLq1Bug5WTXpreFYuvtdSL30r0qrosS36D6wk5RDlLqpfTxf6+vphypR73Ve/8pWToc12wgknXrTXXm/jtL74xWGUYYiJ7pMU3JMsGGnxzIw8qVNJrlv9O+4giLamE4VS2lZUNTSFsqoZ/Ta4E6UTy8eFn1YBZpyPE8/T9i+/FJgEH0oChf4QoTzNEA6O1vEM3v72/eHGm24crrw5aJt8111vbNiw3tcMj/ewAk5bMjG7EUaSqYRPWceh8UAJ2FvDsySNsdVgWonIsqFVkxyihVttudVWK2KjdCJo9tFNz7/4gvvLD3+kbb34//7vf3oOOuggn7zvAzCEYldMSYRHKRRMUpQYo5hbh40R67acpxSHQdLxs9KjIjj1FTCgQkqyJzJyqGSeeSs1xmA3mv3e+KWHw8ka2n0zaxpxqKxE63XdGfEMoaLxG8MMu9bMQ/RfG2xSCpk08eZ4wmAOsM3YsfDeQ98LP/3pj1fACOQvP/zwQw6Pso1ahNQxcaR/WuGAXasKPKgE5z8PnlUc4jYYMlr2khYFqLov7SdZpLfcPzWspLh6zRq46aabboU221VXffel4447fhS6PzAyisrqJCcbCKx66K3aqESy8Dm5tvhbGZkigSsADbtw5O6ImDCXM9SbxFKKf/aF5X0IJlXiHGD/Mt5T8kdLj8HyLP3zfVKvyx4TGoCKo+0kjtrHYDMxYtVBR2yf06ol4ejXEOqJ/6VoMFxjTEzBaLSddtoBjj/+hB2/9rUvPwxttgsuuMiX1O3H85criRh/ibw36fq3gNNK9KmC9fKNcYrj1uEBxDFhrbjhoLJtWbwcbh+VxfeGek64ECYNFLBq1Wq45557Bq767vfeB222M844853oasJQR+RgGCklNbICHroWQrLoiWG/RXQbTPeRfiqInU8ftL9XPW/L6vJJQN7V1MHlZOgKGr+8fxljj0WMDTJyemqBlfOtaJ/ucQuCb6LOokARU+jd/jdMQ3BJGBkHsNDpj5RYsfc++8DZ55x7HIxAu/mmG2cuWrzIedVDq6CZ+QUxwwx1MByoen5rcak9PKuIEBhOZ8MRn4fqp+JalPCdUEqz2chp1q/fAE8+9ZT7m7/5Gzx5u602Y8YM7y9GgJH3IDJjpc0oWT0iRLLRZgMtQFZY7aPzOqRWddSrpQYWmbQPjYxVREPuhTo9Fs9Dd1l4hhG6MUBHtnoRO6xvxV5GPiYae3l8tmaUlblTxDaWd16LuMAju66igoFkwfZz8W4/BU+MEUf/8rTpU4apu7VuX/nqN05++OGHCzwDe/DkisEQrtUzrj0c8F2khQ9gyD6GGepTMchoA6ruTX6uUMmGFkOq+nfQ09MLL7/ysrvowouGljmGaP/7v7/c/I53UBx1oM2sz+Imy5nFScHXcGwWZS7wGdHSaRC9CTCF91HBAOGfmkRB2GnOyRJxOlmkVDHJvJuoSSV7OvjANX6DBIQgMkg8NorZVByPrpUAsrR9lPsc7wH3L2tgrPVhBWwJXUOYoxwbFr/FvUW0i0INsYYYiepcVpbXb/SoUfCudx0EP//FT9ZBm+3jH/9EbfZzs31Mfms1yXLmFkBrr2WpOw2Gxo/KtvV4lhyrmv7ZVLTksUHFjDCKrfizoowNC4wXGYFhydJl7oEHZz4FI9Auu/TSMRMmcAhmsgGYYN/X1wfNRixmBl0wFMrjAfr4aeLSWKi+eu3sO4QbVBwBGrh9nOJIh5fLGtXpiJeOOuS+2oc5+4gGyGNBdYE4M6oM8XBShLb9x+mMRFviNaIRD3J0aKTjcVXQIBHEgSpEkCiclLixEEQlSuPHTYD3ve+yiTAC7bzzzs/mz5/Phv0WMDlieFC1RlXvs1+H33+FH7nqT5r5bVgEZjh9V3HhVDzRfzds7IaHH3mo+NIVVx4JbbY5r811Y8aOYV2MT7kI3IG4GgJebx+d9hAKrgdxt3oBdFtaiWBWZOYKItEtlnLRvzZJX46vxcyevFanrKaSWCz/CJLgYepULcWKkyJlpHHTVvwmwSMtuGev2hHbdSHLdRTHJf2wC4i+k03Az6OmQTih14BopC2MHbMNvPBCRYDHW2jTpk17cdmyZc55tWM4cDqoSDlCeLD1eCZFkU0HVZ2lWUbxRreW+dNRVJ0Dy1ygNI6kfwewYcMmuPOOu9wnPv43bZeyvWfy3W733XdlzkljD0EYQd0VBGfrLx73YEMKUGyOTkdMDx2nY1P0f5Yqx4KyaxkAEPdv7ZOo0mM9bURmTf7HXGOxINN71BqK6gJGfvVFJYf0v9aKTO+OtGSxMofvGogCg47f5mBbC7Dm/KJ9ogOPq/Hlh/i0DHMmVUREcgd77rkH3HTT9W0j82c+89mD77jztrWr16w243dD4IBUVZH7dD3i9TNrUgnfg7wjumb7r7Jim5MmdED24UEU9cqTFKvuS0UFc2+pDytexIaUgUY/PP7EY+6vP/pXw5E1Bm2Y83roew+DegcjsYiMhi2RtMwlbDLnOTL5ZKukBTMnc02vMudtRV6j0xyElwuC2coa2l+W59DZ1UFFAiQQhcM3w5L7x0Q85V69iI2VRXrN2FKxTgxaLvndEDHhsyi1mEqiekdV4UF5Vk+YJH8xIjFW9GT/M4kAJQJhCxfU6zU48sgj4b/+6wdvQpvtn//pX7d74vHHXG9fX2msYYmihXBDMK+0pfdYSW1k8IwLMA1G2AYt0Gs6H0wGGGxyol+WApHpSab68xfMd9OmTbke2mzf+tbXnz7mmGPqEyeymiXAHsIkFehpFJw04QrWMYUrKx8P44/WgglBuNMis1mZcGpDQiBC4IjliNQHMizMyKp1oFFI1yooBtGQOHCDTwLx4Sd4/vIA6v5oyCNCEdfcsuGLYaQ0fptfaytfcC0xkUB0vtKP9m+DXnzVkg4Uqakov+XoQpT0/dKIIWy77ST0L++JYbXQZrvgwouz1zGEMxQSTJE1wYEqPAjH41YR663EM9i6/sUkyC0RFapHU4G/1dFP5b6H6r8aiTdt2gzTpk1f+f2rf/hBaLOdeMJJh+21116sF+dsoZbAjVRVEICjeWOur1TjqJxHEp7pH+X7Iv4cVYUTBLDE0HBhAW7jb8UY6k627JJAYQkGVw/x1l7jq0+AENOWvb7sdcP4dIr4BMa0wL2JzAqrkA1Sp0yCWywJ43vZ2u4PVceiBxERCGSAl5JsGNofnYu1775vh5NOOnlE4rGnTZ3y+uo1q/gInFaBGJYBDZePpbruyOOZsVrbFyR3VY+ukkqWZf+EhJWoWdUKSKhe4d0Djz/+hPvXf/m3naDNNnXKve6ggw72gBPP2FJde0E4tfo0MUUQj27xARZyo+ccdoPZhmjmo9lB9AztrSCH6Ld2LcS1Y0VRKtmD7hkfMBGIM7+T3TUWqTlUxKy/6Mw5DAw0mCuzlBEYsZzomCRZRBZuEyDsPydwJKI8xBKHnjyZ+ZMfvcXdp1nakze0T5ZBkr3RNcJw2kPfeyjccMN1g7G7YbVPXf6f+z1w//1u48aNgMYv15KbliUV/d3gQVgf3Y/WrT08Y9G61U2DvTdBTKH8dqOrdOBK/SfpmgPq0fWDGStnnnnGYCswrHb77be59773vYBW6hhRNGOHXp6IzDItL35Sih5y5P6B3kjE1hsNAZNY6egEen6JQQw16uDzYnzjzCljSUUOhiI1cjER++m1KYWXGVhxlefAri7y3zro7++DRrOhh86V6j/Hmm9M6dTHq1eksAKtqXyjJdTx+bzjji4KYIl0b6vCqQ1Dx0AGPc0Ecz4e+8ijjvSx8tBme/8HPpy9+OJLbkvPlijTbFCcSHlhQsTL4vhgjPOt4dkQASF/zjY4bqKLZPHSpe7Gm268u903feMbX338kEPeDduM28b8avQ7U4g9XKpYZPE3isEI62TFkVa2b+qfUiJSiirVGEXEjN4SvdPiIR6A5g+MM2Omy9WSlOjI8UobAdefv+wA445j/3K6N5YQDHJbdJdJ+JDxmN5wHnhcTapKUUuLB1a90IjgDmDihG3h8MMPx8r0bbfjjz8hW7pkqcM91ndtDS9J72+bDw3Zyjpypa5oW5qtVNVaKQ1W1Lb9p6JKAatWr3SPPPwIfOdb3zkf2mznnnv+UZMmbRcqZdDBoeIS4XcaystZvaWa0sGN421RJDFg7m+oOBuJO5rHq/PGf7kUj3+xSgJibJJxUdKDfM/CIeQY9KFJCcLZ9b10oKesPZaqRV9ulfpE1m681Gw6T5jQkKd3itvI5ixT+V6lQeYkyLCFrHOHXF5RHTD8lZC5s6MDOjpRKrAwZKUBG7kmOrwlupSQQn5/uh917J133gWmTb2nbREb2/Tp01euXLnK+IKqxikWdiUqLfEgoIP7s+DZ1nHkMOjBLNh8T6vljMSD5EceF7oBXnjhRfj4xz7WNimbOuUeh8d4or+VABfdJYMUNLDHj9prloPyT/60h95eNhiZzYn0xaoie7KGWNVSe9SAFA2WQBhGAuSt1GgQCgUNmAa3yIxRv3W5Kqqc3ivqApjzpHzGYzT+qjXgvjP0WfPsQqBKLIpHoaasGiA31sgt8+f/sRw6IfBBlYlF8YKfHT16FBz4jnfBdde1ry//y7/+207PPPM0dG/YUF4Hiwfp+lSK0LZlfxY8MzqyPGioa6VqUDGBypYCg/y1plL430azgGdnPevOOvOstpH4F7/4+bojjzwaxozB6K2cK3LY4z7tecz0L0nPJBpGYYKBc+J/pAA5Rko1yfhVFKWjUqvrRqcGqFjPhIgbUsAEGrcobNGSBDsuA/zR+qNV3pTVlaHltuABFXjDd3mu3NAqnLqD8l9BfL0eA0uagMBj45cRQWILtcnbDkatAMDSf4sChUFtiOEzy3LYZtwEOPa44+GrX/3yg9Bmu+jiS7InnnzCYWx/uUBDK/E5BdsUIbNhlvPZOjwbovie3ZDhErmK+0qRYVDynfoqkM0m+4unzYQ22xVXfG7yOeecPXGbceO8q6l8hpWAIetuWZKpw9+F/1QuLp82iC4pNBh5xAs1n1vQQPOsCKvxDcKd6bq37PIpEnRLfLavGpps6qPYhpNIuhBZFRMarrwdudfI6ITrprq2NtnItHhAi/s4vxjzpH2GWZQ11kokjTmvNjKfWf97ZggArtOECeOwpO4JMAJt2rSp17/22quU8jiEkbbMAZN7w89Jll+I5nrreJbEWstgjN4zKBVxwyi+12qycX+4SOs3rIOHHnyw/ytf+WrbJXtOO+30c3baecfwTnIQKdegqTEvDHWn4t/La5D+YXAGGr/ozOKGr16JOrDpy2Q/hc2ywSeJDibite+7hhUlEYllVvEz4b/mNERB76BjSQhp2ArNSsKSO1L+mE6tKHxVEYz68ucvewZog2R4XEKsmI0aeSVIAiJp0BgoBJMIUlJp1B8N2+IAgpTJRaeNpITABSkL/zBW4IYbrm1bxL766h9+8IEZ97+xYvlyHyxC40gTUwZjeCmXTKW0lJC/NTzTDPRofarYekp6h4GolvuU+o+zQdB6+vzzL7hPfOJvu6DN9rvf/cZheRgUSe0ArE+U0gqNr9AirQzb+1OTEM5QIUTmQB+baMXGA8jR+BWmbzhiShR9S6y2jICEQDm5Z3LKcDK8WnXHpAKlrrqkFho6zQDn3U7BHCGx5TJGPYZ2oL+fAiPMiinHJyKGqopU/1TpwsAEF+dHF5NPszS1tbWYoIUh4VBiwBMJws5fXHIiUCZZa8zdUIQ/8qij4Orvf+c1aLP9v099et8nn3oCBrzPPa0i3KpAZIVIXEmDWkc1bg2eVZ1KFb8tIibc4WASwNZIB8yJ8W9D9wY47dTThlIIhmw/+P5Vc8895xwYN35cZMtTsUh5R2gewFmADjCtgJSeGC+/pX531JXRLyuUW8MiVYuhu81RqXZXQ7w0cbDOjs6WR9sScy8jsRIYg8E+i4vvC8DD4q3hdjRPWqu+XrTID6C8HQeLmIqh+j7NqdZanVx+KM+h5nOl9ZhVPIGRRmP3oszJtKiDWaPI350sjIuJIrqkLjj/gv0///n/bLs+9mWXvT9btnQpH9kqMd8tAL10rQVit8Sz1tJ5/A79Ogyrte0xHcxwqccgvbsmdHd3ww9+8KO2z/u58otXTD3zrLPfPnHbScmoXCl7SCOt7OZLEz3SzjnBKEH+ENVFCNRoFNDo7+fO4npU0buwlKy4nyRJgW9D63RXZ0eFdIMcsBYjrC2+FzUJmpDZavSYVTFisdn2B746abMpvDiFLOQB9qwpCXWVpxt+Xegs5qpwVJ6PdVNFu6A6sDZ7WIB9NzYhEyIl0d7utNMucM65517wqcv/4xpos+299z7Z8mXLHVr4+SWRmqXtrUj0g2Hu0HiWVNEcigwkgEVsoeJ6KwoUNxSnu7s3wk0339T3rW9+42xos51x5plnvO1tbyO9VcRpEWfTKguCaIGjlP16qlnH6xEfcId9q2DjSwRxyqM/VtRft/cn1Dp5p4+j7ujkah+SjhjbJPWLvD+WIOzQykAWjYTOcLJHk4RDy1HExiwpoy6EKqH0LqqckqwFzw+vYYZS3c+D3WZmZfVAd8uRbBirFfn1KVn/9GijLNpj6+6rwdv33R/OPOOMD8EItD/84bez1qxZw5VJZcwJV7WthAZ8U6vkitJDg5X90TVn30eVTiz3VmRlpIBcur/F+MxkUHyjo0+fd387AnrxTTfd5N7xjnfAqFGjK8ZkBm0Koet9oiuq8KwLZ0Vs4sSyEWrNtUI3+pfJJaX6VMpZpV+jgXI6HxqEqAqmKIZS8CAhMhwDHvdbSp8oSVIk9SXGSBcjiZ2315cH8DB1K+basXBxeR6jTBf1YY/EknEVHQbHMMJwF8R+u0/yrkqYi2YDMWeUe0h1wKmOHj0W9t//QG87gTbb579w5WFPPP4EHdk6GBNL8WBr8Sy6LX2m3D9DwnDkebnWimsPc43MOU1vLnzT3XHXHdePxBEvRxx+OEyYMJEjnxRZiPBVjdVGzgiCGqtwSMuTFaHfdbtYTA06sMECh/nL/dDfh/7HpiG8FnkYEf0jlJqIXJiAn8+BEmKRlDuSZ9LjTnSMMg5FHj2bSpokV+i8tWSRcnnnKBTVJ1ck7iwqMCM9yhGufKB6R5cnTJQrTfcH4hmMWVITTJAY/xWxlY16zI2kKkpYR47sKq1rCqdscBw/YSIcdthh8OUvXXk/tNkuvuSSbM6c11xvL4Z2p7CVFmtMsdm2FteiwgXDw7MkaWKoZqi7ANigL6nuGMMbFy9e4qZOm/rGD67+QdupiRdecOFBO+28kxfldBRZy6GJUSeNjza8ocTJFAGlb4NVzDlj6bKAAUxIwHOYQp1Xy3Vi6ywGfOD40TikaGdeJxSQOapYuLUyp8kVNpQ8zjPmX71Fy8zNcGfl63o6Zzh/GeOxRZ+vWmNJ7PDlhzhXOikQoQAqv9uig1XnMCVvCtNI1x8qnpA8bDrMDmHkvPPPOQVGoN19153TXn/9dYdqlDIDIboVyFYaYzaieGbqWg+nWcPGIGGY9v6EsOA/a9auhUcefQQu/3+X7wtttieeeMLtvc++PgQziJaiUwQsMINgRFLjTzw35cFmvqWQRQESPkgNUwclDFKQmmOl0b9MPtlynSuy8jqvFyPgo5FLgd/KV/b9rFu6OGpLxkuis3xORU9p+rlUolbWwYvCUgSP1AVEZhGxrRdA34I6Ph3jasSURC0wiFqqtJk2DiaRfWTrO9keEqAKzXIx2RfaG7Q9vH2/t49ISd2vf+PbZ864//6Fy5Yud2KFH7oNhmcJYc22Ds9M0kTKxl0ZEaP7Uo5VRRbjEeDmY2zyrGdnuY/+1UeHLQe0ar/73a/dIYccQucXm/dVd5xVfiKksMXeq5DZAHql81/AWP7L1tUs93HYwf9onjOw6ZMIiBtXrZ9w73guBNLWWCcEh54L9bG8emG4cWlu6VzsXTwj1jUbAxj5hRFORl+28Of1Yiksb3vTEkQxnGiQDP1jjV3xTtHtIo4rsZK5OSEsaQRhOKqHgm2wJthh7z0cfvazn6yCNtt/fPJTez322KOwedMmLSoYGU2TeQ6KZ64tPEsy4Kvk8hYdDlckN/odAsC8N153M2bMuB3abF+68orpp5x6mi8TI+IjRVFV6b0yUKvTqdtHUdByaTtvW0FDxD/hnKgXyqgwiUBLuWLwRZ7VOIYZq17y4eCGu/taVaG8Q1wGhxoeeqbcLfiI/boOsK6oh6uHRAkrnIfAFFdRq5oPVQvNGqWQ+7PLC6twOjR+NUOJINsHHt/aEQx1thnCFcYv85O9sXHn5G8W0khaQAqTfOJjkDoK8l+HIBJ5tfi8bVokEpo6nHLqKdt/7nOfbrtE0Ac/9OHshRde8P7lMhtJ8ShekzKrrfhtmHhmVt0s8pA9tOK+Zdndtp7ePrjvvvsXfvc7370Y2mwXXXzxaTvvtIsRCavqANv5JMYtoiwJgMexw4GDCCCZKpJ0zSQQREQYOZASGGwDA73QbPZpVJKvgomnQ6Auad9ojVCpWC2/CzcmZNPf0vOqdBZEdxRpKEXQvkf7pmuxuE0aA63TQH/DbDWdcuGt7RhHHfYgIaBWoon6t0PF9aejYuM1ttYMec4So8y8U4k3jRwRnP4oKoyqoey0485w4YUXjkyJoGlTZ65evdq8ezA8aAfPWvc/dPG9kvup6qWGa1VddYXXrW6//Q73yf/45F7QZrv3nslu//0P8MAjBhmysFa82+tVJpgjipNllPFrIHHJtgSscGsbCpm4oVhnE31MgZXvDXnGdJ4UnsUkcnVHDccfi+xCPGLpFP230axMLjUTn7Dn8n57rAt3xu+Nkir9feKzlhxha8EWCzr+S7nBRdHwIZxkpUZDkrqa5H1xZRJ6r1UtrNREYnd83lUAtWBETEV/azgDo33oCR8htdLEYRMRoXHvvfc+cMvN7R/Z+pWvfv3ka6+9dp5PNvGHFFTcNBieWT1rSPdtdR8ZnmwfcZ1KKtCi50iUSRPYNfwSE/Cfevopd9KJJw9HGB+03XjDde6UU08FLBSQwHp8GFhQfeUsXntB/pHQQ6bwIZ9WAF8QVfQyTiQwCf/kRzW1uOzRKGEdqH8feplj9Us6TUG4sQdgg2yx5uo4vDjWBTVWmQmJh20BZemBglIg5DYTEON4vCDouzIiocwrDFz+kyXvpd+6ujp8zSxKhlCuqznJ4i+W9S8XHvThNnZN45Xjd5Ong5CSCKHopGRocvpeoQ8cN66FAnGNyMpv+8czxKZPm7rl7/7+n8bCCNSEO/GkEzPNt7Z451rjmSxOVSxu1EcFnvGzJtZ6uEqv3Ju26qJgGBjxxvwFI4LEP/zsJ+YdeuDegKVs486Ye6oUmSygCmrp+MsiWyzI6dzS9bFcLRHJkw3RPN4Mmv1boLl5DWSN3likjizjOup0lNpjMieh6naD0zDTAABppWyB/mRuoTsTLMMWevyp0bsemltWg2tQPehIuwhdq2iuF6tgLasQO8nyrxzL/huP3yXUU+Pd7X+lf0UmhKXD3rXPmK/9+4fbPrL1zLPOzl5/fZ7r88FAaaH5QfCsJepV7X8VnpX8yK0AJ21JBZTKgRAlXbtunZsy5d7Xoc32mdN3vemEMYv32bF/KbjezSouJ+MPM5BMJaH6VYaHUk3pNJ7a5uPayVIfErihFMT6bbGJFYuFdeToa9+AgZemQu+rM9WVU0kgyvwpJZJBxEx8l6G3CteFqhnFIGKffNbsKMJjFZvx7OKB12bAwMtTobl2oef2QbNNQyilz1Dnm7/b8YUcZUuczHdGYnIvWs4WEyH13FmuV/ZPh9cObIHd3XI4afzyETmy9Y477nhmw/oNfm+NGaEEp/Eo3gqe2QlHNbuCfDNE/3YBW1FVoogYR/387Nlw+acu3w/abJe8beDS/dY8AbUX74aBN5+DZn9PRfhjylkSqlgSXeI6yvpd+4pKpAcuJ75J5lDRCjP1l2v+yFMOx+5ZA/n8R8E9/H/Q+8D/wsDqBZRhJKKnGVfpq4XnIKKJpT2dN2i0VkB25WTimpJgCZ1vErBSWi0uW+QakG1YBMWDv4LmA7+CxtzHoLlprc15Us4ZbARmMn4sFkLNv+H9ZuqlAhumf7Nz2vSd+l6b9sEEqtkP+fIXYezce+GgjbNg6ge3b1tf/sIXrjj82VmzXPeGblNSV8tYjRyexd8rsp9S1Dfffb9mw/0t5REhEvf0bIEXXpjtzjnn3EqhYWvaDX+5u3vnxD4YkzfAzboNGo/+Hhor5oArBsqTL1E9EaeMEh0MW1B2h0iaHClmRofkJHx7YqQV+0pLKFySRVk3ALD0Wcjn3gejV74MY1bOhp6HfwfN7pXg8FpAJMsNW50nJPfi2ISQyPyt+60JDo07dk3CkTLoUhKyIG4rWUKJ5S7iOHQspA0D4DavgIFHfwVjVr4EtSXPwcALk6F/4XNQNPoDumD/OrI4+IZ+kz0QQJI1x6wpIZ9cfC+CNzZuhrK+AptV/mdxE3JSiB+bJDs4cN1vgnvuOshfmQLj8z44dIcB+N3FO7WNzOece1723HPPui1bNrewMssYU+IzFJ4lzdzHorUB9pbyesULW1zDvufMmetOHAG9+Bvn7fT4BXv1wBhXQNZ00Nnog9rrT8DA4zdBo9v69GUO+q1sPjSbXkIMu5BauI4up5QxlXdsH5q1pFwkh+bqOQAv3Qkdbz4JdfS79m6G+qxboe+VR6HZsyloOsoNrbgvVFz716NY7UjMW/0cO0z0lJx6aJGUnrT8T78J8OscvUe2rxtg/hPQOftWqA/0QR3Pwnr1YRh47i7oX/m6f406OkwudwAt6YsK98naqSJh7RHGnRV04FRHtPxXnjPEJ1jcE87evwGyF++E+oLHoNa/2Z84MqHu4II9HHzt1N3a1pdPPe30bM6cOS4cZPBnwDPbEtOaZeetolFaURK6D3WDRYsWuftnzGhbL8Z24T4DR3UUfXS0C+tYefcqyF59FPpffIDDBq2xI5UQtAiKBoQoF1DgoWcpMV5E6ioRLW1pNUhZFtYV8dnNK8E9/GvIX30A8kafR8V600HHpuUwMPWn0Fy9CJyvkW39oPJiptBZdepDXJBPZkoVLm1VAvmoyQdCpDDQw1qTdT6BOHAB9Bw55Po3wD3yf1DrWeOHmWc51Ad6wD11J/RP/w00Nq2CcAhHpY7PxD4q+BO/T+ch98oeSKld6zuX+cqdsZQRwmiN393bTOY/AvnrMyHfsBygwALfKMA4GJM5uHSfYkT05QcffOgNzClQO1wVnqXrMxietb4vKb5n416Twm0tRQSD987Bli2b4PHHHx0RvfiWj+7o9h5L7hc77hz6IVszDwaeug16F8yGokkiHTFOE5AQgh54kKE0jp0X3xMZT8Q4IqVuBEDsAdyI8CYjKHA5EhlpeQtwA93QnH0T1Jc+DbX+jQEw8b68WUDnmjmwaeovoef1p6A5INUaxQaJYrEx2vnqlzQvLXFrLOZB1EI/Kf3FG29yj3kMNFZbzoifDYkTvI6uAc2lL8DA43+E+up5Ps5bfPg5FNDRuwGy+U9C79N3QbNvM7/SBOEEqYbWVaV9SzatSNw0f4axRCWiWDzPjC3ARK6lZICYdAbNNQvAzb4DslXzAHxhfoqOQ2ZRBwd7jSngtr/YtW0R+/996lP7PvHEo7BxY3e8DZER0h4pPJTibNSQqH5bVNSpghKobFghDugz9Am5sYOnn37affCDH25bpP7VB3fpO3KnBnT57Jsao0hOAR6IzAObIF80G3qn/xr6Vr7u9bN4zsaoImJNRRVEHajOn7icFaVjEdDeXeosrBfCWAOaCx6DfM50yDau1JraWJqXIz7qRT/UX7kfBp65G/oXv8YBI8JFK4I6SrHeIo0Y/VoQnGO+dcusMcuY+fw9ZXFNBbICitXzwL10L9TnPgi1op8IgrfiUfBKjsi/diEUz0+B/jeegsI1E9IvMMTW/vCbjcFOVZhkj2yAh8QwhDBlZ+DW1l/TAJkM59G9DJpP/AZqS2ZBjgTHSDlSvaQLCjhy+yb87Lzd2o7H/sAH/zJ79NFHHCbPVB+9A0MU30sZj1EhzJaJTJJIyEaWLwGzbTE4z5071909efKN7U0d4EeX7DL/5N0GOrfvwvhkSVonJC48IhC3qvWsg/yVGdD/2O3QWLccXIEcUsYqc7Df7ZjTGGS9TwgTC5bRr0aorSiaxtTR24Ua4DYuBffcjVBbNcf7jcX144mRX14+A2nLGsheeRAGXn4QBnAeRswlvLMIKoKUBfzoopmnALpBdnN/dIiLSfKnuH+OI8cvm9eBm/8oZPMegHrP6kBgnBffcV9ojFnfRsgWPg8Dj90CjY1r2SIfmKFpitTxftC/qfU7kE6WeqIEBSVHIIS7TJKwFQBb1kLxwp1Qf+0eqG9ZS7Y7D1fCIFiqKwrYvl7A6bs0tv/6abs9Cm22c845P3v++dnkm6jCM+vCrGxVbCMWu4eu2RVlZVSkJfromgKw/Mk990x+/eqrvv9+aKN99qxdbjl+t/637T5GQxkJHlFQlQWnP/ylo28duKfugIE5T0ADXSAhM0fmyAiIBqyIiEmopQCCCQOJ1k0BJXIxBzSPRUNy0Tag2LQcGi/eBrX5D0Pet4FKz3InAXAQ4xHpsajA2vngXp4BA17E3qLAnIxFRWolsMGfHfZLZpkWjE/npNVQggNMRGxpRR8US571SFxbN49KYXngI4sxndxISOBF5k2rwb10P/Q+cSc01y0Dh8gc1sggXqBDWkqJttvaZmw5nXRzzBizaIWS+RJyu75uPw94/lbo2LIScoy59k1L9xLD4LUoCnjbKAcn7eiOgRFo99xzz2PLly9zxJgqbkhxK6W70b3la+WaXSVyZp9KTPx89g5WSnj00Ufdp0ZALz5+9+KSvSeQXpQVXObGv4pFUn/uL3ICsnrmRRPytQtg4Jk7oH/RS14/o5yXqhaX4K2y/MbiiUXgNN5LOAYddRr8xggDveugseARKB77NdQam1myNznGPmOpRhyAkSBHg96iF6Axewr0LXmZuJklElbFsZpROL1RxmjHr4eyx3OiM5xEqhCfuLVSB1Kw7nVwc++BbMWzUHP9JrJLC80LMpNRrIDa5tXQe/d/Q9/LD0EDERurpASBQcZvjVBJhVF9u4FWLQwo1VOUm4Bpdg78uTkAxZp50HjpbqivfUP3LqT78p7g6O1pqM0cDhzn4PqL29eXr7zyK8fOnDHT44oP9S0VIGgldttCkK7lvaZml/xYsUB2bQUW+fJA/wC8+eZCd9FFFw8mGwyr/e+Hdt58yA5NGFfLPBJLXWTiXqofh7KxOVkg664B8Moj0DfrXuhb/obXM0vpqWyAsutki7rrOcNa+7ncjH7CQKeiPL8QLbjLXgD3/E3Q1bcm+FIJGXUOXk3gEnRe58fkg55ugFcehd6Z18PA+jWsD9rSOKoH+jcbOIiDY1onsCjjNdZuyegyurJPQuldB83ZN0Jt/kPQ0bNOEY8riBIOip8WDYF0jGvNNWFU9yIYeORm6H/jeSh6t5gYbWymJpklkd5lhoRpMLyxsdxGyQfLiaUPJLIOig2LoXjjQajPmwH1Av3UvA+MwEIAhSNjuiZZyJswIXdw5LYO/vus3ZZAm+3Df/mRbM7cOa63T4/ktXsSKHaq6qat4ro56DxNAZQnhGKWr+PEV61e437729/e3O4kv/2+3Z85ba9izA6j2f3jKaSUf8XCAZzLK6K1kR6QI9YHNkNj5o3Q98w0GNi0Fooo15U5VxoCmNoBwtqmCGHWKDoQTfuQNzkEmrkPQG3hM3qKg+di8i7kxKYyp/8ZpY0MspqDzs2roOP5GbBpxnWs10pBeaPPBo6DUonuS+yCU2s6Ge/sHsra4TVBQr3mLRIYSz37NuiYew90bFlOtdA8F5MwNUJiQmhxd2GuLyEzniiRz3saGrNnQGPlohJuKt+nPaY1UgJDM2KLdBQkY7m3WPTzGEZ5u/w+Nfug+coUKB7/LXT0rQ/wJEQH++dqYyhLgHNot5aAx4Y3WO7a0YRzdmru+q1T93ga2myHHPLebMXylRWrkUqLKYzZ62V8ZKt16pezQJMahMTg0IRly5e4yZPv3nTV9666rN0J/sUBfe/defSAtyyqW8FwRj8si1giYgsyOxjlNkHx7F2w5Ym7oLllk/FWmiMww/fUvWGjveQdUnkE77D5zASAulLkJsIEgoF5D4B77V5vjfZ6ueGiIkkQE8HfsHY1IQWKp6Q9FJD3rIL8+bth8/MzoNnX4zlDVcEBrB1Nf8Jm2WUWJBEigP4xn14nUV5CHGVxJYJKaiX0QWPxk9Dx+p1Q62Wpwvvx+R1BH0egZ/VExRoWsTO/Bs3n7oG+F6ZD/4bl6qoT/TfkH1td3p7TXCepLCrUJ/TGErGigujie3qh7+W7AeZOhdEDa3l4kgGF17VogszNqzue62PYDs6PxrXzKAcX7tY8DEag3XD9dc/Nf2O+88UmIpiUcYmIJfNKC0OUXcGDF99T5cwsNIkga9etx3pZ8A9//w/j2p3YlH/Zwe3Y1fDLRoZJFnPCnKzYpDG8ftE5xsOLdIgaqxZA9sL90DfnCXLliLsjiORhYobSG+uzyRCSd6r4bIP8Berpr9m3EfpfmQzw0u3QicYUljyDYB2to/wmqyqWSwKqrNkPtdXzoe++P0Bj9XzvJ48e9U2eESROS+mYYn0l3Uj3kqZsLPBoBNq8CuDZP0F97VyoNSlLS85lFlsA2SuEoGpOsyAG3o/EtXPjaigevwv6kbj6eGwRZBPwikISbVx4umapPk8SjUg9FL5JyNpY8gLkr0+HjjWvQ+6BRK6LdEHSHfVLEp+I3AJ3vifnoMMVsGtHAdPf134I5+c+f8Whjz76KKxavWoQu5SBm2EorRLuUn21ZDWjL/39A/DqK6+6S993Wdt68S8/vMuGw3ZoQGdO1ElrTYnwZQcgG6hAJFFMYs3NB3oAFjwHA09Phv4Vb/LRpGIHSM8vshFdwlHK+6SHfQsy25J1GBVUQIH+4rn3QsfaV/G8CQJ8f26T2lGjEjaRqCFcTYANIO/fAvXXn4Yt9/8RGquXRnm39JgdfxCugzgtRCckegT3Uhp+Kgeq89fuJTDw/E1QX/igD2BB41VAYLayB0Jq9oFityXYhFxS/hlXQL7idShmTYGBFx6CAveHx6dnWCkS6zxsE8Ir9oK4XFLafEBL31pwr06G2pJnoN6P0llOkkUYvyCtFJ9AlYeR2YjwitQORmUFvGd8E/73jB3QAd1W+6uP/nX24osvOszV51Hzv0m11WqQLDWzi1VWMSPO8R+GYC5estg99vhjL8MItJP3Ghg/oQMdS4JwinfCCYlqp6GQ6Qay3xOdVBvXgHvtCeh9ajI0tqznCCNzX/gnQSgGLFoO+d0+W1Yx8K9YPx/gjRlQX/Vy4GCBmJaswQkAWs7uX0ubiOBU79kAxbNToe/Vx6CJceVClIwaFLh5TFparFGYnX4WSQWDJbashObCRyB/7U6o9awmJDbnRGsKpEFCk0EVVk+A0NMlB3mjB2DJK9B4YQY0ls1jgm0JqtBZIU467lCxJOwxf29lFMocuGYfNOZMh9qbj0Bt8yp2/UmKKROcwARsbRI1GSkMamVSfAINsSds78bACLSHH3pwxrx5rzusUBqhXAkfK6S56Hd7yplsgt1of5/2jv9ds2YtPPTQQ/CZ//zMu9qdyP3/trPbZyIHDRhOo+V5aIgadaOLr5tozjT2RpoCalkTaqvfhMYjN0HfK49B0beFkdlCnDxna3DFUKGzjkMd6RRH+r1odEPz9alQW/KY1yexkmQo7+P1LXXNkGFJx0+MUvXmIAgbDti5bgk0nrwT+uc965MrwtawQSkGfIMI2K9/lTUW8SzM6Yv+3fg3sAmKJc8AzLkLRq1HqYL6o+NeJHGhnHCSZBgbAidiOxasd5BjMMbrz0D/rOnQ2LQulhzsvrKYW3LaG5kmcj2ZexzuCxo9l82CYtY1UFs331vQiRjJe8SAaqhAShAMTAkECFLjh73G5HD/Jbu0LWJ/9WvfOPW+6dMXrlix3MXF/+N5tRat9X5TsysW1VIOhX9Yyvbxxx93H//Yx9sWqW/++53dsbs32H7BAONFG6Kakfjn/5EkfDt8mSXHUAd/JrqkBqBz7ULon/57GFg2HwofWcUHkQf/ZXosqRR8lzXBxv7SyBBIwrJr9EJj8dMAc+6GvHuhTyqgVEd8SZ1933YzWMaQhIogadj++dRC715r0iHt82bBwHPToX/Z61Cgq82/HoUpA3D+vWr00YPOY2IUjopFIoA6uZ9qE9yauZC/cR90LnuG/OJBpJCCACKWxjpdKY5KuF1ORrGQk40i9prF0Hjqbuh9+SFoDmAhQjmdwtowrJvQ6or8E/cfiKS14DZ7oLnudWg++UvoXPsq1Jp9TPCE8iFxNAfbszSkQTZCGMnFJrBorf1ea3YOjprk4Jbzd3MjUVL3oQcfgi1bMAiIISRrhcWyj2XVY5C61lWpiXPchRde2DYS//Qvd1lxzB4DUAPJJ2YiEun2Flp4oT1wJBPhscsCSHCD5wKNHuiY9yz0PzEZmhtW+4ir2OonXEMMKIlhKzRbTYN5UDEAxfo3oXjge1Bf+SLkWCEzCq7Am1iHZOu1FJmzoiL9T4FXRDzh1J7E9W2CYvZ9MPDSQ9Dcso4ztDhoxkhMrGJHc6NOFRnja2zBbWyE7M2ZUHvzAajjZwPk5Gs13DY46GNDm/qUrVTAor7fj9zHaNeWvAY91/0AGqsWgkMjXhRSaeZiOaXscATgSOhoTXOhAZtQpboXuhY8BLlXcdDgRpgc1Qyn2EwV6EpbrnOImQYFJOG7664JR01qwk9O33UZjEBJ3RdffNk1fdpYhV4cid0JjvLvxo8sv8qg9U7Ui/Ho0zvuvPOxdgf9uQt2ue3YPYsdt++qARTWBSJiWsqJjR9Yju2MVFWK+GFBl8VGuj93zhtsGo/+CfrmPAUDWzb7MM+gv4U3W3+1DfKQf3mcges1oFj3Jgw8+RsYtf4VqLs+DzBkTpG+7NHT/Jt3dySZo4Hqy5xFSmDXEYvHtfUrvIjd8+RkaA7EBRWC+OvkHTp+74+XAnyRO0PWvgmNV6YDzLsP6ltWcF/ithL0MnuQnKxI11GKoD3w4/eI0kEcPxTtJkJTcwMwev186L7tF9C/cikXBKR9xtwjcsnJ+MWwpRFs6vXFe9n/XXMAzfXQXPEc5C/f4XOkvdQlxjnfnYUjA+8CY7I3aUGFcGdcYaQoMti2DnDMdrDz547bre362LfddtPta9ZgFJyV/PTtuibVUdWmQH0ZocXgtGXzFph87z3uS1d+6dh2B3zG24uL9p2I0TXMHTk2WCtR6nCIKouxwVDRQELtoV8sORhK7i3H6DrYsAYaU34NjdeegAKT+IOrRoDecLRSLLNUmaDf/Fs3rYBiwQPQsWgG5K6PX5cQQ7Gw8rN6XlNKLNG3a8YcBTVIqiBHfi2d5105fbNn+jIy1IvV4XUuApye21dwGkqFLKCx4EGozb0ZOtbPUf4THrDInFHEU1TQT/z4otoIwrDoztlRIT7ev7fwfuqOF2fCwOwZ0Fy/KkKRUH4oS9UamZvYGFQkz5p9UCydBfD8NdC5ZRkZPEXFYSnBv8OrE2aPjNdCRWvZA+V8xgITZUrlhYN9Rzk4c0fXdn3s73zn6otvuP76RT09Pd5DEb/dtpTp0uckzy2Vmh1s3LQRHn/ycfeXH2o/NfGOf9nFHbxjE7pqGLRA9aPJzsyqfgigT85tEreUcaHEllqrY5LrwxngqiFnXvwSNGbeBI25z4ELHE0AR4BdsEkRKURyiWja6Idi+YsAr90J9d6V9LvxsarRBowLI0be2AWmc4yPG5F61eSQRsCsYXWUha9A8/E7oH/xqzxrqc0lQBjkayPeGpVFVA/XgGLNHMheuxVqa16GvNnDKoExJkp4bOBqghSy5qz/qjudo9Q0wCIwVru0rgm1TSuh8cit0HjzFSj6e81e2H1V/TfsD/vbvQTEPuNi2WyAl2+FjhXPetefDEaMizo2thyUYJ4KStjdKfmvzV0+epj/15UBvGsbB3ddsHPb+vK//8cn95hx331u0ybMW+fuUlBJ9QCeF0O9PKE+V5xIT08vvPLKq+7MM85sG4n/96932XzozgMwoZNT46zJPwA8A7NYC7nGtNiI42ZzTs1vKdL4TUQRuxdg7pMw8Pz90FiOLhBBXpvqaAvFc8y17c31Q2PZ01C8dgfU17ziATKI0xzMYSIcGCDi/lVDtsQnGb8fgj4nlS78Sm1eDzD3aeh/8m6vLyvBY597kDY0TTMcgi76PRq3sJTtnLsgX/YU5Jh+mHDfYKUNkWF2jLJ3FHGm22DW0EokIh7zeuN61TDZZdFLPgV1YMELJktKkZ+MdWb8UjAwcGaA5oYFUCy4H7LFj/uKmJ6fcpRcMJZFwSPGSxCVPBLIURuM1EUPiRVynX+nYGLMDSjg3eMd/OL0XdAc31a74KKLstdefdVhzTutGDN0S85+0gk3Gg1Y+OZCd9999z3T7uA+e+5ut5y8T2PMpFFNyEJ+sU0Kj+o4lHV7qQChkmrQu8KXMHRFkECjxDe7eQ24Vx6BgZcegeamNWbO/Cl0U1Gg1jWhuXYuFK9PhnzRTKg1txjuIfqbPhkZzdgCaq8FZLa5xuEvNWgYvR6Jx/rlUDwzFXpQNMWEBO8SS05KtWsRCDX96/o3wMCCByF7/V7IN6+EzIvpge0mxMVypNQOI4hgTEKJdKcF/+0fHliHEkYPuOcfgIFnpsIAJrtwSV3tLD6BQyQK2c+ibwM033wYYOFDUPP6fVwBJXDY9FA1Cyv8bzTLNKEhLJ1NsdRAEfx9Yg3Qvzzx8qN3uQbabNOnT39m8aJFDstY0auE8CctIIgXraVMrAR5EbXCs2wee+zRxhVfuOLwdgd24bsal+w6tgEduSaNq87IoZh+PHR4tRzBImO1XCcyfpkI02AoMzAo2yOZsKjTZEvmQfO5+6F/zjM+hDO4PSJQo77I/8hMZcsqaM6bDtnCB6Heh8n1ktdEemLQoTgdLhKxPeEKwqPOw3LrSlWB18R896IsithL5kH/tD9B3/zZUPhKFzoDCXwgw5tyEq+49G+G5rJnAV74E3SsmwtZc4AJmARNWAkiFcR0dagsLiYZqKhNLqGwYdFTPPjYHoAnb2xYDcVzD8DA8w9As5tCODVaU5IpxOqPq4b/I4LWWDIL3LxpkK+Z67+r609CLtMgn5SoiLvTvNScGhKJt+aUEochxF6+xpCZHKDIoQNy2K0jh/ftkn8I2mxfuOKLhz/xxJOwZvVaJ6HKOpC00fg5Yl8pjS9l29sDs559xv3N33xCTIhvud36b7u6Q3cdgA50HRnKJuGYZFWlAZUpNwfrM1eLuAazIMlX1knFGxdvDBYk74VizjPQ//Dt0L9yPodwlimeOGv800U/NBY/Adn8+6HWvYB1YnEdsV+zBBzSZ8rfRU6V4BAhPtagY1WMAPU6b3y62Qtdrz4FvfdfB43lb5ArJ9pcceeRmElEvQ+KNa9B84UboGvpY5QDHYhdDK9VYZAxasu4szLgW7dU6Ul1zQnRyZYjcX0ABl5/FhzHx+s7rU87LCA0Ny6D4oUbIV/yFOQDm5U+8Jhiw5R8Vviz46JqKDKHxKsQBCYdv6Q8Uhy2j0n0eINlqQ6d4ODm8/ZoW1/+6F9/LHtu9mwfu2HtP/F6V1YIIfEPfVmvzXnVnX/eBSk53ur233+905JzD+iHWkYleNSNwRQ8cGYIvlFvpLLGfhM3HIAF85C9T1kylwTIlRNSRJOt8YxukSbkWcMXioPXHoPuO38GDdQ55WwnWhPfv8vRmoyingO3cQkUr90O+ZqXvW6nnFpcLQK0SV1pbBwYUdLTStlWDCxR5JQUqgssyiAPJ97Nuh/6n5sJjbVYIkjFMDxRUU/JIAmm2IDW9hnQseh+0u3ZfqCAYbPCBCY4M0qw3N8uh93hoWWxLT64cqRqiI+CUxgLFu4QyFVA3tgCsGAWDMy6BwbWLjOHrfG7zdL5UQ70QM/Tv4P6iplQb672MQO0LGRNURhCw5RE4plp8lzjaCpTiCAEgaSqg4wfiY0G29D8pQ56E87ZpQnfP3X316DNhjXhX3vtVYdqrmZJ2T/Nikp0ZIBFixe7m2++aVq7g/jyZbvef9Z+xa65LyIv76B6S/JqOQvX+oPVQCJjNNxNvoejTRkYrV/QbEwciqe+UV8mqHsddMx+GLY8eDM0N2/ggAMiBFghUvoqmltg4JlfQsfyx6He2MRMlCynkJMvkyyjtvys1dOEo1iiJFRfxp1Q2ui4k0S/824d7J7SKGu9m6B47E5ozn0GXC9aO8HMW9xDGYVgLnscsnn3QL2xQQ1SlpUFrh9H+OkeyW9yXdM8tQkxkzHbvmzOMBvfvEsoh3zTRsheeBj6p/0Bij45RaQsFWBV0v4590Dnm3dB3rue1x147LwfJnfdrm+wl3iwD+VBjFosxrRIHzCwJb/E8/IoxWWF8T+1gQLO29Ht//njd78D2my33nLLtDfffNPFZ1ul3DnIX0Tt0ew9dcrU9d/8+rfPbHcAp+3bOGXXcaisW2ommSaiRyqyClcuUxw9QU/0MSkmJwd8h9hh4c5SSgf/jTQH0uOIqQ9A3r0CGvf9EQbmP++BRxsJYq5/EwzM/hPUF0yBev8ayhX23F4C7zVmmggE0+cgqetJCUhsfH0zmacH9vjgdS+VcHy5BHgY7VhBOnhh0PLuoL50PgzMvBn6X3uS+zaWYwbOxsKHoXj1Fqh1z2GJQ1L4IqGTdV361fszQ+G+mCvSXsUAbQvfEwNn/U6klMBV9PwmH5nlD4QvoLZ+JWRP3QtbZt4ADg9CiwgZBn30QnPNPHDP/wpqW5ZSSCymS+aZIbBKyAPdT2QGY3hR8Zp5tJV6pLZaIALmcUn8CKdUhpOpqZrsrp0DcMb2AxdAm+3r3/jmmdOm3bu6e+P66LTJyhBNL+8XDp586mn3j//4j9u2+/Jb/m1Hd9DODegSkYcpMKNjVCdRDSTKgcTYFeuaVdUeEegkyjTlyvI2BtVQcUTCy9Fo1IB8+QLouffXMLB0LtfHZmmhfxM0lj4O+dzrIe9dQRk0Xt8UsVrrbenbbDaNSBwSdZaIn35NmknQiVmDrND6UWYeKp5zKVr8FU92nDsLGpj3O+cpPuYGdTcihH3LnwI373aor5rl/cfk6+WAiiABWNVHKrQQQaQ9MRscjJGmqEHYN0EcuRZLSZT6aN8le5JBhsbHNUvAPXwT9M97Eor+bj8H0kGb3tXUP/sPUF/3MuRFD5fhtT58sSfglLj/YPEXOCJCQu8PQnFZejBllIVAE0ux2ihHFYZyQVIPwEFnkcHBYwGuObv95Ip//ud/3+GJxx53eC61H28qeErU6cDAAGAtodNPO61tvfg3f79z84g9GzC+S4uQa96AUnviOvZ1cjqfJfumFGowYrFXOSC0sTxKBUaeYFhBS2XFyuo3G10g/ZC9+Bj0P34XDCyd540tDin/2tfAzbkF6uvmQIZF50xWE/cUxh0Q1USoKQGRc3rNqnuYstZh6cn61spNK4gaHzPbA/It3ZC99AQ0H5sMA8vRiEejam5cDMW8yZAvfxLygW4GehLL1fCkBMJXKg3Ek4Fb1lqMi/5/HA+ejDXSGZO9i99l+pcTRLDXgR6oLXwNBh66BZqrFoPD86SKJjTXL4DG63dDbeG9UCs2Ux1tKWGUaZGF6pM3rHhO9gVaz4Q4WqOn5EwnBJTmJ58FljXWgQgg6cvj8wKOnljAL07ftW3/8tnnnJe98MLzrjFgCaS2HJF4yZLF7qabbnyi3Zdd9ZFdXzphn0a+8zaYXykxwxKIoOVoA/zwApXBNiE30WdT+aKK1lXmYluuHkf1IErUt2yE4smpMPD8QzCwbik0NsyH5huYlI7+4l6OXLKWau1V5xFrUfQDczKr75tCeloBxcgcfslEn5Pn4mAN0fNFtfD8DbnzmmUAzz8IjVnToOjdAEWjBxoLH4R8ycOQ96wkETSEvrKUxKpOpBNGOnwVIqQSTyygB8AP6c62j2QPQgw0r2SBpY62QDZrJvQ9PR0aq5ZAsXkFNBc+BNnrd0JHH9YPk6EYV1PG6yOpr4GoJ+9NvBiqG0lxY40/iAMlueQQ/xRJlaaAAytlpBIWDnbrKODESY2J3z5557bjMW666cZ7Fi1a6BBn46k5qG/cuBGemTULrvzil45u90XH7Ve8c6fxDS/UaaVkCwymSJ3ozHyP5UuhiY7nOVpaGVKQgemjf4yzaBnWJPModBeIrknPQ4KDcfdL34DGrPugGJNDfZsNUENRtHeVjzZEEdnWBPGvM+xe3y90xpbd4X8jvUwCCagjupRY5iPkqWp4DyIg6dXeQl30A6x8E4rHJkPf7vtCvtMkyBbcBbWNb0DuS9nqfgS3HVc7iXyqoX97eBqUQDt2kVHflKChRJcAjuPpw6NKWD3yhJI73AuGcK5ZCn0zb4L+0V1Q22k05Avugfq6V9l+J8kNvqg6yN4TcbNEVWQlQ4CCsSv2joXKnKbOto5RZ27lMPlF+yFub6PAMJ9j91E5HLdD9l5os33zm9899+CD3uO2nTQJJk60GrCD+ubNm9z8N15/EUagNbPcx7HSWlqDuKbkUSCFrC25RxQeTNlXWZ3gxGc3hOUSFjnQoBKuiVVb3697xsYxzuVFuENVtYZpiW88A836Mqjt0gcdvW9CzkH7weqMQQCpOOY/yeZZ9KXfQpBCGIWW+Y391xbgYhHQx4KHdRAiSO417wcPBeIBMvQ7LnwVNs/4LXQdsi+MXjsL8uYG4mKF3RPlTCXupcpeWHMbVkqETYrXyW9CgOgMJeJ8xnjpT3FQzhfYNReKD+qOpDVmTeh882Xof/J6cLtn0NU/B3LoM0hSS3TfItTdIgLHhQbD0TKKXHFYrk2Q4L3yw0YiL88LQTBrFBbKFCPklVBSQEQWPRy1rMrCv/Vt8eKFr/b29qIVO1NVL4Osv78P0Ly93377tyL9W9Vmf2sHd+B2/VDDsD/vVrN6b+a/+8gY/J3/lcKZfqMpIp0Q2B+8J66CJll++brnaP45osrBYMqbIH3J77QfjvrUMpO8F46MQGMd5JMAatsDZBORmkoQi6S+MYByZI8WOqR5YGobvpcs1PguRi6cIxqguFY3Fd5nwsAbEdy1AvsYykqKdygoKvq2jN0TJb/O2C/+y0X9axnAhCbU9wTIt8XkevzduFyKnMbi98ScteZPJWRApu74KBGOuPNrTWvg46CNCyfQX1kX/L0pexTPS3DCVxnldaG1xD0ukCOoarZdAflOBeQTCsjrUnWSUjA9IPs9znh8ORQNlrvDeylay9dJxxBQPx/cz+RQR14f2jf8juMg8VhhkbfLgxzDmKdREriEZKTpDU94WlmeNyCrZzCnpw7XLum855sPLzm3XfxasOANt+uuu2UdHXGsVl6v12GP3ffwjmcYgXbtM/XbX1mJPlb8JsGR5o9DG23yupX1AxUPOqUGKBAnkpxjSKiq/W706cBlTN98H+mYDDCjHWTj6LPbAODWcp3jqIa2zkGlSfIfk6pG7iASFLz2HQIPyg59IQxJkLQQC75fS+q6qGwtAasoKWxRxbF2AOTbFFAbC5BjGeeNNciaJu1cxFgTPqoaHwdJhLHKtbQcq0TmpSWARLdGYmeIZZCwDJf3W2J9u2ZPvTE7B9guh2xsDtBXB9iEZz3XudyH2dIQaQXq6jJqj4i77FzilqbhyArHv2m9NQufKilGsBbi/tkN56W9DN7oqcHk5fUXRwKJX331VbfLLrtkiLNp83UTOju74G1ve1t2zz13to3M37l52cX3zemY8+b6OhTeP2DIGBfH8wDqP6NlW9PHLAJaHVsEMo3rlSbAbUUj8+dt8txLKNcqzxl9qd4EmOggG8URUP01cBtzKDaTi0klMz6qNKRI2mojmvxOL+SyQey+odeS2BktsinPQwRDa23j+nhfaQAeQhYihCJqUP9UojYD6ALItsmghidZNDJw63NwfRbYTO4w7o2PYBPxsxxVRu+TdRPDlIyHJQ2rOYf52NI4/GdCWgUeSKcW65UvOUinimzjIENihNJFI4NiM0DRzUX58yQ3IGMRNhizxPAlrJ+NYUGnC4tviIuqaBoRaIm/7LHaesh1h++h/ql7dkXlGawY6ICpq2qLPzNz2cHQZrvrrrsc4mhHvbPCfsJOMZxjZ2cnHH74kdmP/uv7b7b70sv/sOKAxxZ0wPperFtFSeD8vlj/Fd2TQ/KIktkBMoBHp6OkG8E6d4kTm/fxhgTCEJCp8NUl8nEFZH59VPcu+jNw3YzUts/w0SRMGB1VuYCdtx1bPDcbXaTToh8oy1TdHbEKa+LP2cqddQHkCPwdSkigJydk7jUZVKxfU0ioqKtSjlaAW4ouWFNHagm2WVOiD5nv/FnRTnR+mlvVdnq87swgG8eBczLN/hzcxhq4TZJrbPoA886QK5zAQyBeditMdFsEUzZ0Vb7HkoMeoi5joff4yOvcwSaXwRMbcvj3+1fsAW22H/7w+/OOOOLwrLMTq67wiIL+rqMJiDVx4iQ47dTT9/zMZy+/pd2Xf+TnK7NZSzo8dQ22jcQNodKeuEWS9EEjrhA3NGKp4EqU4mVyYOM30NdAQySyCCAb4yDbBiVkprLyTkT2LYQE0NRQTylqIInq1AzFl1W2RhhxzoTqm7YJ5xLruxrBRGT0740sGObERTZUZV04Dwf5GIxDlzBDtsJuysFtyJgzSwAFc8iAvLb+tk27TI1ZIrqy3zYZlg/E8GOzxFveyxlSPoZdV1SMnn689QLycQ7yUfSdTrhgHbQ/hwLn0StHuSZ7nElknTKECOIC02Ajq4Ebu16W81rspwAUIYQkBdFBBBwZ4bk5Wk4dvLIlg/dPXh4tz1tpn/nMp2869dRT95k0aTuNjU/TXFmWCZyrXsthv/32y84846xLYATa2VevzOasqdOZxhE1M5ULQ6iv0aYDkRSKbpA/uhawmS+22ECaXiS4e7G700E+voC8Q1L/LMPJwHnRFKDYVIeiacvy8utkQFFT3VIpWLoyLEn430Wi0CtBcOND3MjAZSJcQpc8yzqQGDrWYfFOJSSyCI0cim784zlZYihcujQ+ucdKN/GeRLsTbpPyTfKj/mnAizIPedBfq2WQj84gR8Lqz5qy68zEtSfD8lzgcD8s4awg3JqnkkKDjiMcfhf862qDsAQgoHQosKjFFOl3drrkAMsaNZi+stZ2vgK2M84449L99z8gq9fY4JpOtbL4Hh7x0dkJxx9/YnbdddeOiPHr1hc6HlvTh8gsCyKLIotHokhgcCXE4E2OMqcU+akTmwpoRDz/Man4wA9njMT10eoeioIkOMUQAb+5xoFDEZXF2RBiaKSFgF1BupDfodItFpOaND1N8mKFM4vZnQcvSR3sg87GZJCjZOG9QWK4oUocgdh40TSHYhNb/sU9mIRphhxrS7C8VdYcgRowTNZYjF7GBG6BLhjRRBfn7Cier99fjJwbVYN8fE7EyCbQhDpdLGFsQOKKkpKqCxC5AK3x08zLj5PnFhFD2oNAnCSzyQQASb62wqJlPMzh8wy6iw6Yvqq2/usPL2s7X+HGG693xx57XNbV1WV+NbCiOo8UFpAJURhiV2cHnHDCifCLX/58Q7uDufL6Zcc+OL8DtjS9QT6IdtQs0AsHsQYrHai/wzwXDCbemCYJ8RYAhSPS/Vo0zkHWgXqxg/oEsziWUwSxgLtEUQ65WX8yRn8/hwoyMaH6XyJOi7ieincCWPic+L/t3MiIp9ZqnVII75eA/Y4mwNgCMvzXGGZC5RXOlvJnNfWxiN2Dp2wZK25IruD5SP1vE1ATSvkGgikIJmmD4m0QJMECi0KUVK3C4B4hQtgFSmv+EqsGGYrUwfjESSNB9OY+EIFXFqT6eMs9sLnHqkdiZ4ilAllbWuk8rKeaIPXo2JjDCyPRGG1lMTi+BvQ4B7M21OEfpyxtO1/hf/7nFxuPPfZYGD16dMXVBC64rFv5vgxgp512zI4/7rjxV3zxM/e2O6gP/mRZNn9DDXp99IUAhui8EjRBupdKXELR6b5IlKQONA44YuIiIht9lLmEB25kBts4qI/TTaZxaBB/OEjbW4Jr3hXiNmaeCzj0U/phiGWZY52VTOlI/cuUwuv5v1b0ls92/BSxRRwoCSkUGMezCZoA+aQG1PAUy3CvHEYGIenBB+mg7IfZVJtq0FyN/UhABXNLfl9UUAH784SAgisEWeKiAipk64wyY/VmV0yo6a0SSijBU3OQjS68auDXPHB4iCSx0DcSpV4HxaoGuB4m5Gwhj0R2ogJBt5eUV6qcYtbaGN7iMFwOlgm2DsofCAYu1pnxD5N1F/cBnH/H4rJIuZXt85//3B3HHXfCNjvuuFOiHZg02SCl0PekQL1GF+E5t/vu+/bs3HMuOAtGoP3p6c5rl24qoKihq8CIb+Z4GMVTdckEkc0YjqjxPcIhfAABAhz7bD3ScH0wSXfEuSP3GleAqwvYyThEmmOzjgCwHwKlTBYbHDTRDRIyXsR4aJI7pKABFyaI1AE/PiIAZJShNE+hWXRGkXA2TMNUMZuCD4yKkDch26Hw4qhHWL9caETCoAfmM1kTCiyvxFVFnT/C1AFsdjCwooDCB3rEdbjVwDjg3V9RrWxfJMEG7acB/Og7xeIQ8pyIgFR3W4JyaP5YlKCAJn5H/X68GMq5CIWPQ2G/fqiyik/i+jUAajVwm9EYScYvcjHxXvmXSmEIm3LIxRAYtgq+R4g8Ne4/ZHgJ4lDuvNgXKP0SM8kG/DhXN2owdWX9uZHAlfMvuOCCvd62Z1ZD11skWVZJF4QHeYQwVi/yLqkuOPDAd2R33HFb2/ry9+9a+uHJL3W9/uY69C+zSBzy2mMqaJuIPgnbjfSv1BAjiCLB61SJBABGkUidd4qbQjJ5hKpLEQCr1zK3xo/9dXAbcnCbrLHIitpoZRVRMh6s+FBD/yHU09anlv1JqycGMkFzQg42BqCGqoFXLYqyHzhQbl0bynrCLa8BbKiD21hwhGSythKHHn3nPiLbgOjqMkf9TLnVNhNKRH5GqILqfdXGZlBD6Qj3pGTTp2T9mFha7ozVW/DPxwfzJasC2Ow5a5HmmHyLIJ4BcFZXmGOMNKormzOWcwdrmxk8vj6Hz92/9FBos916683uwAMPyEaP8mb7CiSubrbor3mA9y/LYML4CXDUUUdnv/ntr9pG5k9dt2K/GW/WNy1F3QYNXHJ0RxC7jKhm9eGQBWF+i5zzqotFyZqhHnYB0MVhfqNZfJK+ovkb62UopBfHAKPVFC3A3pUT7o3HFdRsMeIJXYjutS4Ofd5mNxODifMxvSHOG+oyyGsUthrbd9PgDZlXoJr016x5i7zzfnIV0ZyPVCMuH2Q6Bmrh1qo8iD4pAG6kO7t/0fzYMozj7nJQQ3/xKPHbJj4BwxWj38NHlGnR+FV4oqSLRgtuVlGfK0XR2e/G2s46vGRXydqJC0h08e4ih6c35PCRu5a2LVL/5Cc/XnbccSdkE8ZNIKIb0rzsPOLhCsORLHL9MYjZhFy1Wg0mTdoWzeDwpSu/OL3dwf79r5ePm7WsDhvRfSCV/0PEkRpN1GdWZdU1HCvITpaLGh0HOLJvIoYuomWXIsmitEoT8SXPKd5xfUK/ixRrjEYW785B0TQQASFGJnLKctqEM7EsHe9JGIvIBoHaqDiOR9COR38xj5MTKhS5uF9fCMHq4dy/RIAht+zBoBfwer/6wW11EaPfRzAkVnoUo1ODkrVkWwIt82fkwWGMQ2s7B0OF4hwSYGG5oCHsISFDm8N5oIi9mW0BVhyN/K7SXwj8ZilBs5+kKKRyfbMFAp9edSqgP8vg1U01uOS29v3Fl3/q8mvOPfe8nSdNmgh5zbgky4OoUDMDBFu2LTdq2ZNarQ4777xzduaZZ54GI9De99/Ls9dW16HprQVcKN446wOFF1+d4SQkvqluEBixH7pyavqOXB98lJCn/F4Hs64Wg6xVIjuPIfgaZUUHAIqN6AKJM5jodAtrnKMOrd9RCWwqPtt3KOBHd3QUkG2DARNSEkJF83JynSk7JOggVl+/TJwM0O3AYSgqJnbIPgiBlWNZDafUEYo7yYTgsr87Su1nTqsiLv4390S1tg36wEXkNokt8j+Oqw+ClpXYZJbCfTdjfLwD6JfQTBlp1TorowpUMKlZHe4LBQy1Syz2h2r/4r4cHlmTPwUj0M4666wP7bH77hkedhcJyH4YNnE9VblaFN+j6xagCABqeR0OOeTQ7I9//EPbIja2GfM6Zi3dhJFfNCCK4JE3arEcqR5NQm4cS6tiEYs/ygaDOOnFtwlNiqc2px7SfTZSy9hrpbhfSPuL+DQtXr+DYk0Til7DaYyIqjKouGNEt7LrLDqmlTYEjG2pYMqZzlGfHI8nthpCZOcsJXuCd0ANeaH7wJ3oaBc3UINiXQEOj17G+XLVDX9ag7fIyjEuOr5wNGvi16d/bS46W9CFFMi6duVQ27bpXWb+/gBR4jOX/ZWMpERDDJKSuggdXkdkXq/c145Zx1hOFyWmYQl7Od5B3onFGfBmFKkfW1PrveL+pUdCm+1Xv/rfviOPOjKr1TG2NvUiVenGsvZ6L5v6WrHwmFKNGTsazjrr7OxHP/rh/HYH//kbFh9216v50p6ig+kGLhn5YBF4CIAo5E3jXjnzSUIdheCEU/c4uEBqKNUzyLZFyy75RlWkEpBh90hIWhCgVDFRRVy2oEpsNb5+SwaNlVieNYSnBcQhkZOs6FFZ3iDtIGGR+12Jq5Fxx5SVHd30MeE5JkWYkE8VHWNurkY0pdVaH02QgMRs14MJCXiMjESEUZ62ShdybrTMBTtTFUWboLAZSwhQYbNjRxNq25NI7Y889YMU5A82YSMFSEhpHJ5oD453TMTQcOfwFB081957AGxRHpP8IMf0hvGL+0nmG5edCojuCxY6GMgBZq2twd9OXlbl5N2q9r3vfveF88+7oGv8+HG6e1ZTCbp6IllHtojKyPWUAtjPOUyaNAkuvuiSt33j619/vN1J/Nsfl+321KIMGnWJpLJkUY7wjKt+WB0pZLfw2GRDPDjUm1Ab34R8W+Eo1J+CpRwfajOWDLfyCyilfCWJ3qyTH0YT3OYCmutzaHr/sqXecr+cFGGZpliX4+J18T6I6wt1m7rXJzOMQgtYKf0LFbdcU9Yi7d9YY4MbCVsHuM0dUGzEEE5CeOLYuD4Y/5mASbD+Yh+2trjhJt41o0TTt3oN8nE51MZhsIjUrkbXmbBURjje41BTO+yvSd8LNc15rX04GJb9BSiWYdQXMghZK00LJXJNkWoBwYPKw242PxXJzDNY5Qtn1GFZXxece/OySLh6K+0LV3x+8oUXX3TQpO22ayH+y7wrYj2SZnRkE2aoc+YmkUpECXfaeafs+BNPOApGoJ32XyuyhRvq0MgaIdKSFk8WEjkyAgxbgXMpDs6AE/JTDRBgzC6m8iESs9yGnD1oE1bc5GdDxQ7PtaSKhPhYbT5tUB7BJ//is91NKLZQgIYum1TGVB2RTSshPVCBXxMMSKSWpHVciQKyCU3IMI5aSmf7+UhIoq2mQpuuCRFGJw5UJCYc/l4sj1s4aG7CQ9F8gZqkOLwE84r7DBFRYgCEOAp+G2svn1vNtYi8dbo2XrgkHzcT6dnks/a+cP+cnPusKYviJxbJS0Vf59/tx9KbQbFmAKBPpDYxpMpCoA9bz2VWt51ISmLzEJmDbBxFNgAbigJuetO1XX8L28knnXwO1gJAg3Ksz5eUZK2OYQiSvWxIraXqtpXN7xiP/c53vDO74YYbRkRfvvO1zjk9PopIATVEvtqEiKR+YQBMlkgpuR7D/LBIACYQ5IHrYkUHW9WB1iF1AWlWlP1JznlSM4tYcmltXH8OzXUOih7Op+VsJTpSJAjC0fpaN5PqgpogTwwKg1fI9x1XipE1YcSN0vlSvdXIAyazioJPFKk90vdjQkIGjbWc38v2AZsgoeVlzR5IFJz/Y2oT7Y9jWwX68G3yh8lWC9VGrJ/X6K6h3K4pPG/dYRnvh8+2q0FzYwbNTVQxRM/pMrXDIg6t+jDFlPMaBbWCCNrGIocHVuTwhfuWtH0e2h/+8Dt38MEHZ6NGdRldPJHqShJQBJQmZjmqEm8fKqXDGEChCW67LfqXj4Sf/+LnbZf6vPy6xQc8trQLujFd0Nd+V90v+OxMqGaEfsZQ4j/7mN0m5KOscUupnPJHU58mEkOM3hcWVIMgDI1mTseL34MiNnJmhEUVp0V/jZHKjsl+F+Cmf7PRTQZ+nnuUoae+TB2Y2AFkbexKWanCGtis397h8VC+OkoTXTlG61Vd1SCXB3rD7QWZgirD8+jKfeRWNhZjSinGG+0TQSvWA6d0bBZ4gzpAhR5CGVxB8UzGJLBb+IwvHx/fx8VKZFyh0EVYpYi86hUTt50X0JMBvLq5Dh++rX2R+oc//MG8Y489DrbbbntzaJ7liUJFbYRjoifbH31989KFpL9EBJUNRXFg1113zc44/fSJMALtvP9elr24pg6bMeJHTgyQDfJuR6q4HPEgLpAWmEPd+TI3kpMb4n0N0kSbFjiG8Z8zZApgBKQ3ayGlcXWNWIzc5KDoLvDMNwKcNK01cUtZo4WU05GQTcDEDgxg6WLDX5IN6cE8nG+V7pcAQqonWQJmRhJwmhGojyUMLK4QdEgRlULBLY2bLwVsCCJnNI/x6MNHRqlrqcUieCxhie3YqoBTOHiVBJmFaSCCONyHTXhiCPtALGGW+0rrE8fO4H96IINXN2Zwyh+WtI3E2M4+++x99thjz6yjXo9ikarmEoiYNX6VzPiRaB2vUzS/CgUctw5zJHfbdbfs6WeeGRERe9ob9WnzuuvQ562pijCUAyoJCpYzqGjtK30gEm+DmUDC2bjsqUFiQnxNThMgKk/ecBn/Uai9XRzmz/4MI6qNhT5Z9DGjfifUNohqTDyoW1MnizlwKKyHR9Ng3S0sFOC7UH6uccdadMDOJgZNS4DSKCZL7Y1eJqmcG3EeORVJ1IUTdTc+JI/VFKmQGgIo0aaxDSIxuZpieJKD0iwka9JGeGeQBzTKS1QXJSZZKWJL6n4XKFl0UxpnlOyRiv9mp0LMe+awyhAs3JLDfUtrj7UN4ADw3HPPuj333JPqbqWctcrQFVeUaNnykgJtuETUb/S7TrxrVBcceMD+2U03Xd82Mn/9tiVnPrK4tnRFH9bRkn3j0xcDMosrhKk3J99jpQ9fJKDTZtmI8ShGBZ2TcC4TyRT0PpmhCUgRfZztDkTnpUAAucGQCxTdAEUvlQYm44+4anjM4i4qUVt2W6FRaAJyMDGEMe/i42j1Edw+kjxkqUqpj4ykqZgcA69S/5BF1axDcx0ZjigPWxArWkXDO2Pd14+rEzPNsCicnaKj6pyRdkp9W7XHSi4W90K0mtERHT8v9wfTItYta+bQ3JRBEwNfcFwenzV6TVNjpUk5IgIPtJk9uRq2XDl96bHQZrv22mvcge84MBs1alTY+hLeCddN9zGS7IwkyHM2ASH2QRs9lcju9kW8wqNHj4Fzzz0/+/KXr7y/3cn+2zVLd3t+ZQH9mCXFNZtoRGI0MoYjD/hNn5Nbm1BQuZugm4qlksHDB3dImp9NT+MgBeZuuhbyVrSYo0+GCsh5/0w4VZKyaWid9GwpTK1rrkHLKFu+Q7EBTZxQAJYUS0omyEY1oL59A/IudH3xQXRcsTIcTMdZQGpdNwnvUTAPNirmJ0kMGgaL1zn7xx6/4pEEPQWF9ysPrG5CA0Mgg0WZ6rDZ0NS4KiW+h96XoddgNB4Yx7nPfvxS6ULGksSEi1vN9I/9BRWCwyN1fhrhp2miej6Xly6wQsqmmi/gh1bDcL6170Kz5jSjjuwrzawGr2zohL+7c8XYduH6c5/79G1nnXVW1tGBklqCZzY/oBLP7H5qCWJrWzD5yLKYhq2HJGpbSdBe466xGEFXF3zs4584BUagXfzLtdmzy0ZDs4ZBHfy+cMatqfzhs4RM0Ac7830skd9UNvV6GLd+U/FPq36p+hr/i8Aj90brIu8mwFTRUvqnE+yxSFxzObtRjKGFqnBysEjog3XETswEyn3QR0gd9PNG5DW6sH+uI8q7Jqu9JOhZsZEJVWSM5z0NlDIzAC0vwZLGeERnHYp1GTR7EbAFyFP1gsYqUgL+VNsOIB/NfQQbBBM9H7lRo1rTso9MSCW8ktQC60OWd9KeEmKLizDntRLihnsi/nWG2wEHBZYHRn0ZdXXhytKHaBYSi5AVML+3gOnL3PUwAu0jH/nriyZMmIgKqbo0txLPWjcvF9qg8iprtT0kq9xFsPlkDnbdZefskUceHhF9+bj/WpG9tqFG++bhzZSA9RyWmc9ETCJAayiPP3AVFWEJEcjYERLQY6HS6IxcgACTI8I1E3wQAurtgeDGuirx3YhY6/AEQbSaOih8nq7U5LZpgvy9jrHHDmroL/b+ckF6mpP310pgv7UNhB4MR7FIz3cEV3OwBsu9EkvO+8hETKpm+FjzTQU0fXKFGa92HUtuON6xdR8Wm/l8btW/iStLwQFTlDAAcQrIsqcickvDeuMSuCLrbxDa30uEUvYbJZ5mbwb9q1i6kWNlZc9M5Bq+a1lfDW58He67+oElH4Q22/33T3f77rtvKJNdiqUeBp7pmtggGfu0qcQRV0is6ixJhTMSNlKyjo5OOOigg7MbbrxuRJB5yrz6i6sHOpkpWuqEObkFwBgHtYnO1z4mUckcHGfseFajky0Lei3HeWuonjH6iEjL4rEEFqhlVYCOakOLAY4iRvF0gxoU6x243g420Kgf1L+J9VE0KPmQRbTuol4pccx+CHRsjWKiILbxRNsjREsGLTm4XXN46SnmbOE+TkDxHRKHIjWsRq4cThJxlHliYEbey3HamC46HsVfvS+EX4rY7yO55NwmdhGGwA+JGpb1TYrfBxFY1pLXiXXssHbSgu8ZH3VQbAIYwMoiTTbWyZFA3saBt6OrKYOpS2rdX7tv+entwvC11/zRYY5CVxfqxdkgeOaGxLOgPmjkVPjdWK0TMhH6TRTxqMU/IGBus81YOPKII+HHP/7RonYX4TM3Lj348aU1aNTEv8yWahSLsEjAhCYVCQiWTis/SkKEGKvyOJtF2FCYgjGc+A9GBwuxz3Z9Ej1GnpYgBY/QGWRoLOrGJAsOEQ3VQ0WrzSAfy37WUVRnO4xZkDmcmGjisu1GhsATmUqS/cOGEesvpsb+7qB/JoY5CcLB9/ZhHjZlfYVzpkJtbX68g0sLd2nR+1C8gYFQl0ukiqhoeQydVRZboaHMPGLimzNuRJDP97JlollAsQ6lDDw4XSL/NG12IHcwe20G/3DH8lDR7a22q6/63itHHHEkTJgwwUBOKzwrDTm5kH6PjdTGjxyUhKqeyi1y4mvD7BA8m+b440/c/fOf/8wd0Ga75JdLspfW1aAfN8kzRipj68u/YuXIAHAiqHFYYBD7xbFv10/FPbqxasYiQicVSGy4YGVjni/uMvYvo86MFTnpXYzC+LWzgHzbBuRjUBQ14qknWmbccjgeu01s3qzqw2mLi6TSfAT4WUVJcCUmZxxcIeu7BdUFgKJPCvKTjutF0npBNcLHiLRj1RHqi1HG0D9+eTh8ysCU/39FsIQQ1UglpKbE3GCDCYIJsDKQk8rjLfKSnFN4DX5JbwdMXlgfEb34xBNPOnC33Xanw9baxrNWjfoyonWsd0VM2gAT9x71E2NKBvV6B+y///7Z2WefewGMQLv+5fzmxT01LAZBSIznNPkiAVXhhjI55Xj0i/goE67q/xXAsVAvebAl2UbDHENVDNXdBREkg8YvC9aSxiijLVKKFlvuETcf14R8bD9kmGZpQ7dMQIzq/Ebs90OwJWnkvohVm/mYnC6TpaUeaBOqGM6bMojtcRrnAFSJE1VQ9gqg8YgK/WMoKSNwcIXRXNU4awvw272y+rK81eQiR5zcnBZSyi2HxEBk9pilEn9U7haWLhB78wKaWHerP4Opb3YsvHrG0rb14unTprkDDzww60JXk/iyRhjPLHFo4X6yZDobhPcnYoJpo8eMgkPfe2iGin67i/K9uxdf9sCivHtVA6DJxfNyTLIXblAanyCpIo1WgJT75GwmsRgqxKghJXG/WZecSXFTlm45ioyNRGxfihaRuYdB0asHhT8BUoqxR2mCvpqnrLJwUi0ZRFxfz37yIwmlaeWnqqR6br4Itk3csJlL8qwmpwg3w4PIwRcjwJ4bXqcEDIfFeaCaE7gr6etZZIwKI1dfr0dIqQGJ/zWhm2KHjziv7IG43WR/TbE/IXxhn6jMM13iRBGsG7apAOghu/+GpoNZazP4jzsW7wVttsl33+kOP+LwbOw26ERPJde3imetWhCthdJLJcUkET1aw7RCATYLLPGDY0aPgne+853Zz37+0zXQZvuHa5ZMeK67A7q7cjqoLJSEodciski4eyi+FnJXKxaGiwqEMAQW/5RLC+HkgmwB4CRay4SGyq/hfsmckdakCC0MGdyMdaZQTWhChul8nX1mbAp0RHi5JE4wpBmqHIw6BnlD0oGsg8ojIWwR63GJdZST5IPPNYyECxuEw8+kiguTm6aD5loHzYEO8vJ4vRiRA112sbgfCICVXmwmmf9RkJX9wKawgErJgt5EuMonRzpbrMVILsL91XaBRCzDShxFBsXGArZ0A7y4pgaX/mHlYBgzrPad73zn2SOOPDobN24c2Uj8rybMtQrP0hbEkCHwzPig88EpQdos9VZuVx4RBz5kNZg4cSKcfdbZk2AE2kVYH3tdXY/zjFwOJvInqoPNB8n56amFVY1DAQ3NMogPmsPLSuVVbOVRE7XCdaTDCYNZzI28lba3ANdogJs0AOCLsUfQRyJu8GHjMxzgIIiJ4zI52SRUcT5v1Mz4wwJBHCjhf1TOTEgi3+34K7Kr+gGaq5pQ4Cu62GAWJBbJpab/kKguP8h3PSQuWL7NM7THMp4URlP3S2Zg38KGEJXEKCZP5UgKavD6mg6YOr9jRPTiyy677JDx48ebZAizZsPGMxg2nsl9eRzgYGNW06oWiY8vWhP5QmJV8NNmGXR0dMGuu+6SvfDii22L2Nimvtbx2GtrOtiCbSN8hANJjqq4F2QspsBfEF8pOgv9vCoZ29Q1CU6QS/YIUAFYEe0LPQbVv0O4nDl8TtLskJD22aM8w8tjV4v0FUYg47JLifckDCiEslKQSpBSfP8cfRYcFpIQIeKoBH0wPIQ63DRHqktG48ETLOkUWGOU4qNltE6ZuJdwDBxBFYr7U5+ajy0EiuHI56FL9ZYkgEOkEfYRg2fwvCc+sEXWltZQs6PodIkcf685WFl0wCOru+ZcPWNZ23rxQw896Hbfffeso8OG1lrVLMEzfynNMx4+nlkcTWp2CXdIcS6FFN23QApDRo19swv5y2/fd5/s5ptvbhuZr7x+6bHT59ZeX7YZT1Dg4An2z4ZKl1GqkCyYGVc0RZEejE7FxMwWnwnPRkTR6sY2tS6houZEBZ9micwOq3FgaZ1QoyrVZ2xCgsgOKo4J0Yr2xoyLUc1sFR9RE+aQpFNFexfvcRRHLdPyh63lkPWDT+FEvyxNU0Xm2BgoSGgCH9J3myAe/U2JjSaH2IBdXTUN1mH+75dFYgyUuHuNIkdVP4eHVmXF5dMXHQBttl/8/OfrML8YYT3o5GEpq3BqZPHMes51E1xVhylbt9QjHYyoclrUblRXF5x88snZz3/+s7b15U/9ftl+D83vgA19KDbHXDSokEGMs2J2PEZFEBslZeK5o3xe4bDCveM+DM9TyzhHLxERRiSmUFK/6n01cBtq4LwpXkUt79eU4Cyj/6XERwxyUb3sUDNBdP8yMIn+WwYGJl4+DNoQYqOuET3E1EQKXsEss2zAAWDhvh5dI+GAaq3T44GUTpoMpqgJoNp9SsRSQ6SpKxe5GuWJIIkwgaDjXSgttA9q8Fx3DT4+damV8d9S+9a3vvH02eecM3H8eKxHbbwCUU1yO794hMPDs7TFBFc86C1YuFABSxFinI/+LLBFAEbvQH35xBNPmjQSyRUf/umy7MUVdTqNR84WMhSdzmNiP2gARuWxukjqj4wAPHB1cySsDV6w80v6k2NQNfrKgUMDHbpo/CkXLEJuroHrRp0/9olqhRASo+T0ijgzSERhJSDqV5bNMEzdbo+tylFqnK4YuYj4X5/TgO4/PP6Uwz7xDy3xeOIDVhQNkXT64lAGOCCu3YM4s0oBywKZaaavWPMGg8ZGKjApr+HUxBrAwr4cZqyu3Qwj0E499dTDdtt9NzaMpxmEyVqPKJ7Z4ntB7DR9yxiMWFdupueqe+1A+H4MFnn72/fNTjzxxBFJrpg+p3bP6i0ZH0FjxE4JowwuJB6vBfQk6DUqBODvtQYwcZPoxCIk5XjlUGsroBuf3FCniCcYJaGfbAHHXN/1NYDems/OUhDHPzzDKc4jD2sdCc10dGps5KR3i/uIepTgEJkF9U+x1nb8MgatVKJrhFJFk+YivlG/PMiVC3AbHAW9+JslIESlniAp2bDI1IgTpIcqziC10iD53ZHklcAydWUqofouHGyEOjyyDlZ+7/Gll0GbDdXFd73roAzLB1c3G7nWDp61uJd/Y8uLFZMrOgxlV00wQuk5/k0MPelk+L6Ojg44/PCjsuuvbz9/+Zu3LD33gdc7YRMGXDBXVk5pgZ5Pkg/xwybF0fpe/f1yzfpY+XdJBYyorHBFys7SyDL2h+J7xzW9WB3WTYx0aD1H0Xotpj5iDRQs8OYTAKMKGASftjAbie003aqCbWSsEtcZ/coBKywtaMy2yNOSheTPOjUuIVkTlCYyqKFejCqCl3r4kDoEYjR4oW95Y0OJmSVqfniC3CTlaJkiMwdvYGtQskZEsgQ2raHSBrU4n11FIZdcWtkbAmn/c68bFxhpCi9uqsO/3Ldip3bh75e//PmG4447Nhs7dowvWs+n6xl3k8BiOv4Uz1zbeMZpjGk6mB2EvWbleOMeCFkbxl0g1D/4OyVPNINx48bCySeflP32t79tG5k/8stl2TNLO2ELAl+kJ5nKicHtZJ/EuySljLgaUW78zAkYYfGsG4Q5QLhG7p+QWBFCFzGKq0bGrdGY2CHnHYsPVzgE+jIdFBswnplcWVTxMyn3GhI3pFqJ/G6MWCT7BuNdEPX8VTlV0QTAiB+2SPzPAV44BxldXh1YyrYGtbE1yAtDHMQijEkSjRoAnouFR+pwzLjsiHgTSOXR8FmFDQNbISdZAFbmYC36BNzChbPgsWCI9rYRfjPbavozB2/21uH0W9o/+vT737/qtbPOOmf8jjvuxK406wqtwqXB8CxvG88YuqsEclmsVEYWt0t8sHb5vlSgj69NmrQdHHvcsfDlr1z5QLuLesZ3l2evrumAXi9jxNFIwgmIK9vpCWdU900sisuGyLJInWaaA1XkZLE0QjrBjQKKesNnAvl19y9Q14u/z5dvRfG7g2KxMVUQg0Xsu1kMVqotEq0QGikPTOI4SQLCZXX8qmrYuXGCv6QVshxPxjIpGl/4GuFY0BD/1HUnfaj/168jBr2sLQCaXSF4g5ARuSxxRVpu64oy7jrLaZgoRaVqwzWb6VXQPoqF0O8XrUWO5/tkDX9Y4+K+Tjj0+vaL52E744wz9t9ll518rdQYD8znyJ3758WzrSy+Z34MQRaDFwUrNxeK9+22667ZOWefexKMQLvn1frMN7tHQyPH4n1xNUmynMtgZRoS5sgBIuEyu9bDpthQRXFt8CQD4aRrmshAzB5TLDE2XA8WIwSjZWJRXKpToG65CcVTcarw+0N5VkFOmQmOmYoOxEEfFrjjGGbJ9CEKLumYFjTMu7mKhxf00bg1NuOSvFLc3SB0UHX5Ghq/ljcAGlHZT113rkgi8NAq6ERKOenTQnj4N47aCi3YbYkbe4ckV95c2Z/Dg6sBj3hvu02dMsXtuedeGabthnlYvLLfzdj+nHiWBNgmrYSU1nBkbxqkpQSETfI4PqxdhMkVN9zYvr78lesXn/zgvHztsk2IQZwbG9xfYrHE2lb4ZylYrH9oqaDqKBsJ1dTrmm0VJopSEJ4yiCcm+nN3uVgBH1BGmUw2X5r7w2hNLNzXo8SB7pFNtUkVLC5bi7BvEkCh/41v0LhtRRoR56wRj6KrsjF4VA2li4aiDKKysC4XznfizxlKAt0AsAGTEjQMVH2rQhRln+yaS4RYXGFMYc5EikXVQDOepQQliWuqgPXNDJ7fWIN/nrZ0h3bh7H/+5xcb3/2ed2djx3qL39APVCLoUK0Kz9oqvidcxH5NsNtuTrRRFffGGO1vGzduPJx04knZ939w9Vxos/3Trxdv9+SbOWxAH60peifDpJhlDePUi0lgQcRBLLDEqxoDPS86isuoF4+Rkw+Ew1OfNk+LAF+79y5kLHK/PvciahiCtVKLHYBzloPjISCrECf5bLOydCSCKvqYIJeMi86Urk1AVxNvbRTuK0TArpfaKfz5y6gq9LBVO+HKQX+2DCF8tokpMQyJpKUiO+vohhsTWUJ/vYPerAbPbcjhkjvaL2X79a999dEzzzx7Gzw2qYZHn/rCEHZfmFHZNRGcGQrP3FB4BoPiWebwnBOh9mHxqloFMKcpcxbORQ8NX8xFs3mEBA4WL17i9tprrxHRXx64fGd35G4D0IWcEEvUNq0aiEYokVDI2hqOHPJGH65mjdzTf0fswjpceE+TgNJXttD+Qo4sPtuJ5V8x8IPDMrwVWDbRuurQQ8P9Y4UQ3y+rXHju0MQCsol6woUvPSTuraaJ8EG3lUaLBpcSBcKgsYrEc7DjwGQBjysF4wwfd+PniCdyIOI1oD4RrdR8Ko+tJCRity9oiGvCAOyv0zzIFOAAMLVxEh5Cx2mQ/h5cT9wbfCdLAxIEw2PAL3iNVGd7EgUbuNBKHkIegX/TgBqUvgYyBy9vqsOR17V/fjG2l19+yR2w/4EhjForxYhbsQX7DAjfCs9iyUJ/GwzPxG5AP3B2OySB8pa680CqwueiF1Ypx7FIF4sKStFxCLvttks2ddqUtkVsbPfNy6ct6sYQTnZPcFy2VkgRK6dxgRhiF83LLLgaXuRPKyJ6YxoWY8fyQ56DCTdMY9Z57mHTReclMdC7uJoZFBj1tVm4ueZXy/aEsFLJLAr7Q3tEvZKIqURfiA5dE+uwzbmWuK8alh5CvRitzzYhOJJQxE+twS+BS/siCTlkOIduCuUMcdoey62VP/2Lc41VjKfPJMaLodBYedlQ5s+yyjJYNZDDfStg1kjA1F133en2338/b5y3cdsqhcQZdwZokvFbPJMb8q3EM/sv9WFqr1hsT2KVrUnc6mThUWZPra6VWXViBKEjMg877LDs17/+X6wD21b7+m1Lz3xgQd69CTleTSQODmLzhe1MBY8Q+UO5wJqkQOGdNHRrNUwnyC6RWg61scDF8+yhYdwXH+ei8cd5ZRUOeiSHYqAGjbX0rx6UwwQjcskYVSXor4psQgT0JIvwEs5YEruFEqmsnkFtYgZ53RySFsQWQXiThmcRzjd2hvBRp15XXp+RQS+8mzK8xEWmkXlUTjeiWiKahmZdUDzXkHdMCI0Ro4+tzeHzM5Yf1i48/e///M/mo486Jsv96ZTmZMcSrJvY2pZ4kEivbwnPitI1Qxp4o0KnNk7XLmCrdKraINdM/5FvWZCIONiE8ROxPnbH17/+lUfbXfx/+O3yCbOWjQFXQ32Z/LV0ni77Wc34MN0yS8afVWVUBQ7Orh1ZppxOhaj5Uy7iwueSB0zusMRdY6SD4N/1dZs53noLQGM1i+B58m5pweBD/uwc/8IWyv1SgE+4Pj5nfLdexiVkwZI99e3QSk0uI03qED+0PU2Os538O8kXry4TFQHxqFNfVKFbfKKc+imGLomblL8ISlnysQjE1nwkzkQMmn6s6Nqi9ctgyUAXfPjO9kXqr3zlSw+cdfZZYyZNmmiktRQPBCutT9wS2ZSzjjyeCelMXpZSgSqqknJaGSDXaw7f40giujUxoYvYlzmYNGlbuOyy9x/zla9+6UFos532g0XZm5vGeJUsnPggiFI6N0nGG1cA0SNQZSFlbozkRdMbg7wY2snc2IeM8l8gDEn/IYYbD/SlNQnLxiQW/1NsKPzh3Xgek+8niF46IiLe6hePOC2nMtL2Sb0rnreP4KK+/H8xGQIPjRvf4Gs2y46j4LgAfQAfRh4K+TRhnyE+m7kHRrBtJNeUXUOtwMkv44gs0vOzkJYYl76lSZNUTrBF3i8qObze1eCg3y5qG4k/85n/vOmiiy45aeeddybKPCwcsPss6xuXBY7xLInDfYt4JrJITB0q9d2khcuW6iT+wKC/mMGXsoa04XbUanVAo9epp5x6AoxA+/0z7r6lPXWs6BpLLmzxpfrU4nPW/9H/Oa82GqvoRSxG1XPvnvHlbuRSEAklFJHrU4eSviy2S3mayBycR+cW4/fmhiY0N0stby3KpxFcapmmgn+y4uY4UZl6IKo076A91ArPhfGwNf1RityJWC57LLp1sr/htAqbj8sNv/Y4T5QcRoBJGiZTIiJEUnCAOC255awYzbOQgwGC3SDzz6KwvmqgDtfOry0YCdg599xzL91vv/39OU0xDFQwy/CjEZF5DTVtswrPWnYWTzt6RxnPeCUt95SL8s7kc9p7lHeZzCdcV2AIlClxW9FH8vt2dXXCAQcckF1//bVDUJOh29duWXz6zPl1WDeQE2cOgM9cSfzM7A6zUzL/iVZWUjMzBP5tM5+bqzQrOWDMzNPmaWhNsIQ6JwjgR9efQ9GdQdOfv6z1ukjnZpHfPKMBJRjtJNthuEWIt5aECT5TGkv2dKhdgAJOrIuMpRopKhjiy+mdhFASmcWqh0mP8OFVmzDyq+nDV7U8ogVwTqgI/uUUBJTb0cqpZNXdqMGTa3P45LSle7cLN3/60x/cO97xzmzMmNGGKAsOmMAUiy+DtnbxrMzM7XcTgKxaYeuWAprVA9L7ZKJWzGvVfwzk+O+2E7eFI484Cn70o+/Phzbbx361JHtldR02e11TxGhsYnwShJBrBuijpHZGCQR+3NdxmS8E6COerNVYaiUHcDPrFZbBls2NVy76xmMtpOojFvGTTC8hNMFybhAuQty4c812QvdTk1QCdDN5lxlzX8OV7T5FQxOfvG0xFeTEEfNYg41fmC3l8U9XyaY7CvGJVAkDQjRNGW/Th+fO663Bpbe2H4L5zW987cmjjz4Wtt1223TWLURe/pwiW+RJ+HPgmb67rCPbgZTEc9EdU9KQDDI8Z39Pn7H6gPYvQfAozuyyy67ZGWee9TYYgXb/vNqU+Rvq0OtF2bjahA2aiJkAU96KIvT+wLhxeih7VvL7p2JUXOBeq3vI+ptytyqoKJfnUxKKjXTCoIQ9hDr5gVMoD4z4tKx1SPriEjl4PNM4dDeRNT+uF6/jscUJVZXjiC5+gTqvbJ68XDWRYA0sqoBF+wUZTdnfQFAh3qPItSZElv4aALC0L4NH1+avjgSsnHve+Ufg2d9epG4BuuVmpM0SHsiXFnhW6mq4eKabxUcZpIp2q1Y1EBY7Us4TxBH53US2RFS8/BxZl3NfImjfvffNZj3b/vnL37ht8dnT3uh4fvGmOjQpzIuOQ9Fj040uiXomH/TGIqiY/tGgg6c/ZuMImf3zAtx8YqK6cjSBI9400fPEpyi5upbLSZVQtnhjDHl/5gurOywT5M+ycpEeqWUAmEabgv0mBs2HqfJBWJCNr9PBcShV+MepMGGUMMJAFepS+yZ6WpqtIyMRYKN7JDuSxlsD6EH/MvAh5EJG1d2loTACS7GUQbaBpu9+daMGD6+qbfn05MXvaBdOpky5173zne/IUL0LW1Yl4UdzFxyo0Oftn1aMiJlDqf+txTOF4KSTlLVbCmg5KFQMLMm3LC2ALE+rrBFzV+ago7MT3vPuQ7Jbbr2pbWT+7PWL3vPQwvoW1Jd9lpTU/GKkUV2TLafB2igqAvqlM4Ax6J4BNRgZcbpMqGyus1m4UAjQsN8QPy2uLTzoXPzGHNDS76C5rknnL/uejJ4aaifYzBkhTizt+Ggs5tyjm1CfMABZh+ZmS0aSStaaXJEWZpRqn8HX7C8bF1LwCwsMyimINK5iYxNcD1YFxf2QooXiktL7wr5EgRIUYNLrHDyxJoe/u3Np20ef/ur//qfvlFNOyzrqiMRCiC1c8veSuG8QNFLL0kKJ0ixVN/aaNvAsTdJtQX4sxWkpDyRUIx1kq/4tRSv3LVT55JNOzr75zW88CW22v/v94rHPrajDACILRi1FUoMgnXAlHi9zJExNBDxobVsEyGZSSMCsj0Cu1Gj2JW2r1kjEbuXOhM+m6L4pVEcwkwHgUSeYKhh+TPSyiFMIkOl3H5aLvm801PnSQ3LqIxqgTM5vCIs0iOmb+EqtdTpVJWTsyZGrwZ+N4bE1KNb2+yN1fJlfDtjBZ3xlFfGt81gwxFOEeawQildeXp/B+29eOqTgO1T74hc/f+9ZZ53TiVl5sW45GBcOm5Tcl3LoxILfSlRuA8+M1dp0Gk6wi2IWk8GUuWj5PisK2EGnC1K1cMYY5IsRjIfzzj//CBiBNmNB7da56+ucWKFHnChVleLnGoTg0/n8saeSX6wEQEmAtYYTstP0NKXSrh0VMeBTe7zfmX3QAanJzUKaABc7wD5dE4pNTXCreXzhWSGaTNVFfA9eA/bTol48icJJ6bwprUJBxiNBSD603Li3aB74GbkxjhNdM+IyEzUddXc+lF3ogRARzpcmNdDRGfL+5ArDlXw/uHbGdcOidCgRnOHRp3WYsaLjiZGAiXPPPe+sHXfaIdTNo1aFBxaWXQtmxdeCWNMCD0YQzzTYuZXynRYCs9/TTIwUX0PfUXqKNuGEkYXFmub1ubxWg7fv+/ZsxowZbYvY37170fvunpvNWt5Tg8Kfk1vWOcS9QkPCTCDnxWlfy9lEFqvamFOxgdCHcDFO1UspeOhfLPYiUsvGKnAEM1kw0mHSAZ720KBTBTG5ILi3RK+W0clH3h8snjfe8fnFGnJJ97DYHXF1za6ibUGDmBT4ZyLIkXkUgSVAKW4oWxyQSxZzHnXIlu4li3zh47GF42DPUv9agz+k9lZflsPUJdnaL05bcnS78HDHHbe5d77zXRmeWWYWbAg8MBJLBNtWAkraVuEZbBWemYz6RL8LN0c9Vho2Sila/mNalE8of9JlieKks1R+N3r0KDj00EOyO+68vW1k/vytSw67bW596WZvAbZBD65UJtfVGuRmGs3Az8Mkw41mcCngW1THRnpsoMoWUTDMMF3SQKUlbFNEZhWR/X8xcd9HfUWmZvb1crAIAr9EfqE9YHSTzi/2/mJDSKM9lnXnQQmARntio93iCtOBbEnAiDwvFU0DdybA9O4wDBbBXGzMnAqqBa+iz8YSAxcmPuUwc3kN/umu5du1Cwe//91vHcZRo8RHw+HSvUyErJQWh1amzWJXAs9VeDAknsEw8Yz+bLJs62Yl4OAnbPHcoNqKnaztW7hAomMZLk0GKRSxt4FDDz0U/u///jcE+73V9m/XL9ntqRUZbPYnCyrAKTKzMQw5GKbjoVHIZqhodIdBVBsckLeYsp5ZVdo0u77RIvFzgeuS1d2fjoilaPv1ea1YKYYqngseQj6uCdloA5T+Eh8BFgpYixho9GwPfDJyNmAZqYTWQNDPbl7cjxx4Ln5qSQPFaiJ0/Cz5t/VkCfmj2O++zMHcjQ4uHIHUxO9+99uzjznmWNh++x34nKZWXZp9LeGBzTk2nLiK8wYkHHk8M5nh5s3RIKLek15lgobtR98tsLJuHCK9qq4ZzhO9W7ItCXh33GHH7Jhjjh41EvW+zvzF8uzNzTn0+QgP5XaExHjmb5MygTAO2WRLWWQVcZdAjjaUekqMTtGcLJDGNgO9wkgQHrWGJN4+RAoMrsASQZijGxJSTPVF/BdL8qJ+H7KzZK1th1J9Q5w+SqiUs6TQxQgZvhlua4iFDYTSdbJ9o7zsoFhXQOErpAhIicWe8ouXD9Tg7oXZUzAC7eSTTno31qOOkcKGV6Z4YPcphVNrfLLGzFaZhNkI4Jlcig46tw8lfUdNqGO6M4nYXHqmxTvsNfHZ2nQ8AR6jy2FJ3b333ic799zzRqTe1/2L63NW96OqKe4eNrJ1OqhNKqDWiQYWOUNIK3MoQYoFaf/dGJeUYKl4JFxMVyDmY5RMXyGGheVjQx3CBXLjjQU4PLolRFIx0DCuZmObGoXGvnq6Q7Kq0j2ifaCSsvJeTc/0ufK+eqgAHZU0MsHbjBDsugtuOi1+QOtDSR2hOAMWuV+Lh5Hj4/ZkSoDuZgZPreqCK+5dfmS7e37vPfe4Aw98ZzZq1GgT9JEij+5n2Y1UAadyr1wm3UG7G4Lhbz2eVfqRK95S2l+h4BVeq1YPpoXCrGGrFAZo+6+etXAKrPd18EEHZU888dhQisGQ7fKblx4we20HbEZjjEfkJuQ1OoQ8G01VKtXymm6sPYLFLoHWuiZdUY5uZRdPZOms8NmHHquAy3JSXMM6uM0OADOlfDy21NAibu9PuBjfhByLy+sAmQAZoAiAIpU0+Z3ifuKqKlgeN5CdSBwv1y/TDGji9rHYzlzfF+dnyQbXCg8d2MhRXz7exUGvq8Fr3Z3wl9e92bZIfcN1N7ijjzo6Gzd+nDEWJ2saOGnKmgWYUy6c7lWrNpzhDxfP9J0VASFDPxQPyP6Wio/pZ/tc1bXB+i8vQFfXaHjnOw/Kfvazn62CNtslv16SPb68BlswVxYt01j+dZyJzBJRxkdySaA/LnSnOTZURFker/eNanYVAbYp0i5zClFejPRRvjEfmer7lFo7MqaacXXlnpvBhga4JnJqrOTXAOgaAMCgD4xCE0MZlpkNfRq/aYnzSP82+KBp0hhljPF+x8fUJnWcfRF5nRvRkHKgBYZwooiNZYdwJi+sATj1VyORX3zlA2eedUa2zfhxw4TLKhhthV1VOPFW2nDxTK+b4nsCJFbsseKtbJhcq85iUhk+nbRymtJ3y5mzVv0bHZFFR/zaNaoTzj777O0//en/d12bqwcPLKpd/9qWDJoTsF4WWqg1iUC013Bkqv8ei87KcXQ9Q0J/BOwm3xlzeDmdUJ6TqGWp6qFSjRaSD9ze+6HZ0NTMfLE7t4GQJMPkCsxowgMCTUmeUCg/2kvqi9xHck0OeVe6HwcDsj4cRHmL9OxKCt4ArpEWucYoTVPmoM9jza8Msg39Pn1z/vo6PLC09hiMQLvs0vefNHabsZD7QmQG1tNqMAEPRLRNVUcj8kb6bgs8qMQzsw6V/Q8fz0wQsFWy7ZEltncxUFgKa8zrAdis+JH0n7hRdMCC1BX9h9/1hDuJR67X6rDbrrtlF138vg+0u8lXT1v8wUdWdc5Z4ToontoPV8uvarCALDqOUzis+DzlJlxa1P9Ms8Ydn4zPMTnmiBVaHea6njMLh1fJhGpvYfSTiO7ye+7Lz6KY7bOlxjlwY5sUVuqf4feQgkvx5EFIVpGamtQjsxKRIJyFi7JKoWoVR7aFezRtE98tpEKSTuK3NSEbANiwycFTS6H3yntWHNvu/t51111un333zWo+sFyF+1bx4hFsp4xIVJHQzDoEXBhMQpU1qmKQsNV4xn4H84KSXpBaoNPByfckxrpSZK44gCuKM65aGOkzjXuVoA08TL0G7373u7Pf/779I2guv2bxATMXdMCG/lHskpLSszJ+HVcI/+CMI+HagQL7vRTdOCnBG/iUrp1kD9lie4KkKrzTWoRlrNoXTNfE4047MTacRFdXGfQhA0nL1pgQ0bAVGh2WJtlnZjCBkJkytTFjMKmPkdSq7iafDFErYIurw1Or6vC3t6/EpOC22k9/+t8rjjrqyGzUKB/Ro68tSdApHhjgt1IhVN2bSp3JGg7Zf1XAyPDwrBwQYkWFqKMgT8Z92z1tda0EbOkmVhCMAACGIiZDsf1vs81YOOXUU+G/fvyjRdBm++ufL8sef3MU9KJRJ6Mso2g+HGHk/bQytkjcYoDkYIzYcCfc0YrcxnNt7qffklDWIOYKEFikoFMpsw4sO5RBjjqzL41iN8mI9eFUxCp4rug/2j8jvUU9CL2ToBidixYRCNifNC3AN5BnMGtTHS6+Y1VK4be6/eAHV88988yzdtxuu0klfIoWPlmmMh7YEjNVfZhbq/oPHb9VPHMtrxk/coKV4WOVubt0U1m0sP1FrhS+N7KSVhAFaCWaWKQS3ZUAZNdddslOPeWU3a+88oqp0GY77wdLs9fXdYGT+qdhYhIyKMIMnysV9BzhpEZyCAQpLgess9KMJL3BHgpmxDBZz7Au/LxQdLSvjQXIu3LIN2WQbcFgC3ITKQEwnMDDJ2eCBbgyUgfvl5bwEWnBcHUrbofMHU6vlIop0RaTgS3JmA7rgcU2F/TV4YzbV7SNxFdc8bnJp512+tvRXRnngNsRpRg8GB7Yem4V90f9V10fLp5VtawlnpmTziSA2z5YwizzsZqiRuJvVM6G+0+RfKv7dxX9EzLneQ3e/vb9suOOP+EMGIE2fW7t1S1oQPJ+YXpLHJuMwFiwPccQQ6dZwHZaNlqJLN8I65R8IKhi+Zf3o3IBP1t7WldCLNjUNyZeoHUakyE8CWjUIMdkhH4pugcmKIf651lFqoHyHuVSUr4o1AgLyCrx1vYom3LKYSDeVXsqEgyuc15AN2QwY032+kjs4cmnnHIOwkR8frExOJXGXiUxVMFi1e9CsKV/YV5WfR0OntlLlRwuMYT5/U6tkBBPLBJ3KzKWQm0qcYfYOGGhyqk8Y99hP7fqHyr6zyr77+oaBYce8p7sd7//1SCrM7z26d8vfsfjC0dBTzHKu3cI2DF/Ft+P/mWumR3qWNu1xrS7DlPdkuimispisUWjlbpdCKkx+UAykbRSZQxsCDQdbL1mnXkUcN0t4Zx1gL4OgI11cP01KAD/zEFtPshF8n9tWSNpcraU5F1L2VohAFJG2O4Yvtc8Z3KcVRoDM1fy28t5yKgXv7i5Cz5134r92t2/P/7hD+49735PhjH6MfyZog7Rn9yTDwKjAntG1I7gOx+i/+HgWfRlCDyjd4qiFpfYLOl0tknSuqW4rUQU+7nqucH6TwPUB+tfvlP/k7bdDk484VT48Qjoy2ddtTibuzqHXq5gqe4mE6YeyuXGpWN18WU2EuVk0wpFL9T5kzhb9sVaVUsO8qbcaURiDGBxVHcrcAI8UpTE63xjDlmflgYii7j4kBkhI2MLlwKyLiOv2kshA5RSKCpLQY5hwT+nqgH5rSWeW56Qc3w4JDRz0MgzWDyQw7m3tZ9ffPXV33nluOOOhW0nTqqAIYGdogWcitfAwmgacmG4rtsaGP3z4BkfamQHO9gaVuVFykn3ibwfTVQGXdW/DDTtXwZvJ26fcRXvJq5Z8/W+dsnOOOOM3S8fAf/yYV9dnr2xtgOaXtSV6pUyTCPmMKTGVl0iMHFArz4j4rFYvsW1T/0xwoRn7PvYKoy/dzQgx6SOUaJqc7+SToj9b84g31SDHEvRcsaW79UQG3oLo2kUDx/vOyU+mPFIEIf/zhldqR7q+6KcaZEAlAHR0bNv9uVw47L8dhiBdv4FFxy4y667ZLU6EimjDgQuZrPK0swmy2jM2vtmvSd2jslJK2Ftior+Rx7PkqQJw+7lPtfCDxpx1IS7msCF8j2Jom8NaKXnBuu/ahzUKW4c1vvaY489s4suvLht/zK2++fVFyzqzv3R2SJ+ip/ZjlWMQiSGVgVR0H14CLgPkAjFC1hK8382UCYRyQKHRIR3UCDhQOPWKEwsEISy4iP94kOaMRlhCz6nucAUMmpBUvzUmooo3FROvws50eZUCJJWRD2waobYRqKq4VyTGzUW52Pclw44eGx9tvY7Dy27uN29evihh9yee7wt6+zsMgQ0FVdNXEIJeROETOFxUDxI4bnqnrIrMmpbhWeymn5gLaJWtOcyp7R6QRDJ0ufkWpCp+OdURGj1XPq+9Lnk3XaIKG2OGgUHHXRw9n+/+h+M8murffIPS/aetawG6/v18LFQJC8UynPJOmvJO6MYBnDX9ZO5BbTQeRKbM3XBZL3o1ERE4to26HKyyycIbQM8OLkCY7J70TTC7iHjzlLez4pAZGiJOZSW+Y2hMRA2NuZF+xe+i9WbKp5sdBnM3lSDf5rafn7xb37zq+YhhxySdXV1lZFAvCeRIdUiXuwRMdMtM8iWSJw8GxGOVtFhFXnGw8azgMhVrUoWH+SW0uQtICY+2Ep2X/GeqO80isbcVOqffveHmucZjB8/Hs4846zOK7/0henQZnv/T1dkr6zJfWK77iFxQo2cE4SWzaM5K4LyY8x59dA4S6ckS0iswzaiSEXfrAsPW0O9GIvlx8E8dFdRDhTpySDDQ8j9gWo0fv+GsMRVRDwWrEUAryxzE+2VitWhgomfO2eR5QUUNQdztmTw/hE4p+nLX/ri/aedelo+ZuwYyu6yQF8Fn0EtqGAQ/mMahGSf01v1UtJX1L9trURecznbOjwzme8JBQodVukMVc0A71ADLY14KJ2hNKhhERsvOOY12GP3PbMPfuAjp8EItBlvdMxctAmL95EuiGmPCqj8Fx0TxyGeoSCAnmhBzSb4G2OY8HKp+5xOrI4plpk/4oUK5Osd6GoSzUkixYUcOH8Gk4MM62T5rCPl4LoHSaRXSmBEQhh0z6wbS/4yFASCpRwLemJ+8YOrs4dgBNqll112yu577JGF1MdowcxHUxCi2r2jU6dnrKU6xYVWiJr2/+fFM+tINKKscf5XiRvyORgQDCCFa5C4h9JiAqbIgKWYWbv9m/H7a0QV33Hg/tndd7dfIugrNy45+ZYXshfXoG+21qRCdsETUEDOrhQKZWxERhZFdD7p0Ou7kulkqb/VkZKAe85BRnG6vi3338o4Iu4t4aE+8gvPGM+gWFN4nZlyiu162zgAcRsZ4hKQHpM9TIQa5+ZqzS1LDKQ4ABUJJM+kg+5GB9y9pGvBl2euOLHdfbln8t3uXe86WIEkEB4mYSX6Lx/MWKtgNDh20ug900dq5KrsfyvwLMI52QMD366MB8YJm8rkw2nDuTmVQWArOW/Vc/a39L70mvSaw3HHnZj9agT05c9ct+zgh+Z3QH+G50lRDeqApBgimW5SyhBCooStOy1+ahmvcmqdGVOM0Q5q2+bE3UJ+c5boqdS/PYBcQ05q4Bp1cIjMA4Z4WOIaDpzjI1DNSob+MSbaHnAekJp8yLqTNgKPiG4jd/D4BgefvH9J2+c0/f73v3XHHHssyUIlTmyrevDY5FoJvFpV70ieG7R/cy3q463iWUJQWrQ8rtSQpi3KNbvZ6eSsWTzNYrKUKXVHWS4vz8VJCXpN3E82tdKGeBoTvzXRm/Ej59pmm23g5JNP7fzGN7/edn3sD/1yeTZvQydZjTE6yxdY54U3JyTSH3JfmZVU0hBKjByZjyTl40R9VUyxCiOX80vWhMLhOU0ZdEzMfdWSQo598ecbG4HeF46XjecCgVkB+L9AIBBZN2cA6zCEE4fDVD8ccRoX6FdERGLFgTDSfzDPSfCIOXkjgCNKKANc0nYAFjVrcOkIhGB+59vffva4447zsfb0bt6DKhgKo2m2gNPB8MAlft20/8ZW9N98C3iGeyzRaGU8Y6t1ivGW+piQPvlNADY6VlOupZOUflLZA8rvqOzfUjt7X9pPSnXjOSC3xBzU3XbbLTvt1FNHpD72Nc/Wbl3R1wUNNBlLQXVTfE2OZQ1im01NC2JqEsLqPycESyLCRuWQT8ihNoa7wBMN/ckRYuqwkVepTiYcU8fnf9tQAHTXAJBDi4oS9sA8E4mDtlwwA63T+4lHN0nNsP5Trxc76IYa3L6wNiJ1t0459ZRDdtt1jyzP8Zwmy1ErIrCCpNLquFa7B2UY0shDFnG9mGueC49YOG3Vf3ItCp2V/oePZwZ7zY2lSo5WHEgBJE10TpOg0z4GSdeq7N9eS99nJh2NJXVf6fvRt/iOd7wjmzLlnrb15e/evuR9Nz1fm7OiB8+TSsZjLZY2/jgqISMAY1UABUD6le5BWlHbBv+4RI+cqMhVKfVp0bHxNuHQ3JMdm39PDkWjBsV6LEXLhzN5eBKpQsI3ZQn1KBOKw46JP4nQtnAf3xvOaXKwrpnDlGU1uOK+pW3X3Zo2bYo74IADs05/TpOsoww2NhqWRWIYBNb531Z4UEJ0ey25r2Ufg+CZb8PFM/pt64rvWdeCAGOVgu7vacU50+aG0X+VDy59x9BNgAxrGKOv8bbbb20bmS+/ZskBDy/MYU1fjU+u4C69YYnFVQHmAOiMIHIrX4dI4zAWTywKOAag9v8r7kuA9SiONLO6//eeDnQigbCxLSQECIQAAUKAbkDCII6wwRM7nt2YsHcmdiM2Jjwz4AADxoAxRh5m7LEBG8wyGDAIZAFCmPuywBgYbK5hzGJjBHrvSRwS6ABd7++N6qqszsrOqu7//b88pfj1/r+r+qsrsyqrKjNLS48NdClrZnMjpvvNiHjuTiY3iHiNYeytcxdBCrJN2ruI3Y1mm7TFjrw/cLLhx/5GKyrcR7U3ROSbWwp+uyGBv/5l+0dNdyy7PTv88BlqZO53KxNIgUoetH3cGsdXkWyFD7xktvEd3VJ8GCQ+i4vymUnEZmQWeGE8MSFQsRCG6HyPMz3Fl1qOZkobTMIU4twMkcDYsXvCrJmz1FVXXfU6tBm+fF2fevXdFLZo218qIaEKJUoaTmmkmCHd5Ix+oakUYTdd9SXkuQpmfvujWRfjh9vR+v1L72guCKZwXqAlOl3mxLgIym9HJMr4toBmhqboZYnKRBcMXvC8qfe2DOCNrQmcflf7THzFdy57YfacOTB69OjITKZDFQ2FnldNPIPBx1Cn+q3zGbG2C4wk3jNh5AtZiAQLL8VlNfFpn8Uwhbxz/MLuNk0bMGbMWFiy5JQDoAPh8T+qe//4YQo73XGYPVrKlUXIBpOzZLKaVfnES3aerdpmzrL6vy69Lm5CMkzPaujfCy8qL6x0ijGLzuyWsXIR2xp5eJZp9rvW8tJ7bFsTyDal0ESvlnk06kUTkdoysxsg6NrfDkp5bax4rqN7tylY/V76Qifa+owzvjBjzz3HKe/CtYzRMQbKc6UPoRtmK17iAw8/C+NDCL+Cz+iEJ5nwVvBZEpzKSgfldiSmSgvIUE78pTt0XPPHzCaF6IGO69gI596n/qD1M2J8782wVLOI4pP8VBlfb8J0dTVg8uQp6oknHmtbxL7ivt7Tn3pbvfmevu5Ua1lpcdja7BZXqOD8WPSaMW6gfWAZtakZYACS0capfO6yB9fE3m0YlDKpB07zzAwW5DzesxfHM0pza2K2E6CpXerqjyNM3Nyy91ajHXVOI+gcgOZozBLNm8ZI4qOmguc2JLu+8WjfUe2288MPP5AdcOABqqthTEQ9dVag9EJVMQmXuY1BpJGSyFjmA0lpJITv6VgFxUQB3wGX8Z0CS4jP8mGX3k6AMj4pmJtB8CW+8yYNdVhYairHd8bptZmFzW45LZ95qQiFChWEkF2cEvB9otdV16P67OPnqttuu71tZv77ZX2TV/4+WZvvYuciq9651Qxt2NeyhDsSwhnYGe3bsufHUPq94foS8l2gUnvE5MzrdDLrOK9pfYK5s1283By9cCpr82xmRsdsORNoB3smT6MyqQB2JNB8NzMXkRMjB2MoYhgad8WRYYtg19d5+XeaYSRV8Hi/gq/cu55qgw8q3HTTTdn8+SeoNC0cLrig8OhLmIKj0iz2R3HTiMwHiA8t4gPDr8FnbgITp3mRD9jlRDRS2vqmMyBnWjw7y4Q45h3Qw+Fb69yUUcKHCnxWh+DRlE2RKJg9ZxZcccVlbYt+f7es7zNPrd2Vl7YQgews5Xxcc3cxu8x9R/kgbJmxZyeoMTsB0qY9Hjfir7kXiZxzYp1ynWl9ZzAnZv2HHBERL57+gIfEZmZ1fdtDljsBRckICU1wokC0j0yOGq+Z2xe/sAHgL+95t5LUq8Ill1z8q/nz5xs3ttxTa8aPdiRNN0pHPGQR2rK/g0e0En5WA59iSEdMMfxyWZljgbIFUfGDH/nQ/FAECMShXE8bRzyaIs8lvhPxaXklfDKiOXwaZ9Zxe+81QZ1wwkkzoAPhybca967ZrC9St/bLbseXGzb4YpRh5mbuQTIZqSDRBjy5iSCrB3U5i3H5Tyf0EmmEiGTO/hnjzfNixi2OqPK7pDYVA4sTsdE1sCN22i3WD3hu1ZRB744UnliXduT+4hMWnjhnwoQJ5lieThYlOhWOKD0aYsqM3rhOaNQNeBhncd3gGMCP5V2Xz6B1PisuB/IQmQWLqx9LV1ojYCNgHNU+IQV0xIVELE6UEXzmTJyWtzQA0DIxfEKIjUYDDjzoQPXLX67qyHr5wbfSt3Y2unODeafyiOfJlpnslpYR83GWSa198R6G6Iw3yny4IcYKrPyCU0TPga7dES+WYtTZAx5V2d1ps0uVSwDNjwCyj813t7HirLbyPTK0vLYqK0aDTksfep9g9fps14UP97V9f/FdK1ZkBx9yiNJ3flHp1zWB8ppDSIBfudTHCY+DQ4QPJHzEyGrit8tnhS55WZubzBjRIDrHIzOFN5oRfDqylEHFrz4+/ckaxWuYGvikLJrsR+wxEo466mil78yFNsPXbl+735PvJLC1meZ6FpwCFXXeh7mlCtQwgGRUBqqBHkRKJScP6J6AT9HmCdlnQCJzu7NUPGbeLHFW3qagudFc3ZIjWiYvaERbM5lNPbrx9HGm4N/f74Kv3L2u7XXxT6+//pNZs2apUaNG2fW51MdZBc0yZnaNioOTMJl5m7BV5EBo3nuNTl4xPssGwWf+TytnkNwlMdZ9GABW2CNU6gyPKuGzKbPWsZWEz0Rjz9hawPdEFQGfxOl/4/YcB8cdfzwsXfrdV6DNcMoPe9V/bmjAx01jTiiVz7jKtcdi2sffCO3tw87UVqnDCeLOP5Q9381ncuq4D2GVr7uOMy7GuSth6IlCobACrukSaG6F/EI1vH+5kBrJHc/5RplRXNmWKXhjcwPm/qw/0Nj1w/eWfu8/5s6dN2TvCRPsFS+0jy3NEmkaigIVIKIIyzdrqVqmfRbkA6oeKeFzuZf+DvFZSFOxDh+Y8pPVOxcBaMF4GuYYTxSNmUjrRG0++gniDDWiQKyQaOzlTWemUB0wHcX3q77vvp9Ri08+eRp0IKx8Xd2zdkuSX/yA17WaPiXO93Tm+hJ1fXHcMLuGdSaYplBlq2QsMN/dpwbtxVWm5ffQ+2XhUhdRTJb2yla9471F346o71/W2eENEsa7h66PsTFuwoDKoH9HAg/3dUaPeslppx782c99hhAZErT+HnMllQl+skI8xokXv1fhZy3g09AGn4nByV5I+KgcT0RizjylM69AwbyzN8kogOPR93jhpYGDGuBHnKZxzSevXHQQKjC0+Nbd3QWTJu6nHn/80bZF7O/e33vmc+tgx8YddnJE7S5nUKBNjzIArbmlz4sTSrT6g14rzfPCNxa1gUXi1htj5P4oj5AQgey+ummapsHBxSbR9LBTQbYZ8vukjEIJ2TOya2K9qffhAMALGxtwwYO9betR//rXT2Wf/exnVXe3NoYQ+pjWHajoTPdoMFDrJzI7evSQ1cN3efhLE3GSovbQMT7jYRB8xj1lV6wHqBgSm1FpuiSCL82creBLdqC8whyf5kGxfPxhw/eAww4/XF13/Y+3Qpvhq7eu73ltYxdstwe5xkSxy9yYqMXusQmokeh3a8C//E2nc+XVPrUb5HxexzOrqzzo9Abf+Kbm1SPmfg4ffxdn/0bpw3rz3J5AtjHJd7NN1qpw05sC7EhT+P2WLvjyst7Y9FEr/NuNN2TTDz1cDR0yjDkRrNvHwOiD6htItMDpKIaPz6j+goqk4/RcJ7TOZ+T4iYaQuEEAChmM1IO7CSXr15JzPI7PzsYoPsXhZaFr5CA+lM8WpTax+EbRX+XGFaefdubwTlxBs/i6PvXs+hS264ysokjOtMMzs7nVXSacYp6wihh40wPOmHY54bvaResmW2fJ6wUxZzQzPMnNeRwpjpmQofX9ywMbwGx+aQcK2igkHYCBhoKXNqaw4Ib218Xfvuyy35xy6qlq6DDtVJ65OHL2uFgXtnyDkNjK3+F0ivh8CRfD53nQ7wIfODwvQyIZBPC9vgvjG9Ga8kewwILpYek9OjLZBhOd40kNycVi+kEFAJ4uhC8wfEmsV6yNffx8zE0SGD9+TzjrrLM7cgXNA2vS2175KIWsKwHV0E4CmgBjMki0Ihj68EAnda7JzQ9zMmQPlfLmpf5EyEXr2PRO3DZrYLrGLjytGsYwNadiJTmeshtuZscYALZpNU6taKY117TCygD8aZOCR95WHbm/+Mwzzzxm7NhxZed5roz0r0T4qjzJuKSMhvK0kqskelYvzM4qVhQiXjuTUTYguLK0yWcO3x0/scKWfPFSRI4uBWkk4owofUKSQSgPqWwh7FD5w/i5WmWSwIEHHqhWrrw7lLB2uOqh3r98uj99rW97CqA9X45WoPRfS7DOu6TVa3YWyZahnTWVI1B/QPR1adBemOzIElVbc4G5r6lcqHViU9KL3u3aXt+FpdfKW7VTeYD3djRgdV+65aL7+9u+v/i++1Zlk/ffX2nvp6b8gkdO7yclfEUiaCJJywujySlA6V2KT3eqW6BRZpkW5DOv/IPjM7NGLon4nOMDgRrKcynDjYiSRpgwYrkyUUsoekRlM3BxLeCrCD4E8EkjaR/JR888Gq699kcfQJvh3F/0HfL8uwl8MqwBapSCRJ8d59ZFha5tMZmYOMeorGzFvc2m/Mii3qDITAtzEdkeZbktEucZE5kZQ5EPtlfO0Pnm1wBs36ng39d1wd8uXzei3Xa57ic/2TxjxpGqp6ebMRaVFLiYSQgvYyqrdAbmc4U3O5MEIT4I4tvvEg9AK/jSJEZfD+VR4BROlfCLKCrwgtGC8IAEFBhMSmICS+jdt0MK44kjEg5NJzyP4kv1xQ40s8Je4/dW8+cvGPutb130BLQZ/uLGfvW7TQk0tYjtjnMYzbpjHXsPszeSm7+GFlkfuO5S/jmx1a7LXdbnzYS63TiQUqYhuM67CF5Bp4+cmvm58hvrUzj9pvbti7/97Ut+M3fe3D32Gj++TOu0TpQevAkyi9AnLx5JV6J1klbkg1geQpwkkO4mPivWyCHOy3/y7f9QBSXFcArEle1JHNWuMVMHwffFvTI+bQRp5IAwfv7xFSMK/AJXr12nTJmiPn/KqfOgA2H+Zf2qf3NX7ufSMK7x+VzYHGF5MVBjC8JshGGL62uygPUYaQ/yl5pH4kBRnD/7M0l+T5MagE1KwfI3Gve12w7nnPMPt59y6pJjJk+erIzSB9ZVGKCo2i/t5wyrSo46URpzXYobZba9vFkRcRCf0xGlIWwT3KsgfOD2awIGEkE+oyrHg+MzooZFHYtRA38W5wHwOHpGSd3LYDrqgzoSV8J3h5ZlbTH3PBBHcUR8EudhQAlfO3ibPv0w9eBD7fv70uHnzyfPb9recI5y3D3J5B5ivFS9uCOqKH+WH0fJzvcKUjBEkq+HcRBwTu/RIsraMedpsHT6i3Xkl+OhmYSCj7IGPLphCHxn9fol7bbBF8784l8ccvA0pR09YL18X+UhWgz0MVA6ZX3sQh1ar4Nflw8C6TqG7znfo5WJhZDMLGHEsGJxsdmbvq8GEYf4dXix3Dw93T0w7ZBD4foOnC9f8PO1M59b04AtuTta6qyBLgEgsGGDXke4YgJNV/iNMDHETxi5gK3YuSUwDts3y/sYEnhtWwJfvm9tR/xuHXDgFKUdPMhB0hOoE9cKne5u/MHEtYqPjpBLmDhicAmWWzENxvkeFRlZQd0uJS4aufM9fqYXwucNIuGz0ZjoLJfXLMQhHWQwbtw4dfzxc4ZdeOH5D0CbYck/r1N9W4fAgJ5dc2GCGO6jNVFpjYzfUXHE3MxYbFMV4jZWsHASj3XCX0xE9SRv80A7CtC3ZjTTJvQNKDjhrvb9Uf/LP//TH2ceMxNGjhpJnBcI5cDgzZxs8FJMr957j2AizZI/rc8LdJZnfIDl9OoQ4CWIxQXwI3zWovM9QhyeCCZ9pxjM4sT7TmtBZwUuYgQaIYrPfnP80oAQqkOBoUlOu5nRV7aeeuqSxdCBsOLFbPXr7yf5/cv5zKx2FV3p7H9RGcSu7/K6mbuOaZmL02LSn6UrbovDCnNtKrI3dSGE75mlRlOlsHZ7Fzz+fmNtJ+q8aPHJk/bee4LS5qN+h3FJjNpT8z5lTAV0jcufu8Zos+SxfaA6+HXGwNb5jBlN1CgDP45S0qfVATurgS9t37cYJHz3XAUcEkg4CoYPHwb6rqF77mn/PqmLl/XOfeIPyVtvb9L+sY2/r2L2sI4FcO2fO/PDM2WyMWWDGbStDbInnhdzcUEgdGgvTV0EU8F7uxJ45sMU/u6x3s+0W9/77rs305tbPT1DiHRky+X1MZMYSqFm0ys6joW0pVoJTIrx8sA9GsYHoiRZM48afCY432PK5J5mCnf6ZRHdKMnjeYHoaC/hE/GBj3oePrSGrzqIT85uhw8bCiecsFBdc82P3oM2w9d+1r/fs2+nsFFvflF/uvkMjfVAE0RjvKCd6uGl5Kbb9J3JgpIHt60lhgWFzlfhc7t42biV0Vcqv7JFwV8/1P66+Oqrf7h+3rwFuZOAfIjwzt2sFOARPdvwohtgJaOHrIbzPXYJmi+nlmmolAcE8DHIzvGifMbr4NFpHT7zjCbKhgMu39IoYoFrdWtM/OCij7T+4A0Rwgjh0fRsOi8tzGrgOwbQPJXCsGFD4aSTThp33nnn3g1thr+6tk+99m5iVr755hfqVxd/i2to7J1OdJbFktvzYozxHDJif7qjGs3oqIppzpidJKBvi1JNWLM9gac/TO9pt366jRYtWrzXsGFDbF0w0Jk3QGuucsJkkXE6lWa9Kny69KDpOsEHzIZewmgTn4nW3GWOYqZXzMe0w6H+mqU4vs3OxSfEx/QoNlCm4/gUhx8hcHwkfAk/i3gxpHlzfLzcPIFJk6aoE09cdAZ0IDz6B3X/+m0pNLVBglYWyRnXfPImyq8lRVXLQkw0szM6ZmNnrXg1akbb2+5G46DgHW8ZpY9maq6GenajWvfdp945s926LVp08hmTJk1STiOtpPYYoCEvDdZBMLQH4jFFoiGiPVcfH38TOqWPPBy7y19H06s0T3A+aI3PmK41Qy8VRmzhGnE8D7EVeM12A74aRBxleIpfmJlpPYbZs2erO+5cJk0FLYXLf9F/yvIXu3+/rTnUWCDmml9W+8u52iHXqJPbJPC6VvPNnP3m62S3qZgRxRI0gzRzLzWrwEFDb3Ct3tCA//No7z7t1mv58uXZ8cfPtkof3DMrBr9dxZnVMQlJp9jgHjQdVBVxEg1Jk0KMdoUTXRG/s3xGHAuwQOV0YYngr7WoaEA1Y4gLVn4FjMOW1gQcn+bNzL5Q8Z07RHN4dN3BnNm7tRDFJ1ez2tmpvLtO8K0WT3dXNyyYv0DdeOMNkr/VlsI5t/ZPvfc/9Q62PpIikpATiXFkxutm6QhvXeM6cRrLXxSbu+Q1e9V2OMDZMgF4fgPAf7u/LzZ61go33XRjNn/evNypvC2k/YvOGTlt0bNrtHBj/cv7OIsY45doSLg4QeIDjwfohyUKmT9SPtjNfEbWyGR0K42EwsjoFZq8L45a/FkIXwWOn6TRkweepzQ5MnxvXUL9I9t0ohWYhG/Wr2PGjIFjjpmVXHbpJb+GNsOXr12nXlmvYFuurMUvCWjmG9uJdkyANzvgpW3Or6W1fnKbRwVRm69GDC8sngyG3hjboTJYs60Bi1a2b198+eWXPXfMMTNh9JhRTIzE9iaUywfM0gBKnnkbllWB9zHi0z7mtMrx6+TF8Wn56/AZDJrPyj67oukFIvbKKYilnvM90jgxvqd5eHkLopTnfI/is82FEH6g2H4dKD6vd1EmfWuFPl+eO2/esdCBcPcrXY+++0kKu3L+xDU5WkehkogZkXFuLcpYPHcmiCW3MyZtsaQzLL1pAOCh9dmbnajD3LnzjtY+0JIEr7IpyuaCKFqS7yLtsQ0kxWkw0r/RDieiNe1jepLAyzIo/AgPDILPAiqavBAUuOpAnBZWEhdi+DQPih9xHlCJz8tJEzN8+kg6toq2kQl6F3vqwVPVL1bcUXe6CIZL7+o98cHXuza8v62RX72iPVUWDvyKGx/0LFpch2oKi3c+5fc+0TWw3XHHMusZ3Vg1GROaDwcSeH5DAn//WO/kdst/110rsoMOOkgNHTqscNLvAjlSw988lPyJScTuEpN0kowqbNR6E0wp80Afc3G50/it8FlRHnKOzGc7qS34WoUnUoLYSgHYuy4a3+PrD5qQpsNHPG8Jn2BK+KVBgNMBx88i+MaKaeyYMXDcscfCT6778WZoM/zvG/v2fK63AR9qn1nU9Q0/G84jOAGrgNZXsb4y7nQNw29pZvl58Vmr2hepb731luzYY49TermR4MYUbS9XdMH1bCkdp6EQY0C5CUQ/2BgnQdWoOhd8PFpUrdNpCb8unxX4Kr8o20WyWgkTV626RtORyD8XPqYN5cexImNPHfx81dlswubNm/OrWzsRHj93fHbU3gMwRO/97EwgazYh26Vd1Fo9a+0FX1+H6gZza83UbNrJW98hlYHKL33Tiez1jk09U+6CbU2A17akMHtZ+/c0ffOiCx656KKLT0xSfUkc0aPmTFPqE/tASucFZBghZDH8QNpYH8fyEPE9QhBgQgNR/eyldFZNiH4k0UESVUJSjJA2mi7wm2rgiC5f7CdrA582lvQeV4AvjbAc376mFKRJA/bYYwT89rcvVPRavbD6T11Pv/WR1se27mczFLMHyLERrp+psQPVbtMBr66x6RNzhWrfjgb86v1GR+4vPuvsL52gdajRMYInanqBUCqdeb3y1nWdo4OAL0ruVfQsHNeJ73GfYDxNjA86y2dEtLYFCzWIWYAJh+w80E0IwalZsMBV+HSYCsn+Uu1LOwkt4NPnIMl/gXdMSJMUpk2bpu6+u31/X99c3jf72d7Gtm3aHW7Oi9rZgfXxZcXmvDzoLM8SibGeImV016Oa9alKdsH2BOC5jZ25v/i+Vfdl2seZyU4wgCitIyUUusyT1or4V6AvVUd6pfTMTDi9IJTfo+86+FI5MVAGlt4LraGhhC8ohEhXPNKM6aeqgBLj0pYO+StG7NCCv84zqfwUswrfv4HBP3dmx1Sl8tv0qgmNRprrYy+98jttX0HzP//vuqGP/aErv640v0zd+vTKZ2Xr8N44y0MLKn08Rbxu5P6sUftLK4Lq2yEa8NQHQ+Erq/rbvqfp2mv+9YN58+cYPeq8KUJthAHtnSVGQmmLXufCbKZLV51K+CFGJToIEn6ehPquDvRxJT4EJh5KQ6E6cF4Q8og737MZVU6+VSMgHVlpOvZcKpyK4FOcus73vPci3yHUDsJIzO+d8r6jW1sFw4YNhy+e9aVpl1568VPQZvjCdf3qd/1ahdNe+uaubKUiNRYTLzQ3ZXLuZW259M2Pr2xJ4fQ713bEvnjJkjPG6rpSN71ykCQxKY4Gaaaqgw8VMyghHN8NaUUeUPM9ih/gs6pQg8+I8z3UGGLrwpDcXiXEi69JcdJszQNqiNl0pWUIGcFKRSE/JA0z7z2Cj+XwfGqzNZq31iHaN7yZVQb6+pMFCxceDx0I97/ZePjtLXaHI1+IFlfRFC6CUHwGYnihRWnzSr4u3pbC/b3q0XbL8/Vz/3H53HnzJu3zqU8psa9d+0inEnS2wq/Uv5VEQyHne5lQOo5P0glZF55X6uKzcoXKuJv5DG3iwiODh0v7iW/rBxgkWmEpUAaKJAvix+JIPVE89vLhBuuUuAKDkhdH8a3oh7rPaQpTpx6ilt1xW2WtqsJl9/QvenxN48NP9Dic3/iAMzP1kU18fpFZGNUvP84yePLddMelj/Wf2G555s9f8MX9J0/J9ah96cAG3sZeHwiOIFw6fMjjyPMYPgTwg5ML7fcQPi0bi6vixd3IZ8xDiE1UsiYKFYDHUQxB1PVEDG4RJQ2P/B1BlKHPOTbH5wRG86H1pcQo4sfyFuDt9tPo0aPhiMNnwJVXfuclaDP8r5vfHfPahgZs07cl5iK2XiUVTvIKq7NCrMbm+AQA/t/WBL56b39Pu+XQvr4PnT49v14HfZmYIDjO87SiaGANV3J+KKWVHPMp8j2CL9FpbfxW+YBbWu0ePiM+uyLMiKGk6BE4/inpl4YKxkIQXxj1HE6b+HT8KI0l5E5escNZdkFFGBOdqgT2m7ifWrz45OnQgTDrn9apt7emsENbFDWMFVbuiyCfpZEfjH/sfIc7GYCdqglvb0/h7jXdv2g3//PPP2/lSSctHrvPPp8yJtJekDa6PGLylVpKSxZML89AcYIHWQTNo2h+MYYWTBY9hhLw8yTSDM8xQnlzvpH4jBlR2PQhmysfx3tQO7F9zNZG3lKCOkYfLD7FCXx3r7nWFurE8aloVYWfBfC9yuadnDZSOOigqerFFztzvrzydfXC+u36kkYFKjd7RDNGI24ZhjZidjPJoH97Cg+uTV5d+mTfWe3m/Td/87enfe5zE1WKzOR0qwAAEo5JREFUV7w4+tb/oTYXHTBpewjG9CV1RkuotFm9yYJeDwuMuQiTeH3cTqiD304eVbJ5OCStZwTCqBELrczMreAHRKXgd47F8SmVtIovMS4duX18fTwzceIkdf/9q9pm5m+s6D/qmXd64IMdaX7rau50AH1+oe6HnqqTDDbuSOA37w6Br9/ff2i7+T7zzNPZPvtMUNpQpNzOobYL9QE3L20nZIFy4O9OMVsIn5dhsHkgXj1MwWeXVGCKy0YN6fjH1S8yy/HZKohfwZu18CPl1w8dJnFOv1vwzRe9nh0+fDgcMeNItXTp5W2fL//Vjb3q1fdS+FhvrumZOa8G3txolEa2qRRe3ZzA/1jxTmhUrR2uveaaD7Tjwe7unuJeKBfo98D1pVErJr7X0KyBLwWBhvLvkiOCqj4OlV+iUWY1xdOK9alThzifyRedU3E07yhiiF7aISSijui8LlA4Dz8L4NM8OH5FA7uoVvApbEXjivj6D1WWIyKYzRs3o9I0gTGjx8CS086YBh0IJ13dq179oAHNRgNUqu+UsioCOttGBq9vSuDxvvTedvP5xvnnrVq0aNFY7UXUOc4rDbS8j4UrcLGNS873OA0F8L3JNSvTA8dwzykNVAwyXnRNfAg5oZT4jNcB+SyAH+EzJloLIlGemI8spAPlmjE8r0cjlYMAfjZ4/OAMzpULQqM7F48lEZK3k5R3WZ2w0eiCSftNUk8//avo0Fc3PPKWevr3GzXj6pFCi9gD+biy5pMEHu1tvHjFw/2nt5vH2V86+1Rtc53f4ywlcEzCtbAoJ0qqj7HZT2JE0icZH5yFO5RcQQJql6U+juFnLeCz8pfEZYnPoGU+k9fIXvnIiClO6zhChhzzSeIwERWi+OSlEr4K4LPnIj7NG0UXclwj5s1G15L4VKf8BT6e6XZ1dcPMmUd35Hz5m3f3zn5sjXrr/R0KsnQAsjSDjQMp/Kov3XHeqr4j2sVfuXJFdthh01VDX/FSqS0lHd0Jxvp5wKoHaMhLQ36H6BQiGHRGrwpB/NhRI+OFweAPgs+Y0QSKFMzayA2W7G36vErM576k+cDiflP8kB8jqWwsIS+ThC/GCeK7JIpR8YbTI8/Dm5F8mNxSKm3AscceBz/80Q/6oc3wtTvW7ff8uhS2qxR2pAm8uDGFry5r/7z4+ut+snXm0cdYj54REdQNelzZJtQ+1O6Yz4aYhC3F0CFBFF/5zyX6Lb8o97Gqi69/SHOjROyd5bOau9bC2yWfSbS2nPskESRUSYqP8VwckUTs0PBH05P3PMfgFoMPOF7HJTXKTzgbsTz/y/6Riyt1loK+PmX27DkTzjv/6yuhzXDadf2qd1sP9O/qgofWNJa1i3fppZc8NWfOvGHjxu1l1bYpA3Omk7qHP6SOBigeO5Ly8G3/SvswKoBfKhDz9yXhBxm9aqaK4YferRFq8hlxLEALhi/QKUeYZfR/XISsVTAqevKGlPCJYkYlPi9XFb6dPdyz+Gvie/m6iI2Jrrja6iiC71o5g+ZAE1avXp0tXLiwhQaVw4/++779Q3u6x371p2+2PRs/9/yz2VFHHlWsirFtpb50dRwgDIU0JrUR+gxnzmpcfAA/f4/O4FngWlI2UEONPkZ8qItv41rC55ECDbXAZ4yRQ5wvULMrRys0J70n1ZanE8St2vhSHfiOKo72VZ1AXLDw5yK+BcKyRBlZ80UTtm79GH7zzDPZ4sWL22bmToRnfv1UdsQRR6runh5/ORdkZHxGB7qqPka8OoyMbR0arJX9HrgMDmr0sRiZdQifVkzCHxyfsWEEpBU2i+c2vJLogM/YkUMQn1ZGwpekBhRfqvCzgDhC68aJKnBnVFDs4vnxNongO8cAaPI4VDsjgOs64O+r3XDrLTdnk/c/QHV3m3ua/EDtukl9TUXY7CItffiND9JAHcKnAzzHJ7TnYQq7yejEUKTfEB/4Iq33jitbFX7n+YydI1dMAvl7vLRSOmk7nRaIlSPmxziIL6WR8KmedqhcAXyv3XhH4lqNYLrf7BrTUvsT/8ckLletTBSM3XOMmjd//h7/eM4/3A7/RUHbTh8/ezaMHjXa2laT3dQSHXAaIoxA+9jjAesUgPY5l2Sj+CA8B4ZP/UwLNr0iHdUQhGj9g7RYRaed4jOTpgXneyGxMlCQYDoS+efCz38OAl9MW2NNFPot4bM4c2F5E7Zv2wEvvfxSduys4/5LROxXXn45m3KAno27Cwm2JN7G2sjuawSWE6VnLeOHmAci+Oz9lkTfwHslDPJQxJcaguU9CD4QnO9BwCkYryB55M36gughSiMhkUbCl5zvsfTBcoQaIWRRRcW4WPmxjYSy533FesErCsGnM1D+U4FWthgypAeOOPwwteyO22O9vlvCvfeuzA6aOtUyMSVKLDcZfGkjlgxUmPhc2/kepmV9KLY/xazCp6GChjw+CAXJuV+EpgfLZ0H6Kz7kMtoYvaBoUlObq9TRNRjWe68OfqjyoWGMj4TS+3SkZ14qKL4odvN8Y52DM4/+IxGUUeTs6emGk0/+vLr6mqvbvn+5brjt57dmCxcstMYQlKFCbSnEB1V10fUSoY8gvgfI8uFqloPF53WgNCSd2dp607u4KnmHp2OM3SE+MzNyabmjahoQxDRxIHJdql0fRbWD6uCTiFL5BQV8OgC4jQh8zrAcU9PyM2cI9tbCApPcz+Rug6D1xnLQQUNwZOAepDBijxFwyudPGXfhhd94AHZzuOqq770+f8F8GDpsGHNLE2t/arfLNaYkm2QahFm7hK8q8EMKGHXwaR6URqvwaT7cAQGPD9EoPqhyUBjRmnRB371Zio2+IYRYOo+DauDHRs9YZUPpqt6J4PNBgX5KcVV5VJVLaifzW28yfXrfT6v58xcsht0cZs+efcD48XtZ9154xUtVf/E0obpJ71Uxu4TPMavotGowkfB5/1e9VxUt4ddxLc3BwnHMHa797hnkx8QHJYgNVHSQMNDCQ4oLMUYzIF7hIyF/8Xlk8KCaXvkfik+u4OTXwNprVU0c7ljThlcCvv5L78+j+NzYoAlpksCMGTPUzTffVCXDDTqsWrUymzr1YHt/MQbsD9YH3Imep93FLln3nBOGrgTC9HXwBRqDEI3S/o4tBTg+TRrDp/kEyugwWB09muBxrfNZ4j+rU+DQ1nrVyMufZzXwuVijOoCvauBjOs5UgbxdHC0/BJz70cGK4ofjtH7zyBEjYeHCE+DaH1+zEToc7rzzjmzWrGOVdmUr9rF41ILtQwmWSizcD7gwa0fxHSjDx+wlfChPBjSODtB50hA+HbhaxQ/Qifi8c3zGfKVIsnyVqB0RmyULp2hcFT777V4NiS4t4NP68uIOyvke7STuD1vCCMfpP9oLp9bHnjNn7ugLL7rgIehQ+MEP/mXNzJkz8zuqjBdMYZApNRlxpBfc5xA2L726RoQLju3hC23lApOCvBDoABEjFhcKEg9wjACfSXEt8VlJRbMi5CODXXzzGQh/Esm35RDEx+e7AZ9jlvAloqjCR3EqUkgeJdbL4pEZfcvWLfDii7/L5syZO5gWKIWXX34pmzJlihrSM6Ts0YJKEl5BBeaN9YuLY/guTsCXHtfG16HZJr7Uf/wFSqd2x1zEajWoeB8IdDp4n1152al4EBAVcI0gJfPWDwxfTjw4/Gww+KQjRXwVwfcKV3xXEj7TWeZiuqfPnOUqnPrO4RUrltccXcLhyScfzyZOnJi77EH8aB1CRzl8IKTE7TU5ez+T8HmQZq9QXEY+lFkryi/ih0YMhlGqV8z9UCwE+KBULpkPWmNkus1O20ua9f0XY6ARP7+dwqflF4ZLEZ9SZXQaIDjk+MkBseMn74iJNyItkJB37g0TcjF49uy5aumVVw7a39ctt/wsO+qoo9Xw4XsQcZrXSyBykbBCQYrj+PyIkB8BDRYfIuWXDC7qBspIgUHAo6G6QeoDK+XV4DPB+okctHuFCVz3EWoLHKno7ELVJN0oif9F8OmsVYlP8FzCiLjr8BUxXWMjeVaFT+M4ODGCL43kWAcimpXcA5Py2DbQZhb6/uVtn2yHPUboDarWwuWXX/7cueecOzNtmDWxaQLmPscrKxmUsHxe+e07rs0kaYIqcBB8PnDT+tM+8NoE8TgNURqui88Dxbe/S/hIE8LEwyDkEOMzLqXW4zPZjLFUSIwmlVExDZgszGi0oryyJSYnw062O/D1f0kcn77nXYMi5BEcpASfTzmWKjOyy1PCxx9aH9skePU/XsumHzq9laEf/vjmG9l+EycV5FPCp+WkQz+34mqFEVrED+bBZqsSnSqSjOPT17MO4eMziZFDs33n+SzgfE8S9/A5j8NneD1mkAKFwkgtKY3AreCrFvDp+3jlaA18b2Zh0pZI6RSfGqlgkI46KD49vsHMjKLD/pMnq9uX1ff39cgjD2ef/tS+vrwWOfry61B1vSctK2lLET8L4Ov3oEa/0UFPhY+ORPysBfzYsRinIXpNbKxLOs9nRNea5eOJDDhjBPLlKmScl9wzJq5VOscL4JTwqU5tVgOfYpDZU6wf6u/SdqJHIxxf8ptchS+M3vQIxsOwtypa7ashQ4bAvLnz1NKlV1Sul//txhuzI488UnV3dcuKRbz9pV3m4HETlp+2EcUQ2kA6ihKPnAKB4wN5UcRvxfme1I9CXYLlqlv+zvBZUh7NcITDJHyGImnpHTQlu0vb+S6e1cDRBhElaznfo0AhfKjA5/VFcQZHYl4HwfrKaX5x0ZHMpLwNSjM4xeLvVPkQMw80rY4fvxcsPvnkaRdceF5QH/v73//+n+bOmwujRo409I3+t3kbif3Myu8xLY2nbSQYNjh85jKn1Dccn++tSPhZNb5XB9af0u9g+f0+8J1bVOHvHj6L+LVuNfBOlrCEEVj8zRmXdwBPHxrCIuk5EUdDK/g2XWkAqju4SLNUqPzmr1bhPPCAg9TixZ8X9bG/dfHFTyxcuHDivvt+BhWoBXxeB6m8jJAcIfJZsQ6+NJizAU0aoKV+UFVpCE1S5vSKpSL4gfYpBQk/xged4zNyGyMreFVe1PjZE0FYp4ZEJZ5HiE88MYwzlISvauAz6ijhs5di+GZ6C+DTOCo6MaIp1Z2a47F2DuD39PTAoYdOVw88+ECJ9E888cR5kydPVg19C4XLk5ZZ0kojs6JUPq8PSDm9cjFbZBFf6vtAH3shhg+t4YuEF8IPDCRBfPwthA7yWVnXulK3k081FTOalzyr0ZD0BWF0r8SvM8Ny/JrJg9KG1EZsUytWLN4HJUypnLjhUcRpfexDp02DG2746XZ8dufyOzKtQDJ06FDmv61OHSRpSCx0WRz2xNuAqV4lIUuN1ioNDTaE8Cm2NCHUGCN2A5+prElscjEDCZe7L/XSscSeppIKu9txfWJ/lPCJ2hvNg2tC0VnS4bOzZ/ebqmiiyzLG1PwMUjpHjuG7ilEvkrTegaUBt1P2ykLzQ1vqtBhglMqjd+3aCe+883Z28y23rB41ctSnz/7SWZMm7L2PShN95yq0iG+NPix+0T7si0cDNfHRnW1dOioN6pgHk05c2QZq4gtHVFWhJT6gLp0JQIf5zJ4jSzOfkIMjmlAN6ewjHZYzQuU8Omh8jGNMxKvz58L3flNohl+KEwYBRqfuIb7jlVUzcwYDA7tgy+YtkDa6YOjQIaC9fRTaW3TGrMJHQmJKC944JClM1MDnz0q0EqKjCkkhY+UaFD7U54OW8XcPn+nrvtiMRDIJSZLBkNV8HhKZqjKinRjKA+Ol89qqUCX/8nIMJmSDwBcpJhg0444YMSJPm6RJi/idKn8s7WDwpbhQWtUmvjj6tBBibSQxc/v4hpHFQYh72ncRNTPB94SjJ3dVKx9VBSZFUdYboTAdycvlQcVxWmaOTd73qid1IpuJXPtAxAk7I4I8ez7YhPARQx/+p4GBA9PYdrT4uEoxPreo6Ch1I5XGeBvJ+PHy2+dYCLGNIn3g9a8QkBZcP+G7iYWTylUXX9ghR1dQHj5tm2Ah5f6q5IPB81lDJpBAg7uG4kAChDhCM0z+qvc7In5E8SONUCp/qFwS4wjiXEmJg6YjSiTcgUEeHZpd6FqethFfQ2MaesbK8SlxUHxaBxUoP4RNVt2ehoSvv5LBgJNRCV9fYsD7LTQTkj4IkZ+qi1+DhqiOAC0XzaMWc/O8OGb7fKbvxwy7KZUqUSqcxI0s81IZpEYNzBClqzICI5c0C4vlZ4wgDShi2WjbIn6M+MhoK+Lr+JCGLJ8VQyGLtK8g8ZTwq4zf6EYo1BzYpLNlWgCBeWq1v7Rm5P2shD6OlZ+9x4UT6ncjGKoYOTLw12ojzCPOB/8fOFqoMFYEQnQAAAAASUVORK5CYII=') center/contain no-repeat;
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
.hero h1{
  font-size:30px;font-weight:700;margin:0 0 8px;letter-spacing:-0.5px;
  background:linear-gradient(135deg,#fff,#c7d2fe);
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
}
.hero .lead{color:var(--dim);font-size:14px}
.hero .meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.badge{
  display:inline-flex;align-items:center;gap:6px;
  background:rgba(255,255,255,0.06);
  border:1px solid rgba(255,255,255,0.08);
  border-radius:8px;padding:5px 11px;font-size:12px;color:#cbd5e1;
}
.badge svg{width:14px;height:14px;opacity:0.7}
.banner{
  display:flex;gap:14px;align-items:flex-start;
  margin:18px 0 22px;padding:14px 18px;
  border-radius:12px;
  background:linear-gradient(135deg,rgba(245,158,11,0.15),rgba(239,68,68,0.1));
  border:1px solid rgba(245,158,11,0.3);
  position:relative;overflow:hidden;
}
.banner::before{
  content:"";position:absolute;left:0;top:0;bottom:0;width:4px;
  background:linear-gradient(180deg,var(--warn),var(--danger));
}
.banner .ico{
  width:32px;height:32px;flex-shrink:0;
  display:flex;align-items:center;justify-content:center;
  background:rgba(245,158,11,0.18);border-radius:8px;color:var(--warn);
}
.banner .ico svg{width:18px;height:18px}
.banner .txt{flex:1;color:#fde68a;font-size:13.5px;line-height:1.55}
.banner .txt b{color:#fef3c7;font-weight:600}
.banner .close{
  background:transparent;border:0;color:#fde68a;cursor:pointer;
  font-size:18px;padding:0 4px;line-height:1;flex-shrink:0;opacity:0.7;
}
.banner .close:hover{opacity:1}
.banner.hide{display:none}
.cards{
  display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
  gap:14px;margin-bottom:6px;
}
.card{
  background:var(--card);border:1px solid var(--bd);border-radius:14px;
  padding:18px 20px;display:flex;align-items:center;gap:14px;
  transition:transform .2s ease,border-color .2s ease,box-shadow .2s ease;
  backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);
  position:relative;overflow:hidden;
}
.card:hover{
  transform:translateY(-3px);
  border-color:rgba(99,102,241,0.35);
  box-shadow:0 8px 24px rgba(0,0,0,0.3);
}
.card .ico{
  width:46px;height:46px;border-radius:11px;flex-shrink:0;
  display:flex;align-items:center;justify-content:center;
  background:linear-gradient(135deg,var(--c1,#6366f1),var(--c2,#818cf8));
  box-shadow:0 4px 14px var(--c1,#6366f1)44;
}
.card .ico svg{width:22px;height:22px;color:#fff}
.card .body{flex:1;min-width:0}
.card .v{font-size:30px;font-weight:700;line-height:1.05;letter-spacing:-0.5px;
  font-variant-numeric:tabular-nums;color:var(--c1,#e8ecf3)}
.card .v small{font-size:13px;font-weight:500;color:var(--dim);margin-left:3px;letter-spacing:0}
.card .l{font-size:12px;color:var(--dim);margin-top:3px}
h2{
  font-size:18px;font-weight:600;margin:30px 0 14px;
  display:flex;align-items:center;gap:10px;
}
h2::before{
  content:"";display:block;width:4px;height:18px;
  background:linear-gradient(180deg,var(--acc),var(--purple));border-radius:2px;
}
.sub{color:var(--dim);font-size:13px;margin:0 0 10px}
.tbl{
  background:var(--card);border:1px solid var(--bd);border-radius:14px;
  overflow:hidden;backdrop-filter:blur(8px);
}
table{width:100%;border-collapse:collapse}
th,td{padding:11px 14px;text-align:left;vertical-align:middle;
  border-bottom:1px solid rgba(255,255,255,0.04)}
th{
  background:rgba(255,255,255,0.03);
  font-size:11.5px;color:var(--dim);
  font-weight:600;text-transform:uppercase;letter-spacing:.4px;
  position:sticky;top:0;backdrop-filter:blur(6px);
}
tbody tr{transition:background .15s ease}
tbody tr:hover td{background:rgba(99,102,241,0.06)}
tbody tr:last-child td{border-bottom:0}
td.n{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}
td.p{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;
  word-break:break-all;color:#c8d0e0}
.tag{
  display:inline-flex;align-items:center;gap:4px;
  padding:2px 9px;border-radius:20px;font-size:11px;font-weight:500;
  border:1px solid;
}
.t-ok{color:#6ee7b7;border-color:rgba(16,185,129,0.4);background:rgba(16,185,129,0.12)}
.t-warn{color:#fcd34d;border-color:rgba(245,158,11,0.4);background:rgba(245,158,11,0.12)}
.t-info{color:#93c5fd;border-color:rgba(99,102,241,0.4);background:rgba(99,102,241,0.12)}
/* 同名种子在别处：温和的琥珀色角标，只提示、不改变判定 */
.dupbadge{
  display:inline-block;margin-bottom:5px;padding:2px 9px;border-radius:20px;
  font-size:11px;color:#fcd34d;border:1px solid rgba(210,153,34,0.45);
  background:rgba(210,153,34,0.13);cursor:help;white-space:nowrap;
}
input[type=checkbox]{width:17px;height:17px;accent-color:var(--acc);cursor:pointer}
.bar{
  position:sticky;bottom:14px;
  background:rgba(15,20,36,0.85);
  border:1px solid rgba(255,255,255,0.08);
  border-radius:14px;padding:14px 20px;
  margin-top:24px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
  box-shadow:0 12px 36px rgba(0,0,0,0.4);z-index:5;
}
button{
  background:linear-gradient(135deg,var(--acc),var(--acc2));
  color:#fff;border:0;border-radius:10px;
  padding:10px 20px;font-size:13px;font-weight:500;cursor:pointer;
  font-family:inherit;
  transition:transform .15s ease,box-shadow .15s ease,filter .15s ease;
  display:inline-flex;align-items:center;gap:7px;
}
button:hover{transform:translateY(-1px);box-shadow:0 6px 20px rgba(99,102,241,0.4);filter:brightness(1.08)}
button:active{transform:translateY(0)}
button svg{width:15px;height:15px}
button.ghost{background:rgba(255,255,255,0.06);border:1px solid rgba(255,255,255,0.1);color:var(--tx)}
button.ghost:hover{background:rgba(255,255,255,0.1);box-shadow:none}
#sum{color:var(--dim);font-size:13px;margin-right:auto}
#out{
  margin-top:16px;background:rgba(13,15,20,0.7);
  border:1px solid var(--bd);border-radius:12px;padding:16px;
  font-family:ui-monospace,Consolas,monospace;font-size:12px;
  white-space:pre-wrap;color:#c8d0e0;max-height:340px;overflow:auto;display:none;
}
@media(max-width:720px){
  body{padding:18px 14px 40px}
  .hero{padding:24px 22px}
  .hero h1{font-size:22px}
  .hero::after{width:36px;height:36px;top:14px;right:14px}
  .card{padding:14px}
  .card .v{font-size:20px}
}
/* ---------- 跨站辅种统计 ---------- */
.card.miss{--c1:#ef4444;--c2:#ec4899}
.xpanel{
  background:var(--card);border:1px solid var(--bd);border-radius:14px;
  padding:18px 20px;margin-top:14px;backdrop-filter:blur(8px);
  display:flex;gap:24px;flex-wrap:wrap;align-items:stretch;
}
.xgrid{display:grid;grid-template-columns:repeat(4,minmax(86px,1fr));
  gap:12px;flex:1;min-width:300px}
.xcell{
  border:1px solid rgba(99,102,241,0.2);
  border-radius:12px;padding:14px;text-align:center;
  background:linear-gradient(135deg,rgba(99,102,241,0.14),rgba(26,188,156,0.07));
}
.xcell .xv{font-size:26px;font-weight:700;color:#fff;font-variant-numeric:tabular-nums;line-height:1.1}
.xcell .xl{font-size:11px;color:var(--dim);margin-top:4px}
.xtopwrap{flex:1;min-width:240px}
.xtitle{font-size:12px;color:var(--dim);margin-bottom:10px;
  text-transform:uppercase;letter-spacing:.5px}
.xtop{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:7px}
.xtop li{display:flex;align-items:center;gap:10px;font-size:13px}
.xtop .xt{flex:1;color:#c8d0e0;word-break:break-all}
.xtop .xn{
  background:rgba(26,188,156,0.15);border:1px solid rgba(26,188,156,0.3);
  color:#7ee5c8;border-radius:20px;padding:2px 10px;font-size:12px;
  font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:600}
.xempty{color:var(--dim);font-size:13px}
</style></head><body>

<div class="hero">
  <h1>qBittorrent 孤儿文件报告</h1>
  <div class="lead">找出「已经不在做种、却还占着空间」的文件</div>
  <div class="meta">
    <span class="badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>__TIME__</span>
    <span class="badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 010 18"/></svg>__HOST__</span>
    <span class="badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7h18M3 12h18M3 17h18"/></svg>扫描根 __ROOTS__</span>
  </div>
</div>

<div class="banner" id="bn">
  <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4m0 4h.01M5 19h14a2 2 0 001.74-3L13.74 4a2 2 0 00-3.48 0L3.26 16a2 2 0 001.74 3z"/></svg></div>
  <div class="txt">本工具<strong>不会自动删除任何文件</strong>。勾选后生成的命令/脚本需你自行核对再执行，删除不可逆。</div>
  <button class="close" onclick="$('bn').classList.add('hide')" title="关闭">×</button>
</div>

<div class="cards">
  <div class="card" style="--c1:#6366f1;--c2:#818cf8">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 11H5m14 0a2 2 0 012 2v6a2 2 0 01-2 2H5a2 2 0 01-2-2v-6a2 2 0 012-2m14 0V9a2 2 0 00-2-2M5 11V9a2 2 0 012-2m0 0V5a2 2 0 012-2h6a2 2 0 012 2v2M7 7h10"/></svg></div>
    <div class="body"><div class="v">__TSEED__</div><div class="l">qB 种子总数</div></div>
  </div>
  <div class="card" style="--c1:#14b8a6;--c2:#06b6d4">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 20l-5.447-2.724A1 1 0 013 16.382V5.618a1 1 0 011.447-.894L9 7m0 13l6-3m-6 3V7m6 10l5.447 2.724A1 1 0 0021 18.382V7.618a1 1 0 00-1.447-.894L15 4m0 13V4m0 0L9 7"/></svg></div>
    <div class="body"><div class="v">__TPATH__</div><div class="l">去重后实际路径</div></div>
  </div>
  <div class="card" style="--c1:#f59e0b;--c2:#f97316">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v2m0 4h.01M5.07 19h13.86c1.54 0 2.5-1.67 1.73-3L13.73 4a2 2 0 00-3.46 0L3.34 16c-.77 1.33.19 3 1.73 3z"/></svg></div>
    <div class="body"><div class="v">__TORPHAN__</div><div class="l">孤儿项</div></div>
  </div>
  <div class="card" style="--c1:#ef4444;--c2:#ec4899">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 7l-3 3m0 0l-3-3m3 3v8m-6-13a2 2 0 11-4 0 2 2 0 014 0zM7 7l-3 3m0 0l3 3m-3-3h8"/></svg></div>
    <div class="body"><div class="v">__TSIZE__</div><div class="l">孤儿占用</div></div>
  </div>
  <div class="card" style="--c1:#10b981;--c2:#34d399">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 13l4 4L19 7"/></svg></div>
    <div class="body"><div class="v">__TCLEAN__</div><div class="l">建议可清</div></div>
  </div>
  <div class="card" style="--c1:#a371f7;--c2:#7c3aed">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75"/></svg></div>
    <div class="body"><div class="v">__TCOVER__</div><div class="l">已辅种路径</div></div>
  </div>
  <div class="card" style="--c1:#1abc9c;--c2:#0ea5e9">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 010 20M12 2a15.3 15.3 0 000 20"/></svg></div>
    <div class="body"><div class="v">__SITES__</div><div class="l">涉及站点</div></div>
  </div>
  <div class="card miss">
    <div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/></svg></div>
    <div class="body"><div class="v">__NMISS__</div><div class="l">种子缺文件</div></div>
  </div>
</div>

<div id="emptyOrphans" style="display:none;text-align:center;padding:60px 24px;
  background:var(--card);border:1px dashed var(--bd);border-radius:16px;margin-top:8px">
  <div style="width:72px;height:72px;margin:0 auto 16px;border-radius:50%;
    background:linear-gradient(135deg,rgba(63,185,80,0.18),rgba(63,185,80,0.06));
    display:flex;align-items:center;justify-content:center;
    box-shadow:0 0 0 8px rgba(63,185,80,0.05)">
    <svg viewBox="0 0 24 24" fill="none" stroke="#3fb950" stroke-width="2.5"
      style="width:36px;height:36px"><path d="M5 13l4 4L19 7"/></svg>
  </div>
  <div style="font-size:18px;font-weight:600;margin-bottom:6px">干干净净，一个孤儿都没有 🎉</div>
  <div style="color:var(--dim);font-size:13px">磁盘上的每个文件都被 qB 里的种子引用，做种保持得很好</div>
</div>
<h2 id="orphanH2">孤儿文件 / 目录</h2>
<div class="tbl"><table><thead><tr>
<th style="width:38px"></th><th style="width:96px">大小</th><th style="width:96px">分类</th>
<th style="width:78px">建议</th><th>路径</th>
</tr></thead><tbody id="tb"></tbody></table></div>

<h2>已辅种（有种子引用）</h2>
<div class="sub">这些路径正被 qB 里的种子引用着，属于正常做种内容，<b>不要删</b>。
列出来是为了让你核对「磁盘上这些文件到底有没有辅种」。</div>
<div class="tbl"><table><thead><tr>
<th style="width:96px">大小</th><th style="width:78px">辅种数</th>
<th style="width:240px">站点</th><th>路径</th>
</tr></thead><tbody>__COVER__</tbody></table></div>

<h2>跨站辅种统计</h2>
<div class="sub">基于「已辅种路径」分析：每条路径被几个不同 PT 站引用，以及引用最多的站点（按辅种路径数排序）。</div>
<div class="xpanel">
  <div class="xgrid" id="xstat">__XSTAT__</div>
  <div class="xtopwrap">
    <div class="xtitle">Top 站点（按辅种路径数）</div>
    __TOPSITES__
  </div>
</div>

<h2>种子仍在、文件已丢失</h2>
<div class="sub">这些在 qB 里会一直报错/无法做种，建议在 qB 中移除种子。</div>
<div class="tbl"><table><thead><tr><th style="width:96px">大小</th><th>种子名</th><th>路径</th></tr></thead>
<tbody>__MISSING__</tbody></table></div>

<div class="bar">
  <button onclick="gen()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 12h6m-3-3v6m-7 4h14a2 2 0 002-2V7l-5-5H5a2 2 0 00-2 2v14a2 2 0 002 2z"/></svg>生成删除命令</button>
  <button class="ghost" onclick="tog()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 12l2 2 4-4"/></svg>全选 / 全不选</button>
  <button class="ghost" onclick="cp()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>复制</button>
  <span id="sum"></span>
</div>

<div id="out"></div>
<script>
const $=i=>document.getElementById(i);
const D = __DATA__;
const tb = $('tb'), out = $('out'), sumv = $('sum');
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const dupBadge = d => {
  if(!d || !d.n) return '';
  const ps = (d.paths||[]).join('\n'), ss = (d.sites||[]).join('、') || '未知';
  const tip = esc('qB 里有 '+d.n+' 个同名种子，但都指向别处（不是这一份）：\n路径：'+ps+'\n站点：'+ss+'\n本行仍按路径判定为孤儿，请核对后再删。').replace(/\n/g,'&#10;');
  return '<div class="dupbadge" title="'+tip+'">🔁 同名种子在别处</div>';
};
const fm = b => b>=1099511627776?(b/1099511627776).toFixed(2)+' TB':b>=1073741824?(b/1073741824).toFixed(2)+' GB':b>=1048576?(b/1048576).toFixed(1)+' MB':(b/1024).toFixed(0)+' KB';
// 仅「确实建议清理」的建议才默认勾选；「需确认/体积未统计/自行判断/保留/已辅种」一律不自动勾
const clean = a => a==='可清'||a==='可清（未完成）'||a==='优先清';
let all = false;
if(!D.rows.length){
  $('emptyOrphans').style.display='block';
  $('orphanH2').style.display='none';
  document.querySelector('h2#orphanH2 + .tbl').style.display='none';
  sumv.textContent='没有孤儿';
}else{tb.innerHTML = D.rows.map((x,i)=>`<tr>
<td><input type="checkbox" data-i="${i}" ${clean(x.advice)?'checked':''}></td>
<td class="n">${x.sized===false?'未统计':fm(x.size)}</td>
<td><span class="tag t-info">${esc(x.cat)}</span></td>
<td><span class="tag ${(x.advice==='保留'||x.advice==='需确认')?'t-warn':'t-ok'}">${esc(x.advice)}</span></td>
<td class="p" title="${esc(x.path)}">${dupBadge(x.nameDup)}${esc(x.path)}</td></tr>`).join('');}
function sel(){return [...tb.querySelectorAll('input:checked')].map(c=>D.rows[+c.dataset.i]);}
function upd(){const s=sel();sumv.textContent=`已选 ${s.length} 项，共 ${fm(s.reduce((a,b)=>a+b.size,0))}`;
 tb.querySelectorAll('input').forEach(c=>c.onchange=upd);}
tb.addEventListener('change',upd);upd();
function tog(){all=!all;tb.querySelectorAll('input').forEach(c=>c.checked=all);upd();}
function gen(){const s=sel();if(!s.length){alert('请先勾选要清理的项目');return;}
 const total=fm(s.reduce((a,b)=>a+b.size,0));
 const pq=v=>"'"+String(v).replace(/'/g,"''")+"'";   // PowerShell 单引号字面量
 let t='';
 if(D.win){
  t='# qBittorrent 孤儿文件清理脚本（PowerShell · 支持 >260 字符长路径）\n';
  t+='# 由工具生成，请逐条核对后再执行；只删你勾选的孤儿，删除不可逆。\n';
  t+=`# 共 ${s.length} 项，${total}\n`;
  t+='# 用法：另存为 .ps1 → 右键「使用 PowerShell 运行」；或在 PowerShell 中执行：\n';
  t+='#   powershell -NoProfile -ExecutionPolicy Bypass -File "<本文件路径>"\n\n';
  t+='# 每条命令：优先用长路径前缀删；若被环境拦截，回退普通绝对路径。\n';
  t+='function RmOrphan($lp, $plain) {\n';
  t+='  try { Remove-Item -LiteralPath $lp -Recurse -Force -ErrorAction Stop } catch {}\n';
  t+='  if ($plain -ne $lp) {\n';
  t+='    try { Remove-Item -LiteralPath $plain -Recurse -Force -ErrorAction Stop } catch {}\n';
  t+='  }\n';
  t+="  if (Test-Path -LiteralPath $lp) { Write-Host ('未删除：' + $lp) -ForegroundColor Yellow }\n";
  t+='}\n\n';
  s.forEach(x=>{t+=`RmOrphan ${pq(x.lp||x.path)} ${pq(x.path)}\n`;});
  t+="\nWrite-Host '清理完成。' -ForegroundColor Green\nRead-Host '按回车键关闭'\n";
 }else{
  t='#!/bin/bash\n# qBittorrent 孤儿文件清理 —— 由工具生成，请核对后再执行\n';
  t+=`# 共 ${s.length} 项，${total}\n\n`;
  s.forEach(x=>{t+=`rm -rf "${x.path}"\n`;});
  t+='echo "清理完成。"\n';
 }
 out.style.display='block';out.textContent=t;out.scrollIntoView({behavior:'smooth'});}
function cp(){if(!out.textContent)gen();navigator.clipboard.writeText(out.textContent).then(()=>{
 const b=event.target.closest('button'),o=b.innerHTML;b.innerHTML='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 13l4 4L19 7"/></svg>已复制';setTimeout(()=>b.innerHTML=o,1500);});
}
</script></body></html>"""


def build_html(orphans, covers, missing, host, roots, nseed, npath, out_path):
    """生成 HTML 报告。

    orphans：孤儿行（seeds == 0），进入可勾选删除表；
    covers ：被种子引用的行（seeds > 0），只列出供核对辅种情况，不可删除。
    """
    tclean = sum(r["size"] for r in orphans if r["advice"] != "保留")
    tsize = sum(r["size"] for r in orphans)
    nsites = len({s for r in covers for s in (r.get("sites") or [])})
    st = cross_seed_stats(covers)
    xstat_html = (
        f'<div class="xgrid">'
        f'<div class="xcell"><div class="xv">{st["dist"].get(1, 0)}</div><div class="xl">辅到 1 站</div></div>'
        f'<div class="xcell"><div class="xv">{st["dist"].get(2, 0)}</div><div class="xl">辅到 2 站</div></div>'
        f'<div class="xcell"><div class="xv">{st["dist"].get(3, 0)}</div><div class="xl">辅到 3 站</div></div>'
        f'<div class="xcell"><div class="xv">{st["dist"].get("4+", 0)}</div><div class="xl">辅到 4+ 站</div></div>'
        f'</div>'
    )
    if st["top_sites"]:
        top_html = "".join(
            f'<li><span class="xt">{esc(s)}</span><span class="xn">{c}</span></li>'
            for s, c in st["top_sites"]
        )
        topsites_html = f'<ol class="xtop">{top_html}</ol>'
    else:
        topsites_html = '<div class="xempty">暂无辅种站点</div>'
    nmiss = len(missing)
    miss_rows = "".join(
        f"<tr><td class='n'>—</td><td class='p'>{esc(m['name'])}</td>"
        f"<td class='p'>{esc(m['path'])}</td></tr>" for m in missing[:300]
    ) or "<tr><td colspan='3' style='color:var(--dim)'>无 ✓</td></tr>"
    cover_rows = "".join(
        f"<tr><td class='n'>{fmt(r['size']) if r.get('sized', True) else '未统计'}</td>"
        f"<td class='n'>{r.get('seeds', 0)}</td>"
        f"<td class='p'>{esc('、'.join(r.get('sites') or []) or '—')}</td>"
        f"<td class='p'>{esc(r['path'])}</td></tr>" for r in covers[:500]
    ) or "<tr><td colspan='4' style='color:var(--dim)'>无 ✓</td></tr>"

    html = (HTML_TPL
            .replace("__TIME__", time.strftime("%Y-%m-%d %H:%M:%S"))
            .replace("__HOST__", esc(host))
            .replace("__ROOTS__", esc("、".join(roots)))
            .replace("__TSEED__", str(nseed))
            .replace("__TPATH__", str(npath))
            .replace("__TORPHAN__", str(len(orphans)))
            .replace("__TSIZE__", fmt(tsize))
            .replace("__TCLEAN__", fmt(tclean))
            .replace("__TCOVER__", str(len(covers)))
            .replace("__SITES__", str(nsites))
            .replace("__COVER__", cover_rows)
            .replace("__MISSING__", miss_rows)
            .replace("__NMISS__", str(nmiss))
            .replace("__XSTAT__", xstat_html)
            .replace("__TOPSITES__", topsites_html)
            .replace("__DATA__", json.dumps(
                {"rows": orphans, "win": IS_WIN}, ensure_ascii=False)))
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return out_path


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


# ============================== 主流程 ==============================

def main():
    ap = argparse.ArgumentParser(
        description="qBittorrent 孤儿文件扫描器（通用版）",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", help="qB Web UI 地址，如 http://127.0.0.1:8081")
    ap.add_argument("--user", help="Web UI 用户名")
    ap.add_argument("--password", help="Web UI 密码")
    ap.add_argument("--roots", nargs="*", help="手动指定扫描根目录（跳过自动探测）")
    ap.add_argument("--depth", type=int, default=1,
                    help="自动探测的聚合层级：0=整个盘 1=卷下第一层(默认) "
                         "2=卷下第二层。层级越高扫得越聚焦，低则覆盖更全")
    ap.add_argument("--reconfig", action="store_true", help="强制重新配置")
    ap.add_argument("--no-html", action="store_true", help="只输出文本报告")
    ap.add_argument("--min-size", type=float, default=0,
                    help="只报告大于该体积(MB)的孤儿，默认 0=全部")
    ap.add_argument("--out", default="qb_orphan_report.html", help="HTML 报告文件名")
    ap.add_argument("--config", help="配置文件路径")
    ap.add_argument("-y", "--yes", action="store_true", help="非交互（用自动探测结果）")
    args = ap.parse_args()

    cpath = config_path(args.config)
    cfg = load_config(cpath)

    if args.host:
        cfg["host"] = args.host
    if args.user:
        cfg["user"] = args.user
    if args.password:
        cfg["password"] = args.password

    if args.reconfig or not cfg.get("host") or not cfg.get("user"):
        cfg = interactive_config(cfg)
    else:
        print(f"\n使用已保存的配置：{cfg['host']} （用户 {cfg['user']}）")
        print(f"  （配置文件：{cpath}；重配用 --reconfig）")

    if not cfg.get("password"):
        cfg["password"] = ask("Web UI 密码", "")

    # 1) 连接 qB
    print(f"\n[1/4] 连接 qBittorrent {cfg['host']} ...")
    qb = QBClient(cfg["host"], cfg["user"], cfg["password"])
    qb.login()
    ver = qb.version()
    print(f"  已连接，qBittorrent {ver}")
    save_config(cpath, cfg)

    # 2) 拉种子
    print("\n[2/4] 拉取种子列表 ...")
    ts = qb.torrents()
    print(f"  共 {len(ts)} 个种子")
    sd, sf, missing = seed_paths(ts)
    idx = seed_index(ts)
    print(f"  去重后实际路径 {len(sd) + len(sf)} 个（目录 {len(sd)} / 单文件 {len(sf)}）")

    ok = sum(1 for p in list(sd) + list(sf) if os.path.exists(_lp(p)))
    tot = len(sd) + len(sf)
    if tot and ok / tot < 0.5:
        print(f"\n  [!] 警告：{tot} 个种子路径中只有 {ok} 个在本机存在。")
        print("      如果你扫描的 qB 跑在另一台机器（如 NAS）上，")
        print("      本机扫描会全部判为孤儿 —— 建议改用 --roots 指定本机目录，")
        print("      或在 qB 所在机器上运行本工具。")
        if not args.yes:
            if ask("  仍要继续？(y/N)", "N").lower() not in ("y", "yes"):
                print("  已取消。")
                return 1

    # 3) 确定扫描根
    print("\n[3/4] 确定扫描根目录 ...")
    if args.roots:
        roots = [norm(r) for r in args.roots if os.path.isdir(_lp(norm(r)))]
        for r in args.roots:
            if norm(r) not in roots:
                print(f"  [!] 目录不存在，跳过：{r}")
    else:
        seed_roots, blind_roots = detect_roots_ex(sd, sf, args.depth)
        detected = merge_detect(seed_roots, blind_roots)
        blind_set = {r.lower() for _, items in blind_roots.items() for r, _ in items}
        nblind = sum(len(items) for items in blind_roots.values())
        if nblind:
            print(f"\n  [!] 自动补充了 {nblind} 个「无种子引用」目录（旧版探测盲区）：")
            for _, items in sorted(blind_roots.items()):
                for r, _ in items:
                    print(f"      - {r}")
        roots = choose_roots(detected, sd, sf, args.depth,
                             non_interactive=args.yes, blind_set=blind_set)
    if not roots:
        print("\n没有可扫描的目录，退出。")
        return 1
    print(f"\n  将扫描 {len(roots)} 个根目录：")
    for r in roots:
        print(f"    - {r}")

    # 4) 扫描
    print(f"\n[4/4] 扫描（> {args.min_size} MB 才计入）...")
    rows = classify(scan(roots, sd, sf, args.min_size * 1024 * 1024,
                         seed_index=idx))
    orphans = [r for r in rows if not r.get("seeds")]
    covers = [r for r in rows if r.get("seeds")]

    total = sum(r["size"] for r in orphans)
    clean = sum(r["size"] for r in orphans if r["advice"] != "保留")
    nd = sum(1 for r in orphans if r["kind"] == "dir")

    print("\n" + "=" * 70)
    print(f"  孤儿 {len(orphans)} 项（目录 {nd} / 文件 {len(orphans) - nd}），"
          f"合计 {fmt(total)}")
    print(f"  建议可清理 {fmt(clean)}")
    print(f"  已辅种路径 {len(covers)} 项（有种子引用，不要删）")
    print("=" * 70)
    for r in orphans[:30]:
        print(f"  {fmt(r['size']):>10}  [{r['advice']}]  {r['path']}")
    if len(orphans) > 30:
        print(f"  ... 其余 {len(orphans) - 30} 项见 HTML 报告")
    if missing:
        print(f"\n  种子在、文件没了：{len(missing)} 个（详见报告）")

    if not args.no_html:
        out = os.path.abspath(args.out)
        build_html(orphans, covers,
                   [{"name": n, "path": p} for n, p in missing],
                   cfg["host"], roots, len(ts), len(sd) + len(sf), out)
        print(f"\n  报告已生成：{out}")
        if IS_WIN:
            try:
                os.startfile(out)
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已取消。")
        sys.exit(130)
    except QBError as e:
        print(f"\n[错误] {e}")
        sys.exit(1)
