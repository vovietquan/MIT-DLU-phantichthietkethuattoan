# -*- coding: utf-8 -*-
"""Ứng dụng demo Chương 4: Phát hiện đa mẫu trên nhật ký an ninh mạng
bằng Aho–Corasick và Knuth–Morris–Pratt.

Ứng dụng dùng nguyên vẹn mã nguồn thuật toán của tiểu luận (core/matchers.py,
core/normalize.py, core/signatures.py, core/datagen.py) và tái hiện trực quan
các kịch bản của Chương 4:
  ① So khớp trên log thật/tổng hợp, so sánh KMP, AC, AC-DFA (E00, E01, E06)
  ② Minh họa từng bước: AC quét 1 lượt, KMP quét k lượt
  ③ Thực nghiệm hiệu năng E01, E02, E04, E05, E10 (đối chiếu số liệu tiểu luận)
  ④ Khả năng phát hiện có và không chuẩn hóa (E08, E11)

Chạy:  python demo_chuong4.py      (Python ≥ 3.10, chỉ cần thư viện chuẩn + tkinter)
"""
import csv
import math
import os
import queue
import statistics
import sys
import threading
import time
import tracemalloc
from bisect import bisect_right

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import tkinter.font as tkfont

BASE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from core.matchers import naive_search, prefix_function, KMPMulti, AhoCorasick, AhoCorasickDFA  # noqa: E402
from core.normalize import normalize, raw  # noqa: E402
from core.signatures import base_signatures, scaled_patterns  # noqa: E402
from core.evaluation import group_report, read_labels
from core.csic_loader import read_csv_version
from core.paired import signed_rank, holm
from core import datagen  # noqa: E402

DATA = os.path.join(BASE, "data")
THESIS = os.path.join(BASE, "thesis")
MB = 1_000_000
APP_TITLE = "Demo Chương 4 – Phát hiện đa mẫu trên log an ninh mạng: Aho–Corasick và KMP"

COL = {"KMP": "#ea580c", "AC": "#2563eb", "AC-DFA": "#0d9488", "Ngây thơ": "#6b7280",
       "pyahocorasick": "#7c3aed"}
GROUP_COL = {"sqli": "#fecaca", "xss": "#fde68a", "traversal": "#bbf7d0", "cmdi": "#fbcfe8",
             "scanner": "#bfdbfe", "sensitive": "#ddd6fe", "ssh": "#fed7aa", "custom": "#fde68a"}
ALGO_CLS = {"KMP": KMPMulti, "AC": AhoCorasick, "AC-DFA": AhoCorasickDFA}
SIGS = base_signatures()


def fmt_num(x, nd=3):
    """Định dạng số kiểu Việt Nam (dấu phẩy thập phân, dấu chấm hàng nghìn)."""
    if x is None:
        return "–"
    if isinstance(x, int):
        return f"{x:,}".replace(",", ".")
    s = f"{x:,.{nd}f}"
    return s.replace(",", "_").replace(".", ",").replace("_", ".")


def fmt_time(s):
    if s is None:
        return "–"
    if s < 1e-3:
        return fmt_num(s * 1e6, 1) + " µs"
    if s < 1:
        return fmt_num(s * 1e3, 2) + " ms"
    return fmt_num(s, 3) + " s"


# ------------------------------------------------------------------ dữ liệu
_corpus_cache = {}


def corpus(n_bytes, attack_ratio=0.05, seed=2026):
    """Giống bench.corpus của tiểu luận: 60.000 dòng tổng hợp đã chuẩn hóa, nhân bản tới n_bytes."""
    key = (attack_ratio, seed)
    if key not in _corpus_cache:
        rows = datagen.generate(60000, attack_ratio, seed)
        _corpus_cache[key] = "\n".join(normalize(l) for l, _, _ in rows)
    base = _corpus_cache[key]
    reps = n_bytes // len(base) + 1
    return (base * reps)[:n_bytes] if reps > 1 else base[:n_bytes]


def read_lines(path, limit=None):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        if limit is None:
            return f.read().splitlines()
        out = []
        for i, l in enumerate(f):
            if i >= limit:
                break
            out.append(l.rstrip("\n").rstrip("\r"))
        return out


def read_csv(name):
    path = os.path.join(THESIS, name)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


# ------------------------------------------------------------------ biểu đồ trên Canvas
class Chart(tk.Canvas):
    """Biểu đồ đơn giản vẽ bằng Canvas (không cần thư viện ngoài)."""

    def __init__(self, master, **kw):
        kw.setdefault("bg", "white")
        kw.setdefault("highlightthickness", 0)
        super().__init__(master, **kw)
        self._last = None
        self.bind("<Configure>", lambda e: self._redraw())
        self.f = tkfont.nametofont("TkDefaultFont").copy()
        self.fs = self.f.copy()
        self.fs.configure(size=max(8, self.f.cget("size") - 1))
        self.fb = self.f.copy()
        self.fb.configure(weight="bold")

    def _redraw(self):
        if self._last:
            fn, args, kw = self._last
            fn(*args, _store=False, **kw)

    def clear(self, msg=""):
        self._last = None
        self.delete("all")
        if msg:
            self.create_text(self.winfo_width() / 2, self.winfo_height() / 2, text=msg,
                             fill="#6b7280", font=self.f)

    # ---- thanh ngang
    def bars_h(self, items, title="", unit="", log=False, _store=True):
        if _store:
            self._last = (self.bars_h, (items,), dict(title=title, unit=unit, log=log))
        self.delete("all")
        W, H = max(self.winfo_width(), 200), max(self.winfo_height(), 120)
        self.create_text(10, 12, text=title, anchor="w", font=self.fb)
        if not items:
            return
        left = 10 + max(self.f.measure(l) for l, _, _, _ in items) + 10
        right = W - 120
        top, rowh = 34, min(46, (H - 44) / len(items))
        vmax = max(v for _, v, _, _ in items) or 1
        vmin = min(v for _, v, _, _ in items if v > 0) if any(v > 0 for _, v, _, _ in items) else 1
        for i, (lab, v, color, txt) in enumerate(items):
            y = top + i * rowh
            if log and v > 0:
                lo = math.log10(vmin) - 1
                frac = (math.log10(v) - lo) / (math.log10(vmax) - lo)
            else:
                frac = v / vmax
            x2 = left + max(2, frac * (right - left))
            self.create_text(left - 8, y + rowh * 0.4, text=lab, anchor="e", font=self.f)
            self.create_rectangle(left, y + 4, x2, y + rowh * 0.8, fill=color, outline="")
            self.create_text(x2 + 6, y + rowh * 0.4, text=txt, anchor="w", font=self.f)
        if log:
            self.create_text(W - 8, H - 6, text="(thang logarit)", anchor="se", font=self.fs, fill="#6b7280")

    # ---- cột nhóm
    def grouped_bars(self, cats, series, title="", ymax=None, fmt=lambda v: f"{v:.0%}", _store=True):
        if _store:
            self._last = (self.grouped_bars, (cats, series), dict(title=title, ymax=ymax, fmt=fmt))
        self.delete("all")
        W, H = max(self.winfo_width(), 200), max(self.winfo_height(), 150)
        self.create_text(10, 12, text=title, anchor="w", font=self.fb)
        if not cats:
            return
        left, right, top, bottom = 50, W - 15, 64, H - 44
        vmax = ymax or max(max(v for v in s[2]) for s in series) or 1
        # lưới
        for t in range(0, 5):
            v = vmax * t / 4
            y = bottom - (bottom - top) * t / 4
            self.create_line(left, y, right, y, fill="#e5e7eb")
            self.create_text(left - 6, y, text=fmt(v), anchor="e", font=self.fs, fill="#374151")
        gw = (right - left) / len(cats)
        bw = gw * 0.8 / len(series)
        for ci, c in enumerate(cats):
            gx = left + ci * gw + gw * 0.1
            lab = c if self.fs.measure(c) < gw - 4 else c.replace(" ", "\n", 1)
            self.create_text(left + ci * gw + gw / 2, bottom + 16, text=lab, font=self.fs, justify="center")
            for si, (name, color, vals) in enumerate(series):
                v = vals[ci]
                if v is None:
                    continue
                x1 = gx + si * bw
                y = bottom - (bottom - top) * min(v, vmax) / vmax
                self.create_rectangle(x1, y, x1 + bw - 2, bottom, fill=color, outline="")
                if bw > 26:
                    self.create_text(x1 + bw / 2, y - 7, text=fmt(v), font=self.fs)
        # chú giải
        lx = left
        for name, color, _ in series:
            self.create_rectangle(lx, 30, lx + 12, 42, fill=color, outline="")
            self.create_text(lx + 16, 36, text=name, anchor="w", font=self.fs)
            lx += 30 + self.fs.measure(name)

    # ---- đường
    def lines(self, series, title="", xlabel="", ylabel="", logx=False, logy=False, _store=True):
        """series: list (tên, màu, [(x, y)], nét_đứt)"""
        if _store:
            self._last = (self.lines, (series,), dict(title=title, xlabel=xlabel, ylabel=ylabel,
                                                      logx=logx, logy=logy))
        self.delete("all")
        W, H = max(self.winfo_width(), 300), max(self.winfo_height(), 200)
        self.create_text(10, 12, text=title, anchor="w", font=self.fb)
        pts = [(x, y) for _, _, p, _ in series for x, y in p if y is not None]
        if logx:
            pts = [(x, y) for x, y in pts if x > 0]
        if logy:
            pts = [(x, y) for x, y in pts if y > 0]
        if not pts:
            self.create_text(W / 2, H / 2, text="Chưa có dữ liệu", fill="#6b7280", font=self.f)
            return
        # chú giải (tự xuống dòng)
        leg, lx, ly = [], 12, 32
        for name, color, p, dashed in series:
            w = 34 + self.fs.measure(name)
            if lx + w > W - 10:
                lx, ly = 12, ly + 18
            leg.append((lx, ly, name, color, dashed))
            lx += w
        left, right, top, bottom = 72, W - 20, ly + 40, H - 46
        tx = (lambda v: math.log10(v)) if logx else (lambda v: v)
        ty = (lambda v: math.log10(v)) if logy else (lambda v: v)
        xs = [tx(x) for x, _ in pts]
        ys = [ty(y) for _, y in pts]
        x0, x1 = min(xs), max(xs)
        y0, y1 = min(ys), max(ys)
        if logy:
            y0, y1 = math.floor(y0), math.ceil(y1)
            if y0 == y1:
                y1 += 1
        else:
            y0 = 0
            y1 = y1 * 1.1 if y1 > 0 else 1
        if logx:
            x0, x1 = math.floor(x0), math.ceil(x1)
        if x0 == x1:
            x1 = x0 + 1
        X = lambda v: left + (tx(v) - x0) / (x1 - x0) * (right - left)
        Y = lambda v: bottom - (ty(v) - y0) / (y1 - y0) * (bottom - top)
        # trục và lưới
        self.create_line(left, bottom, right, bottom, fill="#374151")
        self.create_line(left, top, left, bottom, fill="#374151")
        if logy:
            for e in range(int(y0), int(y1) + 1):
                y = Y(10 ** e)
                self.create_line(left, y, right, y, fill="#e5e7eb")
                self.create_text(left - 6, y, text=_pow10(e), anchor="e", font=self.fs)
        else:
            for t in range(6):
                v = y0 + (y1 - y0) * t / 5
                y = Y(v)
                self.create_line(left, y, right, y, fill="#e5e7eb")
                self.create_text(left - 6, y, text=_short(v), anchor="e", font=self.fs)
        xvals = sorted({x for x, _ in pts})
        if logx:
            for e in range(int(x0), int(x1) + 1):
                x = X(10 ** e)
                self.create_line(x, top, x, bottom, fill="#f3f4f6")
                self.create_text(x, bottom + 12, text=_pow10(e), font=self.fs)
        else:
            step = max(1, len(xvals) // 10)
            for v in xvals[::step]:
                self.create_text(X(v), bottom + 12, text=_short(v), font=self.fs)
        self.create_text((left + right) / 2, H - 14, text=xlabel, font=self.fs)
        self.create_text(left - 60, top - 14, text=ylabel, anchor="w", font=self.fs, fill="#374151")
        for lx, ly, name, color, dashed in leg:
            self.create_line(lx, ly, lx + 18, ly, fill=color, width=2, dash=(5, 3) if dashed else None)
            self.create_text(lx + 22, ly, text=name, anchor="w", font=self.fs)
        # dữ liệu
        for name, color, p, dashed in series:
            p = [(x, y) for x, y in p if y is not None and (not logx or x > 0) and (not logy or y > 0)]
            coords = []
            for x, y in sorted(p):
                coords += [X(x), Y(y)]
            if len(coords) >= 4:
                self.create_line(*coords, fill=color, width=2, dash=(5, 3) if dashed else None)
            for x, y in p:
                r = 3 if dashed else 4
                self.create_oval(X(x) - r, Y(y) - r, X(x) + r, Y(y) + r,
                                 fill="white" if dashed else color, outline=color, width=2)


def _pow10(e):
    return {-6: "1µ", -5: "10µ", -4: "100µ", -3: "0,001", -2: "0,01", -1: "0,1"}.get(e, fmt_num(10 ** e) if e >= 0 else f"1e{e}")


def _short(v):
    if v == 0:
        return "0"
    if abs(v) >= 100:
        return fmt_num(int(round(v)))
    if abs(v) >= 1:
        return fmt_num(v, 1)
    if abs(v) >= 0.01:
        return fmt_num(v, 2)
    return fmt_num(v, 4)


def make_tree(parent, cols, widths, height=6):
    fr = ttk.Frame(parent)
    tv = ttk.Treeview(fr, columns=cols, show="headings", height=height)
    for c, w in zip(cols, widths):
        tv.heading(c, text=c)
        tv.column(c, width=w, anchor="center" if w < 160 else "w", stretch=True)
    sb = ttk.Scrollbar(fr, orient="vertical", command=tv.yview)
    tv.configure(yscrollcommand=sb.set)
    tv.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    return fr, tv


def scrolled_text(parent, height=8, **kw):
    fr = ttk.Frame(parent)
    t = tk.Text(fr, height=height, wrap="none", **kw)
    sy = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
    sx = ttk.Scrollbar(fr, orient="horizontal", command=t.xview)
    t.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
    t.grid(row=0, column=0, sticky="nsew")
    sy.grid(row=0, column=1, sticky="ns")
    sx.grid(row=1, column=0, sticky="ew")
    fr.rowconfigure(0, weight=1)
    fr.columnconfigure(0, weight=1)
    return fr, t


# ------------------------------------------------------------------ ứng dụng
class App:
    def __init__(self, root):
        self.root = root
        root.title(APP_TITLE)
        width = min(1460, root.winfo_screenwidth()-32)
        height = min(910, root.winfo_screenheight()-90)
        root.geometry(f"{width}x{height}")
        root.minsize(min(width, 1060), min(height, 660))
        self.q = queue.Queue()
        self.cancel = threading.Event()
        self.busy = False
        self.mono = tkfont.nametofont("TkFixedFont").copy()
        self.mono_b = self.mono.copy()
        self.mono_b.configure(weight="bold")
        self.bold = tkfont.nametofont("TkDefaultFont").copy()
        self.bold.configure(weight="bold")
        self.big = self.bold.copy()
        self.big.configure(size=self.bold.cget("size") + 3)

        st = ttk.Style()
        try:
            st.theme_use("clam" if sys.platform.startswith("linux") else st.theme_use())
        except tk.TclError:
            pass
        st.configure("Run.TButton", font=self.bold)

        head = tk.Frame(root, bg="#1e3a8a")
        head.pack(fill="x")
        tk.Label(head, text="So khớp đa mẫu trên nhật ký an ninh mạng",
                 bg="#1e3a8a", fg="white", font=self.big).pack(side="left", padx=12, pady=(8, 2))
        tk.Label(head, text="Chương 4   •   Aho–Corasick và Knuth–Morris–Pratt",
                 bg="#1e3a8a", fg="#c7d2fe").pack(side="right", padx=12)

        self.nb = ttk.Notebook(root)
        self.nb.pack(fill="both", expand=True, padx=6, pady=6)
        self.status = tk.StringVar(value="Sẵn sàng.")
        bar = ttk.Frame(root)
        bar.pack(fill="x", side="bottom")
        self.pbar = ttk.Progressbar(bar, mode="indeterminate", length=160)
        self.pbar.pack(side="right", padx=8, pady=3)
        ttk.Label(bar, textvariable=self.status).pack(side="left", padx=8)

        self.tab_match = MatchTab(self)
        self.tab_step = StepTab(self)
        self.tab_perf = PerfTab(self)
        self.tab_detect = DetectTab(self)
        self.nb.add(self.tab_match.frame, text="  ① So khớp và đối chiếu  ")
        self.nb.add(self.tab_step.frame, text="  ② Minh họa từng bước  ")
        self.nb.add(self.tab_perf.frame, text="  ③ Hiệu năng (E01, E02, E04, E05, E10)  ")
        self.nb.add(self.tab_detect.frame, text="  ④ Phát hiện (E08, E11)  ")
        root.after(100, self._poll)

    # ---- chạy nền
    def run_bg(self, label, fn, on_done, on_progress=None):
        if self.busy:
            messagebox.showinfo("Đang chạy", "Một tác vụ khác đang chạy, vui lòng chờ hoặc bấm Dừng.")
            return False
        self.busy = True
        self.cancel.clear()
        self.status.set(label)
        self.pbar.start(12)

        def prog(msg, payload=None):
            self.q.put(("prog", on_progress, (msg, payload)))

        def work():
            try:
                res = fn(prog)
                self.q.put(("done", on_done, res))
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                self.q.put(("err", None, e))

        threading.Thread(target=work, daemon=True).start()
        return True

    def _poll(self):
        try:
            while True:
                kind, cb, data = self.q.get_nowait()
                if kind == "prog":
                    msg, payload = data
                    if msg:
                        self.status.set(msg)
                    if cb and payload is not None:
                        cb(payload)
                elif kind == "done":
                    self.busy = False
                    self.pbar.stop()
                    self.status.set("Hoàn tất." if not self.cancel.is_set() else "Đã dừng.")
                    if cb:
                        cb(data)
                else:
                    self.busy = False
                    self.pbar.stop()
                    self.status.set("Lỗi: " + str(data))
                    messagebox.showerror("Lỗi", str(data))
        except queue.Empty:
            pass
        self.root.after(80, self._poll)


# ================================================================== ① So khớp
class MatchTab:
    SOURCES = [("http", "Log HTTP có nhãn (tổng hợp, seed 2026)"),
               ("ssh", "Log OpenSSH thật (Loghub, 2.000 dòng)"),
               ("apache", "Log Apache thật (Loghub, 2.000 dòng)"),
               ("linux", "Log Linux (Loghub, 2.000 dòng)"),
               ("file", "Mở tệp log của bạn…"),
               ("manual", "Tự nhập văn bản ở ô bên dưới")]

    def __init__(self, app):
        self.app = app
        f = self.frame = ttk.Frame(app.nb)
        pw = ttk.PanedWindow(f, orient="horizontal")
        pw.pack(fill="both", expand=True)
        L = ttk.Frame(pw, padding=6)
        R = ttk.Frame(pw, padding=6)
        pw.add(L, weight=2)
        pw.add(R, weight=3)

        # --- đầu vào
        g = ttk.LabelFrame(L, text="1. Dữ liệu đầu vào (log)", padding=6)
        g.pack(fill="x")
        self.src = tk.StringVar(value="http")
        for key, lab in self.SOURCES:
            ttk.Radiobutton(g, text=lab, value=key, variable=self.src, command=self.load_source).pack(anchor="w")
        row = ttk.Frame(g)
        row.pack(fill="x", pady=(4, 0))
        ttk.Label(row, text="Số dòng lấy:").pack(side="left")
        self.nlines = tk.StringVar(value="20000")
        ttk.Combobox(row, textvariable=self.nlines, width=8,
                     values=["1000", "5000", "20000", "50000", "tất cả"]).pack(side="left", padx=4)
        ttk.Button(row, text="Nạp lại", command=self.load_source).pack(side="left")
        self.src_info = tk.StringVar()
        ttk.Label(g, textvariable=self.src_info, foreground="#1d4ed8").pack(anchor="w", pady=(4, 0))
        tfr, self.txt_in = scrolled_text(g, height=7, font=self.app.mono)
        tfr.pack(fill="both", expand=True, pady=4)

        # --- mẫu
        g2 = ttk.LabelFrame(L, text="2. Tập mẫu (chữ ký tấn công)", padding=6)
        g2.pack(fill="x", pady=6)
        self.pmode = tk.StringVar(value="sig")
        ttk.Radiobutton(g2, text="105 chữ ký, 7 nhóm (như E01, E08)", value="sig", variable=self.pmode,
                        command=self.load_patterns).pack(anchor="w")
        r2 = ttk.Frame(g2)
        r2.pack(anchor="w")
        ttk.Radiobutton(r2, text="k mẫu như E02 (scaled_patterns), k =", value="scaled", variable=self.pmode,
                        command=self.load_patterns).pack(side="left")
        self.kval = tk.StringVar(value="1000")
        e = ttk.Combobox(r2, textvariable=self.kval, width=7, values=["1", "2", "5", "10", "50", "105", "500", "1000", "5000", "10000"])
        e.pack(side="left", padx=4)
        e.bind("<<ComboboxSelected>>", lambda ev: (self.pmode.set("scaled"), self.load_patterns()))
        ttk.Radiobutton(g2, text="Tự nhập (mỗi dòng một mẫu)", value="manual", variable=self.pmode,
                        command=self.load_patterns).pack(anchor="w")
        pfr, self.txt_pat = scrolled_text(g2, height=5, font=self.app.mono)
        pfr.pack(fill="both", expand=True, pady=4)

        # --- tùy chọn
        g3 = ttk.LabelFrame(L, text="3. Thuật toán và tùy chọn", padding=6)
        g3.pack(fill="x")
        self.use = {}
        r3 = ttk.Frame(g3)
        r3.pack(anchor="w")
        for name, dflt in [("KMP", True), ("AC", True), ("AC-DFA", True), ("Ngây thơ", False)]:
            v = tk.BooleanVar(value=dflt)
            self.use[name] = v
            ttk.Checkbutton(r3, text=name if name != "AC" else "Aho–Corasick (AC)", variable=v).pack(side="left", padx=(0, 10))
        r4 = ttk.Frame(g3)
        r4.pack(anchor="w", pady=(4, 0))
        self.norm = tk.BooleanVar(value=True)
        ttk.Checkbutton(r4, text="Chuẩn hóa log (giải mã URL 2 lần, HTML, chữ thường, khoảng trắng)",
                        variable=self.norm).pack(side="left")
        r5 = ttk.Frame(g3)
        r5.pack(anchor="w", pady=(4, 0))
        ttk.Label(r5, text="Số lần đo (lấy trung vị):").pack(side="left")
        self.reps = tk.StringVar(value="3")
        ttk.Spinbox(r5, from_=1, to=15, width=4, textvariable=self.reps).pack(side="left", padx=4)
        btns = ttk.Frame(L)
        btns.pack(fill="x", pady=8)
        ttk.Button(btns, text="▶  CHẠY SO SÁNH", style="Run.TButton", command=self.run).pack(side="left", ipadx=10, ipady=4)
        ttk.Button(btns, text="Dừng", command=app.cancel.set).pack(side="left", padx=6)

        # --- kết quả
        self.verdict = tk.StringVar(value="Chọn dữ liệu và tập mẫu rồi bấm ▶ CHẠY SO SÁNH.")
        tk.Label(R, textvariable=self.verdict, font=self.app.big, fg="#1e3a8a", anchor="w",
                 justify="left", wraplength=760).pack(fill="x")
        self.verdict2 = tk.StringVar()
        tk.Label(R, textvariable=self.verdict2, fg="#166534", anchor="w", justify="left",
                 wraplength=760).pack(fill="x", pady=(0, 4))
        cols = ("Thuật toán", "Xây dựng", "Quét (trung vị)", "Thông lượng", "Số lượt quét", "Ký tự đã đọc",
                "Số khớp z", "Trạng thái / ô nhớ", "Trùng kết quả")
        tfr, self.tv = make_tree(R, cols, (110, 80, 110, 95, 90, 110, 80, 130, 95), height=4)
        tfr.pack(fill="x")
        self.chart = Chart(R, height=200)
        self.chart.pack(fill="x", pady=6)
        nb2 = ttk.Notebook(R)
        nb2.pack(fill="both", expand=True)
        af = ttk.Frame(nb2)
        nb2.add(af, text="Dòng cảnh báo (tô màu theo nhóm)")
        afr, self.txt_out = scrolled_text(af, height=10, font=self.app.mono)
        afr.pack(fill="both", expand=True)
        for gname, c in GROUP_COL.items():
            self.txt_out.tag_configure(gname, background=c)
        self.txt_out.tag_configure("ln", foreground="#6b7280")
        self.txt_out.tag_configure("tag", foreground="#b91c1c", font=self.app.mono_b)
        sf = ttk.Frame(nb2)
        nb2.add(sf, text="Chữ ký khớp nhiều nhất")
        sfr, self.tv_sig = make_tree(sf, ("Mã", "Chữ ký", "Nhóm", "Mức độ", "Số lần khớp", "Số dòng"),
                                     (90, 220, 90, 80, 100, 80), height=8)
        sfr.pack(fill="both", expand=True)
        lg = ttk.Frame(R)
        lg.pack(fill="x", pady=(4, 0))
        ttk.Label(lg, text="Màu nhóm:").pack(side="left")
        for gname in ["sqli", "xss", "traversal", "cmdi", "scanner", "sensitive", "ssh"]:
            tk.Label(lg, text=f" {gname} ", bg=GROUP_COL[gname]).pack(side="left", padx=2)

        self.lines = []
        self.load_source()
        self.load_patterns()

    # ----
    def _limit(self):
        v = self.nlines.get().strip()
        return None if not v.isdigit() else int(v)

    def load_source(self):
        s = self.src.get()
        path = None
        if s == "http":
            path = os.path.join(DATA, "http_access_labeled.log")
        elif s == "ssh":
            path = os.path.join(DATA, "OpenSSH_2k.log")
        elif s == "apache":
            path = os.path.join(DATA, "Apache_2k.log")
        elif s == "linux":
            path = os.path.join(DATA, "Linux_2k.log")
        elif s == "file":
            path = filedialog.askopenfilename(title="Chọn tệp log",
                                              filetypes=[("Log/Text", "*.log *.txt *.csv"), ("Tất cả", "*.*")])
            if not path:
                self.src.set("http")
                return self.load_source()
        self.txt_in.configure(state="normal")
        if s == "manual":
            self.lines = []
            self.txt_in.delete("1.0", "end")
            self.txt_in.insert("1.0", "GET /index.php?id=1%27%20UNION%20SELECT%20password%20FROM%20users--\n"
                                      "GET /search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E\n"
                                      "GET /download?file=..%2F..%2F..%2Fetc%2Fpasswd\n"
                                      "GET /products?cat=hydrangea&sort=price\n"
                                      "sshd[123]: Failed password for invalid user admin from 10.0.0.5\n")
            self.src_info.set("Nhập mỗi dòng một bản ghi log.")
            return
        self.lines = read_lines(path, self._limit())
        self.txt_in.delete("1.0", "end")
        self.txt_in.insert("1.0", "\n".join(self.lines[:300]))
        if len(self.lines) > 300:
            self.txt_in.insert("end", f"\n… (chỉ hiển thị 300/{len(self.lines)} dòng)")
        self.txt_in.configure(state="disabled")
        size = sum(len(l.encode("utf-8")) + 1 for l in self.lines)
        self.src_info.set(f"{os.path.basename(path)}: {fmt_num(len(self.lines))} dòng, "
                          f"{fmt_num(size / MB, 2)} MB")

    def load_patterns(self):
        m = self.pmode.get()
        self.txt_pat.configure(state="normal")
        if m == "manual":
            self.txt_pat.delete("1.0", "end")
            self.txt_pat.insert("1.0", "union select\n<script\n../\n/etc/passwd\nfailed password for\nhydra\n")
            return
        if m == "sig":
            pats = [s for _, s, _, _ in SIGS]
        else:
            try:
                k = max(1, int(self.kval.get()))
            except ValueError:
                k = 105
            pats = scaled_patterns(k)
        self.txt_pat.delete("1.0", "end")
        self.txt_pat.insert("1.0", "\n".join(pats))
        self.txt_pat.configure(state="disabled")

    def get_patterns(self):
        m = self.pmode.get()
        if m == "sig":
            return [s for _, s, _, _ in SIGS], [(c, g, sev) for c, _, g, sev in SIGS]
        if m == "scaled":
            k = max(1, int(self.kval.get()))
            pats = scaled_patterns(k)
            meta = []
            for i, p in enumerate(pats):
                meta.append((SIGS[i][0], SIGS[i][2], SIGS[i][3]) if i < len(SIGS) else (f"RND-{i + 1}", "custom", "-"))
            return pats, meta
        pats = [p for p in self.txt_pat.get("1.0", "end").split("\n") if p != ""]
        if self.norm.get():
            pats = [p.lower() for p in pats]
        return pats, [(f"P{i + 1}", "custom", "-") for i in range(len(pats))]

    # ----
    def run(self):
        if self.src.get() == "manual":
            lines = self.txt_in.get("1.0", "end").rstrip("\n").split("\n")
        else:
            lines = self.lines
        try:
            pats, meta = self.get_patterns()
        except ValueError:
            messagebox.showerror("Lỗi", "Giá trị k không hợp lệ")
            return
        if not pats:
            messagebox.showerror("Lỗi", "Tập mẫu rỗng")
            return
        algos = [a for a in ["KMP", "AC", "AC-DFA", "Ngây thơ"] if self.use[a].get()]
        if not algos:
            messagebox.showerror("Lỗi", "Chọn ít nhất một thuật toán")
            return
        n_chars = sum(len(l) + 1 for l in lines)
        if "KMP" in algos and len(pats) * n_chars > 4e8:
            if not messagebox.askyesno("Có thể lâu", f"KMP sẽ quét văn bản {len(pats)} lượt "
                                       f"(~{fmt_num(len(pats) * n_chars / 1e6, 0)} triệu ký tự). "
                                       "Có thể mất vài phút. Vẫn chạy?"):
                return
        if "Ngây thơ" in algos and sum(len(p) for p in pats) * n_chars > 2e8:
            if not messagebox.askyesno("Dữ liệu lớn", "Đối chiếu ngây thơ có thể mất nhiều thời gian. Tiếp tục?"):
                return
        try:
            reps = int(self.reps.get())
            if not 1 <= reps <= 100:
                raise ValueError
        except ValueError:
            messagebox.showerror("Số lần đo", "Chọn số nguyên từ 1 đến 100.")
            return
        use_norm = self.norm.get()
        cancel = self.app.cancel

        def work(prog):
            prog("Đang chuẩn hóa…" if use_norm else "Không chuẩn hóa…")
            fn = normalize if use_norm else raw
            nl = [fn(l) for l in lines]
            text = "\n".join(nl)
            starts, pos = [], 0
            for l in nl:
                starts.append(pos)
                pos += len(l) + 1
            res = []
            ref = None
            for a in algos:
                if cancel.is_set():
                    break
                prog(f"Đang chạy {a}…")
                if a == "Ngây thơ":
                    t0 = time.perf_counter()
                    out = naive_search(text, pats)
                    ts = [time.perf_counter() - t0]
                    bt, cells, states = 0.0, None, None
                else:
                    t0 = time.perf_counter()
                    m = ALGO_CLS[a](pats)
                    bt = time.perf_counter() - t0
                    ts = []
                    for r in range(reps if a != "KMP" else max(1, min(reps, 3))):
                        if cancel.is_set():
                            break
                        t0 = time.perf_counter()
                        out = m.search(text)
                        ts.append(time.perf_counter() - t0)
                    cells = m.memory_cells()
                    states = getattr(m, "n_states", None)
                if not ts:
                    break
                if ref is None:
                    ref = out
                res.append(dict(algo=a, build=bt, scan=statistics.median(ts), z=len(out),
                                same=(out == ref), cells=cells, states=states,
                                passes=(len(pats) if a in ("KMP", "Ngây thơ") else 1)))
            return dict(res=res, text=text, starts=starts, nl=nl, out=ref or [], pats=pats, meta=meta,
                        n=len(text), lines=lines)

        self.app.run_bg("Đang so khớp…", work, self.show)

    def show(self, d):
        res, n, pats = d["res"], d["n"], d["pats"]
        if not res:
            self.verdict.set("Đã dừng trước khi có số liệu.")
            return
        nbytes = len(d["text"].encode("utf-8"))
        for i in self.tv.get_children():
            self.tv.delete(i)
        for r in res:
            reads = r["passes"] * n
            mem = (f"{fmt_num(r['states'])} tt / {fmt_num(r['cells'])} ô" if r["states"]
                   else (f"{fmt_num(r['cells'])} ô" if r["cells"] else "–"))
            self.tv.insert("", "end", values=(
                r["algo"], fmt_time(r["build"]) if r["algo"] != "Ngây thơ" else "–", fmt_time(r["scan"]),
                f"{fmt_num(nbytes / MB / r['scan'], 2)} MB/s" if r["scan"] > 0 else "–",
                f"{fmt_num(r['passes'])} lượt", fmt_num(reads), fmt_num(r["z"]), mem,
                "✓ giống hệt" if r["same"] else "✗ khác"))
        items = [(r["algo"], r["scan"], COL[r["algo"]], fmt_time(r["scan"])) for r in res]
        logscale = len(res) > 1 and max(r["scan"] for r in res) / max(min(r["scan"] for r in res), 1e-9) > 30
        self.chart.bars_h(items, title=f"Thời gian quét (trung vị) – n = {fmt_num(nbytes / MB, 2)} MB, "
                          f"k = {fmt_num(len(pats))} mẫu, m = {fmt_num(sum(map(len, pats)))} ký tự",
                          log=logscale)
        by = {r["algo"]: r for r in res}
        msg = ""
        if "KMP" in by and "AC" in by:
            ratio = by["KMP"]["scan"] / by["AC"]["scan"]
            if ratio >= 1:
                msg = f"Aho–Corasick nhanh hơn KMP {fmt_num(ratio, 1)} lần (KMP/AC = {fmt_num(ratio, 1)}×)."
            else:
                msg = f"KMP nhanh hơn Aho–Corasick {fmt_num(1 / ratio, 2)} lần trong lượt thử này."
            msg += f"  KMP đọc văn bản {fmt_num(len(pats))} lượt, AC chỉ 1 lượt."
        elif res:
            msg = f"{res[0]['algo']}: {fmt_time(res[0]['scan'])}"
        self.verdict.set(msg)
        same = all(r["same"] for r in res)
        lines_hit = {}
        for end, pid in d["out"]:
            lines_hit.setdefault(bisect_right(d["starts"], end) - 1, []).append((end, pid))
        self.verdict2.set(
            ("✓ Mọi thuật toán trả về đúng cùng một tập kết quả (vị trí kết thúc, chỉ số mẫu) – như kiểm thử tính đúng E00.  "
             if same and len(res) > 1 else ("" if same else "✗ Kết quả khác nhau!  ")) +
            f"Có {fmt_num(len(d['out']))} lần khớp trên {fmt_num(len(lines_hit))}/{fmt_num(len(d['nl']))} dòng.")
        # dòng cảnh báo
        t = self.txt_out
        t.configure(state="normal")
        t.delete("1.0", "end")
        meta = d["meta"]
        shown = 0
        for li in sorted(lines_hit):
            if shown >= 400:
                t.insert("end", f"\n… còn {len(lines_hit) - shown} dòng cảnh báo khác")
                break
            line = d["nl"][li]
            st0 = d["starts"][li]
            spans = []
            for end, pid in lines_hit[li]:
                s = end - len(pats[pid]) + 1 - st0
                spans.append((max(0, s), end - st0 + 1, meta[pid][1]))
            tags = sorted({meta[pid][0] for _, pid in lines_hit[li]})
            t.insert("end", f"{li + 1:>6} ", "ln")
            t.insert("end", "[" + ",".join(tags[:4]) + ("…" if len(tags) > 4 else "") + "] ", "tag")
            base = t.index("end-1c")
            t.insert("end", line[:400] + "\n")
            for s, e, g in spans:
                if s < 400:
                    t.tag_add(g if g in GROUP_COL else "custom", f"{base}+{s}c", f"{base}+{min(e, 400)}c")
            shown += 1
        if not lines_hit:
            t.insert("end", "Không có dòng nào khớp chữ ký.")
        t.configure(state="disabled")
        # thống kê chữ ký
        for i in self.tv_sig.get_children():
            self.tv_sig.delete(i)
        cnt, lcnt = {}, {}
        for li, lst in lines_hit.items():
            for pid in {p for _, p in lst}:
                lcnt[pid] = lcnt.get(pid, 0) + 1
        for _, pid in d["out"]:
            cnt[pid] = cnt.get(pid, 0) + 1
        for pid in sorted(cnt, key=lambda p: -cnt[p])[:200]:
            self.tv_sig.insert("", "end", values=(meta[pid][0], pats[pid], meta[pid][1], meta[pid][2],
                                                  fmt_num(cnt[pid]), fmt_num(lcnt.get(pid, 0))))


# ================================================================== ② Minh họa từng bước
def ac_steps(ac, text):
    goto, fail = ac.goto, ac.fail
    s = 0
    for i, c in enumerate(text):
        path = []
        while s and c not in goto[s]:
            path.append(s)
            s = fail[s]
        prev = s
        s = goto[s].get(c, 0)
        res = []
        ac._emit(s, i, res)
        yield dict(i=i, c=c, state=s, fails=path, prev=prev, matches=res)


def kmp_steps(patterns, text):
    for pid, p in enumerate(patterns):
        pi = prefix_function(p)
        m = len(p)
        q = 0
        for i, c in enumerate(text):
            comps = 1 + int(q > 0)
            fallbacks = []
            while q > 0 and c != p[q]:
                fallbacks.append(q)
                q = pi[q - 1]
                comps += int(q > 0)
            ok = c == p[q]
            match = False
            if ok:
                q += 1
                if q == m:
                    match = True
            yield dict(pid=pid, i=i, c=c, q=q, ok=ok, comps=comps, fallbacks=fallbacks, match=match, pi=pi)
            if match:
                q = pi[q - 1]


class StepTab:
    DEFAULT_TEXT = "ushers"
    DEFAULT_PATS = "he, she, his, hers"

    def __init__(self, app):
        self.app = app
        f = self.frame = ttk.Frame(app.nb, padding=6)
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="Văn bản (một dòng log):").grid(row=0, column=0, sticky="w")
        self.e_text = tk.StringVar(value=self.DEFAULT_TEXT)
        ttk.Entry(top, textvariable=self.e_text, width=80, font=self.app.mono).grid(row=0, column=1, sticky="we", padx=4)
        ttk.Label(top, text="Các mẫu (cách nhau dấu phẩy):").grid(row=1, column=0, sticky="w")
        self.e_pats = tk.StringVar(value=self.DEFAULT_PATS)
        ttk.Entry(top, textvariable=self.e_pats, width=80, font=self.app.mono).grid(row=1, column=1, sticky="we", padx=4)
        top.columnconfigure(1, weight=1)
        bf = ttk.Frame(top)
        bf.grid(row=0, column=2, rowspan=2, padx=6)
        ttk.Button(bf, text="⟲ Khởi tạo", command=self.reset).grid(row=0, column=0, padx=2, pady=1)
        self.btn_play = ttk.Button(bf, text="▶ Chạy", command=self.toggle, style="Run.TButton")
        self.btn_play.grid(row=0, column=1, padx=2, pady=1)
        ttk.Button(bf, text="Bước ›", command=self.step).grid(row=0, column=2, padx=2, pady=1)
        ttk.Button(bf, text="Đến hết »", command=self.finish).grid(row=0, column=3, padx=2, pady=1)
        ttk.Label(bf, text="Tốc độ:").grid(row=1, column=0, sticky="e")
        self.speed = tk.DoubleVar(value=8)
        ttk.Scale(bf, from_=1, to=60, variable=self.speed, orient="horizontal", length=180).grid(row=1, column=1, columnspan=2, sticky="we")
        self.show_root_fail = tk.BooleanVar(value=False)
        ttk.Checkbutton(bf, text="Hiện fail về gốc", variable=self.show_root_fail,
                        command=lambda: self.draw_trie()).grid(row=1, column=3)

        expl = ("Một nhịp biểu thị một ký tự đầu vào của từng bộ so khớp. AC đọc n ký tự, KMP đa mẫu đọc k·n ký tự. "
                "Số nhịp không đo thời gian chạy. Bộ đếm KMP tính cả hai phép so sánh trong while và if.")
        ttk.Label(f, text=expl, wraplength=1300, foreground="#374151").pack(fill="x", pady=4)

        pw = ttk.PanedWindow(f, orient="vertical")
        pw.pack(fill="both", expand=True)
        acf = ttk.LabelFrame(pw, text="Aho–Corasick: automaton (trie + liên kết thất bại), quét văn bản MỘT lượt", padding=4)
        kmf = ttk.LabelFrame(pw, text="KMP đa mẫu: quét lần lượt từng mẫu, mỗi mẫu một lượt", padding=4)
        pw.add(acf, weight=3)
        pw.add(kmf, weight=2)
        acf_in = ttk.Frame(acf)
        acf_in.pack(fill="both", expand=True)
        self.cv_ac = tk.Canvas(acf_in, bg="white", highlightthickness=0)
        self.cv_ac.pack(side="left", fill="both", expand=True)
        self.ac_info = tk.Text(acf_in, width=44, height=12, font=self.app.mono, bg="#f8fafc", relief="flat")
        self.ac_info.pack(side="right", fill="y")
        kmf_in = ttk.Frame(kmf)
        kmf_in.pack(fill="both", expand=True)
        self.cv_kmp = tk.Canvas(kmf_in, bg="white", highlightthickness=0)
        self.cv_kmp.pack(side="left", fill="both", expand=True)
        self.kmp_info = tk.Text(kmf_in, width=44, height=10, font=self.app.mono, bg="#fff7ed", relief="flat")
        self.kmp_info.pack(side="right", fill="y")
        for w in (self.ac_info, self.kmp_info):
            w.tag_configure("b", font=self.app.mono_b)
            w.tag_configure("g", foreground="#15803d", font=self.app.mono_b)
            w.tag_configure("r", foreground="#b91c1c")
        self.cv_ac.bind("<Configure>", lambda e: self.draw_trie())
        self.cv_kmp.bind("<Configure>", lambda e: self.draw_kmp())
        self.playing = False
        self.reset()

    def reset(self):
        self.playing = False
        self.btn_play.configure(text="▶ Chạy")
        self.text = self.e_text.get()
        pats = [p.strip() for p in self.e_pats.get().split(",")]
        pats = [p for p in pats if p]
        if not pats or not self.text:
            messagebox.showerror("Lỗi", "Cần văn bản và ít nhất một mẫu")
            return
        if sum(map(len, pats)) > 80:
            messagebox.showwarning("Tập mẫu lớn", "Để hình dễ nhìn, tổng độ dài các mẫu nên ≤ 80 ký tự.")
        self.pats = pats
        self.ac = AhoCorasick(pats)
        self.ac_gen = ac_steps(self.ac, self.text)
        self.kmp_gen = kmp_steps(pats, self.text)
        self.ac_cur = None
        self.kmp_cur = None
        self.tick = 0
        self.ac_done = False
        self.kmp_done = False
        self.ac_reads = 0
        self.ac_fails = 0
        self.ac_matches = []
        self.kmp_reads = 0
        self.kmp_comps = 0
        self.kmp_matches = []
        self.ac_done_at = None
        self.kmp_done_at = None
        self.kmp_pass_done = []
        self.layout_trie()
        self.draw_trie()
        self.draw_kmp()
        self.update_info()

    def layout_trie(self):
        goto = self.ac.goto
        depth = {0: 0}
        order = [0]
        for s in order:
            for c, t in goto[s].items():
                depth[t] = depth[s] + 1
                order.append(t)
        self.depth = depth
        ypos = {}
        counter = [0]

        def place(s):
            ch = list(goto[s].values())
            if not ch:
                ypos[s] = counter[0]
                counter[0] += 1
            else:
                for t in ch:
                    place(t)
                ypos[s] = (ypos[ch[0]] + ypos[ch[-1]]) / 2
        place(0)
        self.ypos = ypos
        self.nleaves = max(1, counter[0])
        self.maxdepth = max(depth.values()) or 1
        self.parent_char = {}
        for s in range(len(goto)):
            for c, t in goto[s].items():
                self.parent_char[t] = (s, c)

    def _xy(self, s, W, H):
        lab = max(self.app.mono.measure(p) for p in self.pats) * 0.75
        x = 30 + self.depth[s] * (W - 60 - lab) / max(self.maxdepth, 1)
        y = 25 + (self.ypos[s] + 0.5) * (H - 110) / self.nleaves
        return x, y

    def draw_trie(self):
        cv = self.cv_ac
        if not hasattr(self, "ac"):
            return
        cv.delete("all")
        W, H = max(cv.winfo_width(), 400), max(cv.winfo_height(), 250)
        ac = self.ac
        r = max(9, min(15, (W - 60) / max(self.maxdepth, 1) / 3.2, (H - 110) / self.nleaves / 2.6))
        cur = self.ac_cur["state"] if self.ac_cur else 0
        fails = set(self.ac_cur["fails"]) if self.ac_cur else set()
        hit_states = set()
        if self.ac_cur and self.ac_cur["matches"]:
            hit_states.add(cur)
            t = ac.dict_link[cur]
            while t:
                hit_states.add(t)
                t = ac.dict_link[t]
        # liên kết thất bại
        for s in range(1, ac.n_states):
            f = ac.fail[s]
            if f == 0 and not self.show_root_fail.get():
                continue
            x1, y1 = self._xy(s, W, H)
            x2, y2 = self._xy(f, W, H)
            midx, midy = (x1 + x2) / 2, (y1 + y2) / 2 - 30 - abs(x1 - x2) * 0.08
            col = "#dc2626" if s in fails else "#fca5a5"
            cv.create_line(x1, y1 - r, midx, midy, x2, y2 - r, smooth=True, dash=(4, 3), fill=col,
                           width=2 if s in fails else 1, arrow="last", arrowshape=(7, 8, 3))
        # cạnh goto
        for s in range(ac.n_states):
            for c, t in ac.goto[s].items():
                x1, y1 = self._xy(s, W, H)
                x2, y2 = self._xy(t, W, H)
                cv.create_line(x1 + r, y1, x2 - r, y2, fill="#94a3b8", width=1.5)
                cv.create_text((x1 + x2) / 2, (y1 + y2) / 2 - 8, text=c if c != " " else "␣",
                               font=self.app.mono_b, fill="#1e293b")
        # nút
        for s in range(ac.n_states):
            x, y = self._xy(s, W, H)
            isout = ac.out[s] != -1
            fill = "#fde047" if s == cur else ("#bbf7d0" if s in hit_states else ("#e0f2fe" if isout else "white"))
            if s in fails:
                fill = "#fecaca"
            cv.create_oval(x - r, y - r, x + r, y + r, fill=fill, outline="#1e3a8a",
                           width=3 if s == cur else 1.5)
            if isout:
                cv.create_oval(x - r + 3, y - r + 3, x + r - 3, y + r - 3, outline="#1e3a8a")
                if ac.goto[s]:
                    cv.create_text(x, y + r + 8, text=self.pats[ac.out[s]], font=tkfont.Font(size=8), fill="#0369a1")
                else:
                    cv.create_text(x + r + 4, y, text=self.pats[ac.out[s]], anchor="w", font=tkfont.Font(size=8, weight="bold"), fill="#0369a1")
            cv.create_text(x, y, text=str(s), font=tkfont.Font(size=8))
        # dải văn bản
        self._strip(cv, W, H - 62, self.ac_cur["i"] if self.ac_cur else -1, "#2563eb",
                    [(e - len(self.pats[p]) + 1, e) for e, p in self.ac_matches])
        cv.create_text(8, 8, anchor="nw", fill="#6b7280", font=tkfont.Font(size=8),
                       text="Nút vàng: trạng thái hiện tại • nút viền kép: kết thúc một mẫu • nét đứt đỏ: liên kết thất bại")

    def _strip(self, cv, W, y, cur, color, spans):
        n = len(self.text)
        cw = min(22, (W - 20) / max(n, 1))
        x0 = 10
        hl = set()
        for s, e in spans:
            hl.update(range(s, e + 1))
        fnt = self.app.mono_b if cw >= 12 else tkfont.Font(family=self.app.mono.actual("family"), size=8)
        for i, c in enumerate(self.text):
            x = x0 + i * cw
            fill = "#bbf7d0" if i in hl else ("#f1f5f9" if i > cur else "white")
            if i == cur:
                fill = "#fde047"
            cv.create_rectangle(x, y, x + cw, y + 24, fill=fill, outline="#cbd5e1")
            cv.create_text(x + cw / 2, y + 12, text=c if c != " " else "␣", font=fnt)
        if 0 <= cur < n:
            x = x0 + cur * cw + cw / 2
            cv.create_line(x, y + 40, x, y + 26, arrow="last", fill=color, width=3)
        return cw

    def draw_kmp(self):
        cv = self.cv_kmp
        if not hasattr(self, "pats"):
            return
        cv.delete("all")
        W, H = max(cv.winfo_width(), 400), max(cv.winfo_height(), 160)
        k = self.kmp_cur
        pid = k["pid"] if k else 0
        i = k["i"] if k else -1
        p = self.pats[pid]
        spans = [(e - len(self.pats[pp]) + 1, e) for e, pp in self.kmp_matches if pp == pid]
        cv.create_text(10, 8, anchor="nw", font=self.app.bold,
                       text=f"Lượt {pid + 1}/{len(self.pats)}: tìm mẫu \"{p}\"")
        # thanh các lượt
        bx = 10
        for j, pp in enumerate(self.pats):
            done = j < pid or (j == pid and self.kmp_done)
            col = "#fdba74" if done else ("#fed7aa" if j == pid else "#f1f5f9")
            w = max(40, self.app.mono.measure(pp) + 14)
            cv.create_rectangle(bx, 30, bx + w, 50, fill=col, outline="#ea580c" if j == pid else "#cbd5e1")
            cv.create_text(bx + w / 2, 40, text=pp, font=tkfont.Font(size=8))
            bx += w + 4
        cw = self._strip(cv, W, 62, i, "#ea580c", spans)
        # mẫu căn theo vị trí
        if k:
            q = k["q"]
            start = i - q + 1 if k["ok"] else i - q
            y = 108
            for j, c in enumerate(p):
                x = 10 + (start + j) * cw
                if j < q:
                    fill = "#bbf7d0"
                elif j == q and not k["ok"]:
                    fill = "#fecaca"
                else:
                    fill = "#fff7ed"
                if k["ok"] and j == q - 1:
                    fill = "#86efac"
                cv.create_rectangle(x, y, x + cw, y + 24, fill=fill, outline="#ea580c")
                cv.create_text(x + cw / 2, y + 12, text=c if c != " " else "␣", font=self.app.mono_b if cw >= 12 else None)
            # bảng pi
            y2 = y + 34
            cv.create_text(10, y2 + 10, anchor="w", text="π:", font=self.app.mono_b)
            for j, v in enumerate(k["pi"]):
                x = 40 + j * 24
                cv.create_rectangle(x, y2, x + 22, y2 + 20, fill="#f8fafc", outline="#cbd5e1")
                cv.create_text(x + 11, y2 + 10, text=f"{p[j] if p[j] != ' ' else '␣'}{v}", font=tkfont.Font(size=8))

    def update_info(self):
        n, kk = len(self.text), len(self.pats)
        t = self.ac_info
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", f"Nhịp đồng hồ: {self.tick}\n", "b")
        t.insert("end", f"Ký tự đã đọc : {self.ac_reads}/{n}\n")
        t.insert("end", f"Số lượt quét : 1\n")
        t.insert("end", f"Chuyển fail  : {self.ac_fails}\n")
        t.insert("end", f"Số trạng thái: {self.ac.n_states}\n")
        if self.ac_cur:
            c = self.ac_cur
            t.insert("end", f"\nĐọc '{c['c']}' (vị trí {c['i']}): ")
            if c["fails"]:
                t.insert("end", "fail " + "→".join(map(str, c["fails"] + [c["prev"]])) + " ", "r")
            t.insert("end", f"→ trạng thái {c['state']}\n")
            for e, p in c["matches"]:
                t.insert("end", f"  KHỚP \"{self.pats[p]}\" kết thúc tại {e}\n", "g")
        if self.ac_done:
            t.insert("end", f"\n✓ XONG sau {self.ac_done_at} nhịp\n", "g")
        t.insert("end", f"\nĐã khớp: {len(self.ac_matches)}\n", "b")
        for e, p in self.ac_matches[-8:]:
            t.insert("end", f"  ({e}, \"{self.pats[p]}\")\n")
        t.configure(state="disabled")

        t = self.kmp_info
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", f"Nhịp đồng hồ: {self.tick}\n", "b")
        t.insert("end", f"Ký tự đã đọc : {self.kmp_reads}/{kk * n}\n")
        lp = (self.kmp_cur["pid"] + 1) if self.kmp_cur else 0
        t.insert("end", f"Số lượt quét : {lp}/{kk}\n")
        t.insert("end", f"Phép so sánh : {self.kmp_comps}\n")
        if self.kmp_cur:
            c = self.kmp_cur
            t.insert("end", f"\nĐọc '{c['c']}' (vị trí {c['i']}): ")
            if c["fallbacks"]:
                t.insert("end", "lùi theo π " + "→".join(map(str, c["fallbacks"])) + " ", "r")
            t.insert("end", f"q = {c['q']}\n")
            if c["match"]:
                t.insert("end", f"  KHỚP \"{self.pats[c['pid']]}\" kết thúc tại {c['i']}\n", "g")
        if self.kmp_done:
            t.insert("end", f"\n✓ XONG sau {self.tick if not self.kmp_done_at else self.kmp_done_at} nhịp\n", "g")
        elif self.ac_done:
            remain = kk * n - self.kmp_reads
            t.insert("end", f"\nAC đã xong; KMP còn {remain} nhịp\n", "r")
        t.insert("end", f"\nĐã khớp: {len(self.kmp_matches)}\n", "b")
        t.configure(state="disabled")

    def step(self):
        if self.ac_done and self.kmp_done:
            self.playing = False
            self.btn_play.configure(text="▶ Chạy")
            return False
        self.tick += 1
        if not self.ac_done:
            try:
                self.ac_cur = next(self.ac_gen)
                self.ac_reads += 1
                self.ac_fails += len(self.ac_cur["fails"])
                self.ac_matches += self.ac_cur["matches"]
            except StopIteration:
                pass
            if self.ac_reads == len(self.text):
                self.ac_done = True
                self.ac_done_at = self.tick
        if not self.kmp_done:
            try:
                self.kmp_cur = next(self.kmp_gen)
                self.kmp_reads += 1
                self.kmp_comps += self.kmp_cur["comps"]
                if self.kmp_cur["match"]:
                    self.kmp_matches.append((self.kmp_cur["i"], self.kmp_cur["pid"]))
            except StopIteration:
                pass
            if self.kmp_reads == len(self.text) * len(self.pats):
                self.kmp_done = True
                self.kmp_done_at = self.tick
        self.draw_trie()
        self.draw_kmp()
        self.update_info()
        return True

    def toggle(self):
        self.playing = not self.playing
        self.btn_play.configure(text="⏸ Tạm dừng" if self.playing else "▶ Chạy")
        if self.playing:
            self._loop()

    def _loop(self):
        if not self.playing:
            return
        if not self.step():
            return
        self.frame.after(int(1000 / self.speed.get()), self._loop)

    def finish(self):
        self.playing = False
        self.btn_play.configure(text="▶ Chạy")
        guard = 0
        while not (self.ac_done and self.kmp_done) and guard < 100000:
            self.tick += 1
            guard += 1
            if not self.ac_done:
                self.ac_cur = next(self.ac_gen)
                self.ac_reads += 1
                self.ac_fails += len(self.ac_cur["fails"])
                self.ac_matches += self.ac_cur["matches"]
                if self.ac_reads == len(self.text):
                    self.ac_done, self.ac_done_at = True, self.tick
            if not self.kmp_done:
                self.kmp_cur = next(self.kmp_gen)
                self.kmp_reads += 1
                self.kmp_comps += self.kmp_cur["comps"]
                if self.kmp_cur["match"]:
                    self.kmp_matches.append((self.kmp_cur["i"], self.kmp_cur["pid"]))
                if self.kmp_reads == len(self.text) * len(self.pats):
                    self.kmp_done, self.kmp_done_at = True, self.tick
        self.draw_trie()
        self.draw_kmp()
        self.update_info()


# ================================================================== ③ Hiệu năng
class PerfTab:
    EXPS = {
        "E01 – Ảnh hưởng của kích thước log n (k = 105)": "E01",
        "E02 – Ảnh hưởng của số mẫu k": "E02",
        "E10 – Vùng ít mẫu và điểm hòa vốn (k = 1, 2, 3, 5)": "E10",
        "E04 – Ảnh hưởng của mật độ khớp z (k = 105)": "E04",
        "E05 – Thời gian xây dựng và bộ nhớ": "E05",
    }
    QUICK = {"E01": dict(values="0.05, 0.1, 0.2, 0.4", n="", kmp_max="", reps_kmp="1", reps_ac="3"),
             "E02": dict(values="1, 2, 5, 10, 50, 105, 250, 500, 1000, 10000", n="0.1", kmp_max="1000", reps_kmp="1", reps_ac="3"),
             "E10": dict(values="1, 2, 3, 5", n="0.5", kmp_max="", reps_kmp="15", reps_ac="15"),
             "E04": dict(values="0, 0.05, 0.2, 0.5, 1.0", n="0.2", kmp_max="", reps_kmp="1", reps_ac="3"),
             "E05": dict(values="105, 1000, 5000", n="", kmp_max="5000", reps_kmp="1", reps_ac="1")}
    FULL = {"E01": dict(values="0.25, 0.5, 1, 2, 4, 8", n="", kmp_max="", reps_kmp="3", reps_ac="5"),
            "E02": dict(values="1, 2, 3, 5, 10, 25, 50, 105, 250, 500, 1000, 2000, 5000, 10000", n="0.5", kmp_max="1000", reps_kmp="3", reps_ac="5"),
            "E10": dict(values="1, 2, 3, 5", n="0.5", kmp_max="", reps_kmp="15", reps_ac="15"),
            "E04": dict(values="0, 0.05, 0.2, 0.5, 1.0", n="1", kmp_max="", reps_kmp="3", reps_ac="5"),
            "E05": dict(values="105, 1000, 5000, 10000, 20000", n="", kmp_max="20000", reps_kmp="3", reps_ac="3")}
    DESC = {
        "E01": "Giữ 105 chữ ký, thay đổi dung lượng log (MB). D1 dự đoán thời gian quét tăng gần tuyến tính theo n. Đối chiếu Bảng 4.4.",
        "E02": "Giữ nguyên văn bản, tăng số mẫu k. D2 dự đoán thời gian AC tăng chậm hơn KMP nếu số kết quả ổn định. Bảng 4.5 chỉ có số đo KMP đến 1.000 mẫu.",
        "E10": "Đo xen kẽ theo cặp, kiểm định Wilcoxon và hiệu chỉnh Holm. Kiểm tra D5 bằng các mức k = 1, 2, 3, 5 của Bảng 4.6.",
        "E04": "Thay đổi tỉ lệ dòng tấn công với 105 chữ ký. Cùng với số lần khớp z, nội dung văn bản cũng thay đổi. Xem Bảng 4.7 và chi phí hậu xử lý ở Bảng 4.8.",
        "E05": "Đo thời gian và bộ nhớ đỉnh khi xây dựng với tracemalloc. So sánh KMP, AC và AC-DFA ở cùng số mẫu như Bảng 4.9.",
    }

    def __init__(self, app):
        self.app = app
        f = self.frame = ttk.Frame(app.nb, padding=6)
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="Kịch bản:").grid(row=0, column=0, sticky="w")
        self.exp = tk.StringVar(value=list(self.EXPS)[0])
        cb = ttk.Combobox(top, textvariable=self.exp, values=list(self.EXPS), width=52, state="readonly")
        cb.grid(row=0, column=1, sticky="w", padx=4)
        cb.bind("<<ComboboxSelected>>", lambda e: self.preset(False))
        ttk.Button(top, text="Cấu hình nhanh", command=lambda: self.preset(False)).grid(row=0, column=2, padx=2)
        ttk.Button(top, text="Cấu hình như tiểu luận (lâu)", command=lambda: self.preset(True)).grid(row=0, column=3, padx=2)
        self.v_values = tk.StringVar()
        self.v_n = tk.StringVar()
        self.v_kmpmax = tk.StringVar()
        self.v_rk = tk.StringVar()
        self.v_ra = tk.StringVar()
        prm = ttk.Frame(f)
        prm.pack(fill="x", pady=4)
        self.lbl_values = ttk.Label(prm, text="Giá trị:")
        self.lbl_values.pack(side="left")
        ttk.Entry(prm, textvariable=self.v_values, width=44).pack(side="left", padx=4)
        ttk.Label(prm, text="n (MB):").pack(side="left")
        ttk.Entry(prm, textvariable=self.v_n, width=6).pack(side="left", padx=4)
        ttk.Label(prm, text="KMP tối đa k:").pack(side="left")
        ttk.Entry(prm, textvariable=self.v_kmpmax, width=7).pack(side="left", padx=4)
        ttk.Label(prm, text="Số lần đo KMP:").pack(side="left")
        ttk.Entry(prm, textvariable=self.v_rk, width=4).pack(side="left", padx=4)
        ttk.Label(prm, text="AC:").pack(side="left")
        ttk.Entry(prm, textvariable=self.v_ra, width=4).pack(side="left", padx=4)
        self.use = {}
        for a in ["KMP", "AC", "AC-DFA"]:
            self.use[a] = tk.BooleanVar(value=True)
            ttk.Checkbutton(prm, text=a, variable=self.use[a]).pack(side="left", padx=3)
        self.thesis = tk.BooleanVar(value=True)
        ttk.Checkbutton(prm, text="Đối chiếu số liệu tiểu luận (nét đứt)", variable=self.thesis,
                        command=self.redraw).pack(side="left", padx=8)
        self.desc = tk.StringVar()
        ttk.Label(f, textvariable=self.desc, wraplength=1300, foreground="#374151").pack(fill="x")
        bf = ttk.Frame(f)
        bf.pack(fill="x", pady=4)
        ttk.Button(bf, text="▶  CHẠY THỰC NGHIỆM", style="Run.TButton", command=self.run).pack(side="left", ipadx=8, ipady=3)
        ttk.Button(bf, text="Dừng", command=app.cancel.set).pack(side="left", padx=6)
        self.logy = tk.BooleanVar(value=True)
        ttk.Checkbutton(bf, text="Trục y logarit", variable=self.logy, command=self.redraw).pack(side="left", padx=8)
        self.verdict = tk.StringVar()
        tk.Label(bf, textvariable=self.verdict, font=self.app.bold, fg="#1e3a8a").pack(side="left", padx=10)

        pw = ttk.PanedWindow(f, orient="horizontal")
        pw.pack(fill="both", expand=True)
        self.chart = Chart(pw)
        right = ttk.Frame(pw)
        pw.add(self.chart, weight=3)
        pw.add(right, weight=2)
        tfr, self.tv = make_tree(right, ("Thuật toán", "Biến", "Đo (demo)", "Tiểu luận", "Ghi chú"),
                                 (80, 60, 95, 95, 300), height=14)
        tfr.pack(fill="both", expand=True)
        lfr, self.log = scrolled_text(right, height=6, font=self.app.mono)
        lfr.pack(fill="both", expand=False, pady=(6, 0))
        self.rows = []
        self.preset(False)

    def code(self):
        return self.EXPS[self.exp.get()]

    def preset(self, full):
        c = self.code()
        p = (self.FULL if full else self.QUICK)[c]
        self.v_values.set(p["values"])
        self.v_n.set(p["n"])
        self.v_kmpmax.set(p["kmp_max"])
        self.v_rk.set(p["reps_kmp"])
        self.v_ra.set(p["reps_ac"])
        self.lbl_values.configure(text={"E01": "n (MB):", "E02": "k:", "E10": "k:", "E04": "Tỉ lệ tấn công:",
                                        "E05": "k:"}[c])
        self.desc.set(self.DESC[c])
        self.rows = []
        self.verdict.set("")
        for i in self.tv.get_children():
            self.tv.delete(i)
        self.redraw()

    def thesis_rows(self, c):
        if c == "E01":
            return [(r["algo"], float(r["n_MB"]), float(r["time_s"])) for r in read_csv("e01_vary_n.csv")]
        if c == "E02":
            return [(r["algo"], int(r["k"]), float(r["time_s"])) for r in read_csv("e02_vary_k.csv") if r["time_s"]]
        if c == "E10":
            return [(r["algo"], int(r["k"]), float(r["median_s"])) for r in read_csv("e10_small_k.csv")]
        if c == "E04":
            return [(r["algo"], float(r["attack_ratio"]), float(r["time_s"])) for r in read_csv("e04_match_density.csv")]
        if c == "E05":
            return [(r["algo"], int(r["k"]), float(r["build_peak_MB"])) for r in read_csv("e05_build_memory.csv")]
        return []

    def redraw(self):
        c = self.code()
        series = []
        rows = self.rows
        algos = ["KMP", "AC", "AC-DFA"]
        th = self.thesis_rows(c) if self.thesis.get() else []
        if th and c in ("E01", "E02", "E10", "E04", "E05"):
            if c not in ("E05",):
                th = [t for t in th if t[0] in algos]
        for a in algos:
            pts = [(x, y) for (aa, x, y, *_rest) in rows if aa == a]
            if pts:
                series.append((a, COL[a], pts, False))
        for a in algos + ["pyahocorasick"]:
            pts = [(x, y) for (aa, x, y) in th if aa == a]
            if pts and a in algos:
                series.append((a + " (tiểu luận)", COL[a], pts, True))
        xl = {"E01": "Kích thước log n (MB)", "E02": "Số mẫu k", "E10": "Số mẫu k",
              "E04": "Tỉ lệ dòng tấn công", "E05": "Số mẫu k"}[c]
        yl = "Bộ nhớ đỉnh khi xây dựng (MB)" if c == "E05" else "Thời gian quét (giây, trung vị)"
        nnote = f", n = {self.v_n.get()} MB" if self.v_n.get() else ""
        title = {"E01": "E01: thời gian quét theo kích thước log, k = 105",
                 "E02": f"E02: thời gian quét theo số mẫu k{nnote} (thang log hai trục)",
                 "E10": f"E10: vùng ít mẫu{nnote}",
                 "E04": f"E04: thời gian quét theo mật độ tấn công, k = 105{nnote}",
                 "E05": "E05: bộ nhớ đỉnh khi xây dựng theo k (tracemalloc)"}[c]
        if self.thesis.get() and c in ("E02", "E10", "E04"):
            tn = {"E02": "0.5", "E10": "0.5", "E04": "1"}[c]
            if self.v_n.get().strip() != tn:
                title += f"  •  nét đứt: tiểu luận đo ở n = {tn.replace('.', ',')} MB, so sánh xu hướng"
        self.chart.lines(series, title=title, xlabel=xl, ylabel=yl,
                         logx=(c in ("E02", "E05")), logy=self.logy.get())

    def _floats(self, s):
        return [float(x) for x in s.replace(";", ",").split(",") if x.strip()]

    def run(self):
        c = self.code()
        try:
            vals = self._floats(self.v_values.get())
            n = float(self.v_n.get()) if self.v_n.get().strip() else None
            kmax = int(float(self.v_kmpmax.get())) if self.v_kmpmax.get().strip() else None
            rk = max(1, int(self.v_rk.get()))
            ra = max(1, int(self.v_ra.get()))
        except ValueError:
            messagebox.showerror("Lỗi", "Tham số không hợp lệ")
            return
        invalid = (not vals or any(not math.isfinite(x) for x in vals) or len(set(vals)) != len(vals)
                   or (c in ("E02","E04","E10") and (n is None or not 0 < n <= 64))
                   or (c == "E04" and any(not 0 <= x <= 1 for x in vals))
                   or (c == "E01" and any(not 0 < x <= 64 for x in vals))
                   or (c in ("E02","E05","E10") and any(not x.is_integer() or not 1 <= x <= 20000 for x in vals))
                   or max(rk,ra) > 100 or (kmax is not None and kmax < 1))
        if invalid:
            messagebox.showerror("Dữ liệu", "Kiểm tra các giá trị khác nhau, 0 < n ≤ 64 MB, 1 ≤ k ≤ 20.000, tỉ lệ 0–1 và số lần đo 1–100.")
            return
        vals.sort()
        algos = [a for a in ["KMP", "AC", "AC-DFA"] if self.use[a].get()]
        if not algos or (c == "E10" and not {"AC", "KMP"}.issubset(algos)):
            messagebox.showerror("Thiếu thuật toán", "Chọn thuật toán cần đo. E10 yêu cầu KMP và AC.")
            return
        if c == "E10":
            algos = [a for a in algos if a in ("KMP", "AC")]
        cancel = self.app.cancel
        self.rows = []
        for i in self.tv.get_children():
            self.tv.delete(i)
        self.log.delete("1.0", "end")
        thesis = {(a, x): y for a, x, y in self.thesis_rows(c)}

        def emit(prog, algo, x, y, note=""):
            prog(None, (algo, x, y, note))

        def work(prog):
            out = {}
            if c == "E01":
                pats = scaled_patterns(105)
                ms = {a: ALGO_CLS[a](pats) for a in algos}
                for s in vals:
                    prog(f"E01: tạo văn bản {s} MB…")
                    text = corpus(int(s * MB))
                    for a in algos:
                        if cancel.is_set():
                            return out
                        prog(f"E01: {a}, n = {s} MB…")
                        ts = []
                        for _ in range(rk if a == "KMP" else ra):
                            t0 = time.perf_counter()
                            r = ms[a].search(text)
                            ts.append(time.perf_counter() - t0)
                        med = statistics.median(ts)
                        emit(prog, a, s, med, f"{fmt_num(s / med, 2)} MB/s, z={len(r)}")
            elif c == "E02":
                text = corpus(int(n * MB))
                for k in vals:
                    k = int(k)
                    pats = scaled_patterns(k)
                    for a in algos:
                        if cancel.is_set():
                            return out
                        if a == "KMP" and kmax and k > kmax:
                            continue
                        prog(f"E02: {a}, k = {k}…")
                        builds = []
                        for _ in range(3):
                            m = None
                            t0 = time.perf_counter()
                            m = ALGO_CLS[a](pats)
                            builds.append(time.perf_counter() - t0)
                        bt = statistics.median(builds)
                        ts = []
                        for _ in range(rk if a == "KMP" else ra):
                            t0 = time.perf_counter()
                            m.search(text)
                            ts.append(time.perf_counter() - t0)
                        emit(prog, a, k, statistics.median(ts), f"xây dựng {fmt_num(bt * 1000, 2)} ms")
            elif c == "E10":
                text = corpus(int(n * MB))
                reps = max(rk, ra)
                measurements = []
                for k in vals:
                    k = int(k)
                    pats = scaled_patterns(k)
                    ms = {a: ALGO_CLS[a](pats) for a in ("KMP", "AC")}
                    ts = {a: [] for a in ms}
                    for r in range(reps):
                        if cancel.is_set():
                            return out
                        prog(f"E10: k = {k}, lần đo {r + 1}/{reps}…")
                        order = list(ms.items()) if r % 2 == 0 else list(reversed(list(ms.items())))
                        for a, m in order:
                            t0 = time.perf_counter()
                            m.search(text)
                            ts[a].append(time.perf_counter() - t0)
                    _, p = signed_rank(ts["KMP"], ts["AC"])
                    mk, ma = statistics.median(ts["KMP"]), statistics.median(ts["AC"])
                    measurements.append((k, mk, ma, p))
                adjusted = holm([r[3] for r in measurements])
                for (k, mk, ma, p), adj in zip(measurements, adjusted):
                    concl = ("chưa đủ bằng chứng" if adj >= .05 else ("KMP nhanh hơn" if mk < ma else "AC nhanh hơn"))
                    pstr = format(adj, ".3g").replace(".", ",")
                    emit(prog, "KMP", k, mk, f"KMP/AC = {fmt_num(mk / ma, 2)}  •  p Holm = {pstr}  •  {concl}")
                    emit(prog, "AC", k, ma, f"{reps} cặp đo")
            elif c == "E04":
                pats = scaled_patterns(105)
                ms = {a: ALGO_CLS[a](pats) for a in algos}
                for ratio in vals:
                    prog(f"E04: tạo văn bản tỉ lệ tấn công {ratio}…")
                    text = corpus(int(n * MB), attack_ratio=ratio, seed=11)
                    for a in algos:
                        if cancel.is_set():
                            return out
                        prog(f"E04: {a}, tỉ lệ {ratio}…")
                        ts = []
                        for _ in range(rk if a == "KMP" else ra):
                            t0 = time.perf_counter()
                            r = ms[a].search(text)
                            ts.append(time.perf_counter() - t0)
                        emit(prog, a, ratio, statistics.median(ts), f"z = {fmt_num(len(r))}")
            elif c == "E05":
                for k in vals:
                    k = int(k)
                    pats = scaled_patterns(k)
                    for a in algos:
                        if cancel.is_set():
                            return out
                        if a != "AC" and kmax and k > kmax:
                            continue
                        prog(f"E05: xây dựng {a}, k = {k}…")
                        times, peaks = [], []
                        repeats = rk if a == "KMP" else ra
                        for _ in range(repeats):
                            if cancel.is_set():
                                return out
                            m = None
                            tracemalloc.start()
                            try:
                                t0 = time.perf_counter()
                                m = ALGO_CLS[a](pats)
                                times.append(time.perf_counter()-t0)
                                peaks.append(tracemalloc.get_traced_memory()[1])
                            finally:
                                tracemalloc.stop()
                        st = getattr(m, "n_states", None)
                        emit(prog, a, k, statistics.median(peaks)/MB,
                             f"Trung vị {repeats} lần • dựng {fmt_time(statistics.median(times))}"
                             + (f" • {fmt_num(st)} trạng thái" if st else ""))
            return out

        def on_prog(p):
            a, x, y, note = p
            self.rows.append((a, x, y, note))
            tv = thesis.get((a, int(x) if c in ("E02", "E10", "E05") else x))
            unit = " MB" if c == "E05" else " s"
            self.tv.insert("", "end", values=(a, fmt_num(x, 2) if isinstance(x, float) and not x.is_integer() else fmt_num(int(x)),
                                              fmt_num(y, 4) + unit, (fmt_num(tv, 4) + unit) if tv is not None else "–", note))
            self.tv.yview_moveto(1)
            self.log.insert("end", f"{a:7s} x={x:<8g} y={y:.5f}  {note}\n")
            self.log.see("end")
            self.redraw()

        def done(_):
            self.redraw()
            self.verdict.set(self.summary(c))

        self.app.run_bg(f"Đang chạy {c}…", work, done, on_prog)

    def summary(self, c):
        rows = self.rows
        d = {}
        for a, x, y, _ in rows:
            d[(a, x)] = y
        xs = sorted({x for _, x, _, _ in rows})
        if c in ("E01", "E02", "E04") and xs:
            ratios = [d[("KMP", x)] / d[("AC", x)] for x in xs if ("KMP", x) in d and ("AC", x) in d]
            if ratios:
                return f"KMP/AC từ {fmt_num(min(ratios), 1)}× đến {fmt_num(max(ratios), 1)}×"
        if not xs:
            return "Chưa có kết quả."
        if c == "E10":
            for x in xs:
                if ("KMP", x) in d and ("AC", x) in d and d[("KMP", x)] > d[("AC", x)]:
                    return f"Trung vị AC thấp hơn lần đầu tại k = {int(x)} trong các mức đã thử. Xem p Holm ở cột ghi chú."
            return "KMP nhanh hơn trên mọi k đã đo"
        if c == "E05" and xs:
            pairs = [x for x in xs if ("AC-DFA",x) in d and d.get(("AC",x),0)>0]
            if pairs:
                x = pairs[-1]
                ratio = d["AC-DFA",x]/d["AC",x]
                return f"k = {int(x)}  •  Tỉ số bộ nhớ đỉnh AC-DFA/AC = {fmt_num(ratio,2)}"
            return "Bộ nhớ đỉnh trong pha xây dựng."
        return ""


# ================================================================== ④ Phát hiện
class DetectTab:
    VARIANTS = ["plain", "urlenc", "double_urlenc", "mixed_case", "odd_space", "sql_comment"]
    VAR_VI = {"plain": "nguyên bản", "urlenc": "mã hóa URL", "double_urlenc": "URL kép",
              "mixed_case": "hoa/thường", "odd_space": "khoảng trắng", "sql_comment": "chú thích SQL"}
    GROUPS = ["sqli", "xss", "traversal", "cmdi", "scanner", "sensitive"]

    def __init__(self, app):
        self.app = app
        f = self.frame = ttk.Frame(app.nb, padding=6)
        top = ttk.Frame(f)
        top.pack(fill="x")
        self.mode = tk.StringVar(value="E08")
        switch = ttk.Frame(top)
        switch.grid(row=0, column=3, rowspan=2, padx=(10,0))
        ttk.Button(switch, text="E08 • HTTP tổng hợp", command=lambda: self.choose(False)).pack(fill="x")
        ttk.Button(switch, text="E11 • CSIC 2010", command=lambda: self.choose(True)).pack(fill="x")
        self.log_path = tk.StringVar(value=os.path.join(DATA, "http_access_labeled.log"))
        self.lab_path = tk.StringVar(value=os.path.join(DATA, "http_access_labeled_labels.csv"))
        ttk.Label(top, text="Log:").grid(row=0, column=0, sticky="w")
        ttk.Entry(top, textvariable=self.log_path, width=90).grid(row=0, column=1, sticky="we", padx=4)
        ttk.Button(top, text="Chọn…", command=lambda: self._pick(self.log_path)).grid(row=0, column=2)
        ttk.Label(top, text="Nhãn (CSV: line_no,label[,variant]):").grid(row=1, column=0, sticky="w")
        ttk.Entry(top, textvariable=self.lab_path, width=90).grid(row=1, column=1, sticky="we", padx=4)
        ttk.Button(top, text="Chọn…", command=lambda: self._pick(self.lab_path)).grid(row=1, column=2)
        top.columnconfigure(1, weight=1)
        bf = ttk.Frame(f)
        bf.pack(fill="x", pady=4)
        ttk.Label(bf, text="Bộ so khớp:").pack(side="left")
        self.algo = tk.StringVar(value="AC")
        ttk.Combobox(bf, textvariable=self.algo, values=["AC", "AC-DFA", "KMP"], width=8, state="readonly").pack(side="left", padx=4)
        ttk.Label(bf, text="105 chữ ký   •   TP theo dòng khi khớp ít nhất một chữ ký   •   Quét 5 lần mỗi chế độ").pack(side="left", padx=6)
        ttk.Button(bf, text="▶  CHẠY PHÁT HIỆN", style="Run.TButton", command=self.run).pack(side="right", ipadx=8, ipady=3)

        ttk.Button(bf, text="Dừng", command=app.cancel.set).pack(side="right", padx=4)
        body = ttk.PanedWindow(f, orient="horizontal")
        body.pack(fill="both", expand=True)
        L = ttk.Frame(body)
        R = ttk.Frame(body)
        body.add(L, weight=1)
        body.add(R, weight=1)
        self.cm = tk.Canvas(L, bg="white", height=198, highlightthickness=0)
        self.cm.pack(fill="x")
        self.last_cm = None
        self.cm.bind("<Configure>", lambda e: self.draw_cm(*self.last_cm) if self.last_cm else None)
        self.ch_metric = Chart(L, height=170)
        self.ch_metric.pack(fill="both", expand=True, pady=4)
        nb = ttk.Notebook(L)
        nb.pack(fill="both", expand=True)
        fp = ttk.Frame(nb)
        nb.add(fp, text="Báo động nhầm")
        fr, self.tv_fp = make_tree(fp, ("Chữ ký", "Nhóm", "Số dòng FP", "Ví dụ"), (110, 80, 90, 400), height=5)
        fr.pack(fill="both", expand=True)
        fn = ttk.Frame(nb)
        nb.add(fn, text="Bỏ sót sau chuẩn hóa")
        fr2, self.txt_fn = scrolled_text(fn, height=5, font=self.app.mono)
        fr2.pack(fill="both", expand=True)
        wrong = ttk.Frame(nb)
        nb.add(wrong, text="Kiểm tra nhóm")
        pane, self.wrong_rows = make_tree(wrong, ("Dòng","Nhãn","Dự đoán","Chữ ký","Mức quy ước","Mức báo"),
                                           (53,64,80,126,95,76),height=5)
        pane.pack(fill="both", expand=True)
        self.ch_var = Chart(R, height=240)
        self.ch_var.pack(fill="both", expand=True)
        self.ch_grp = Chart(R, height=210)
        self.ch_grp.pack(fill="both", expand=True, pady=4)
        self.note = tk.StringVar(value="Bấm ▶ CHẠY PHÁT HIỆN để tái hiện Bảng 4.11 và Hình 4.4.")
        tk.Label(R, textvariable=self.note, fg="#1e3a8a", justify="left", wraplength=640, anchor="w").pack(fill="x")
        self.ch_metric.clear()

    def choose(self, csic):
        self.mode.set("E11" if csic else "E08")
        self.log_path.set(os.path.join(DATA, "csic_database.csv" if csic else "http_access_labeled.log"))
        self.lab_path.set("" if csic else os.path.join(DATA,"http_access_labeled_labels.csv"))
        self.note.set("Bấm Chạy phát hiện để cập nhật kết quả cho " + self.mode.get() + ".")

    def _pick(self, var):
        path = filedialog.askopenfilename()
        if path:
            var.set(path)
            if var is self.log_path:
                self.lab_path.set("")

    def run(self):
        logp, labp, algo = self.log_path.get().strip(), self.lab_path.get().strip(), self.algo.get()
        if not os.path.isfile(logp) or (labp and not os.path.isfile(labp)):
            messagebox.showerror("Dữ liệu", "Kiểm tra lại đường dẫn log và tệp nhãn.")
            return
        csic = os.path.basename(logp).lower() == "csic_database.csv"
        mode_name = "E11" if csic else ("E08" if os.path.abspath(logp) ==
            os.path.abspath(os.path.join(DATA,"http_access_labeled.log")) else "Tệp riêng")
        if algo == "KMP" and os.path.getsize(logp)>1000000:
            if not messagebox.askyesno("Thời gian quét", "KMP đo 5 lần cho mỗi chế độ trên 105 mẫu. Tác vụ có thể mất vài phút. Tiếp tục?"):
                return
        def work(prog):
            if csic:
                rows = read_csv_version(logp)
                lines = [x for x,_ in rows]
                labels = [dict(label=lab,variant="-") for _,lab in rows]
            else:
                lines = read_lines(logp)
                labels = read_labels(labp,len(lines)) if labp else []
            if not lines:
                raise ValueError("Tệp không chứa dòng dữ liệu nào.")
            m = ALGO_CLS[algo]([s[1] for s in SIGS])
            res = {}
            for mode, fn in (("normalized", normalize), ("raw", raw)):
                nl = [fn(l) for l in lines]
                text = "\n".join(nl)
                starts, pos = [], 0
                for line in nl:
                    starts.append(pos)
                    pos += len(line)+1
                times = []
                for j in range(5):
                    if self.app.cancel.is_set():
                        return None
                    status = "có chuẩn hóa" if mode=="normalized" else "không chuẩn hóa"
                    prog(f"{mode_name} • {algo} • {status} • lượt {j+1}/5")
                    out = None
                    t0 = time.perf_counter()
                    out = m.search(text)
                    times.append(time.perf_counter()-t0)
                hits = {}
                for end, pid in out:
                    hits.setdefault(bisect_right(starts,end)-1,set()).add(pid)
                group, errors = group_report(labels, hits, SIGS, mode)
                res[mode] = dict(hits=hits, scan=statistics.median(times), z=len(out), nl=nl, group=group, errors=errors)
            return dict(lines=lines, labels=labels, res=res, dataset=mode_name, algo=algo)
        self.app.run_bg("Đang đọc dữ liệu…", work, self.show)

    def show(self, d):
        if not d:
            return
        lines, rows, res, dataset = d["lines"], d["labels"], d["res"], d["dataset"]
        N, has_lab = len(lines), bool(rows)
        stats = {}
        for mode, result in res.items():
            hits = result["hits"]
            tp = sum(row["label"]!="normal" and i in hits for i,row in enumerate(rows))
            fp = len(hits)-tp
            fn = sum(r["label"]!="normal" for r in rows)-tp
            stats[mode]=dict(tp=tp,fp=fp,fn=fn,tn=N-tp-fp-fn,p=tp/max(1,tp+fp),
                             r=tp/max(1,tp+fn),f1=2*tp/max(1,2*tp+fp+fn),
                             scan=result["scan"],flagged=len(hits))
        self.last_result = stats
        self.draw_cm(stats,has_lab,N)
        for tv in (self.tv_fp,self.wrong_rows):
            tv.delete(*tv.get_children())
        self.txt_fn.delete("1.0","end")
        self.ch_metric.clear("Chọn tệp nhãn để xem chỉ số")
        self.ch_grp.clear()
        self.ch_var.clear()
        s, r = stats["normalized"], stats["raw"]
        note = f"{dataset} • {d['algo']} • {fmt_num(N)} dòng • Trung vị 5 lần quét sau chuẩn hóa: {fmt_time(s['scan'])}"
        if not has_lab:
            self.note.set(note+f"\nCảnh báo sau chuẩn hóa: {s['flagged']}. Trước chuẩn hóa: {r['flagged']}.")
            return
        options = [("raw","Không chuẩn hóa","#94a3b8"),("normalized","Có chuẩn hóa","#2563eb")]
        self.ch_metric.grouped_bars(["Precision","Recall","F1"],
            [(name,color,[stats[m][k] for k in ("p","r","f1")]) for m,name,color in options],
            title=f"{dataset} • Đánh giá theo dòng", ymax=1.,fmt=lambda x: fmt_num(100*x,1)+"%")
        groups = res["normalized"]["group"]
        if dataset=="E11":
            self.ch_var.grouped_bars(["Phát hiện (TP)", "Bỏ sót (FN)"],
                [(name,color,[stats[m]["tp"],stats[m]["fn"]]) for m,name,color in options],
                title="CSIC 2010 • Yêu cầu bất thường",fmt=lambda x:fmt_num(int(x)))
            self.ch_grp.clear("CSIC chỉ có nhãn bình thường / bất thường.\nKhông đủ nhãn để chấm đúng nhóm tấn công.")
        elif groups:
            vs=[v for v in self.VARIANTS if any(row["label"]!="normal" and row["variant"]==v for row in rows)]
            if vs:
                idx=[[i for i,row in enumerate(rows) if row["label"]!="normal" and row["variant"]==v] for v in vs]
                self.ch_var.grouped_bars([self.VAR_VI[v]+"\n"+str(len(ii)) for v,ii in zip(vs,idx)],
                    [(name,color,[sum(i in res[m]["hits"] for i in ii)/len(ii) for ii in idx]) for m,name,color in options],
                    title="Recall theo biến thể và số dòng có nhãn",ymax=1.)
            bars=[("Có cảnh báo","#2563eb",[x["recall"] for x in groups])]
            if all(x["group_recall"]!="" for x in groups):
                bars.append(("Đúng nhóm","#0d9488",[x["group_recall"] for x in groups]))
            self.ch_grp.grouped_bars([x["group"] for x in groups],bars,
                                     title="Theo nhãn gốc sau chuẩn hóa", ymax=1.)
            cmd = next((x for x in groups if x["group"]=="cmdi"),None)
            if cmd:
                note+=f"\ncmdi: {cmd['detected']}/{cmd['attacks']} có cảnh báo, {cmd['correct_group']} đúng nhóm ({fmt_num(100*cmd['group_recall'],2)}%)."
            for e in res["normalized"]["errors"][:500]:
                self.wrong_rows.insert("", "end", values=tuple(e[k] for k in ("line_no","label","predicted","signature_ids","expected_severity","max_severity")))
        note+=f"\nRecall {fmt_num(100*r['r'],2)}% → {fmt_num(100*s['r'],2)}%     F1 {fmt_num(100*r['f1'],2)}% → {fmt_num(100*s['f1'],2)}%"
        if dataset in ("E08","E11"):
            ref=read_csv("e11_csic_detection.csv" if dataset=="E11" else "e08_detection_summary.csv")
            if len(ref)==2:
                ok=all(int(row[k.upper()])==stats[row["mode"]][k] for row in ref for k in ("tp","fp","fn","tn"))
                note += "\n"+("✓ Hai ma trận trùng báo cáo." if ok else "Số đếm khác báo cáo.")
        self.note.set(note)
        hits=res["normalized"]["hits"]
        cnt, ex = {}, {}
        for i, ids in hits.items():
            if rows[i]["label"]=="normal":
                for j in ids:
                    cnt[j] = cnt.get(j,0)+1
                    ex.setdefault(j,lines[i][:200])
        for j in sorted(cnt,key=cnt.get,reverse=True):
            self.tv_fp.insert("","end",values=(SIGS[j][1],SIGS[j][2],cnt[j],ex[j]))
        missed=[i for i,row in enumerate(rows) if row["label"]!="normal" and i not in hits]
        for i in missed[:300]:
            self.txt_fn.insert("end",f"{i+1:>6} [{rows[i]['label']}] {res['normalized']['nl'][i][:200]}\n")
        if len(missed)>300:
            self.txt_fn.insert("end",f"Hiển thị 300 trong {fmt_num(len(missed))} dòng bị bỏ sót.")

    def draw_cm(self, stats, has_lab, N):
        cv = self.cm
        cv.delete("all")
        self.last_cm = (stats, has_lab, N)
        W = max(cv.winfo_width(), 450)
        if not has_lab:
            return
        bw = (W - 40) / 2
        for k, (mode, title, col) in enumerate([("normalized", "CÓ chuẩn hóa", "#2563eb"),
                                                ("raw", "KHÔNG chuẩn hóa", "#f97316")]):
            s = stats[mode]
            x0 = 15 + k * (bw + 10)
            cv.create_text(x0 + bw / 2, 14, text=f"Ma trận nhầm lẫn – {title}", font=self.app.bold, fill=col)
            cells = [("TP", s["tp"], "#bbf7d0"), ("FN", s["fn"], "#fecaca"),
                     ("FP", s["fp"], "#fed7aa"), ("TN", s["tn"], "#e5e7eb")]
            cw, chh = (bw - 115) / 2, 62
            cv.create_text(x0 + 115 + cw / 2, 36, text="Dự đoán: tấn công", font=tkfont.Font(size=8))
            cv.create_text(x0 + 115 + cw * 1.5, 36, text="Dự đoán: bình thường", font=tkfont.Font(size=8))
            cv.create_text(x0 + 56, 48 + chh / 2, text="Thực: tấn công", font=tkfont.Font(size=8))
            cv.create_text(x0 + 56, 48 + chh * 1.5, text="Thực: bình thường", font=tkfont.Font(size=8))
            order = [cells[0], cells[1], cells[2], cells[3]]
            for j, (lab, v, c) in enumerate(order):
                cx = x0 + 115 + (j % 2) * cw
                cy = 46 + (j // 2) * chh
                cv.create_rectangle(cx, cy, cx + cw - 3, cy + chh - 3, fill=c, outline="")
                cv.create_text(cx + cw / 2, cy + 20, text=fmt_num(v), font=self.app.big)
                cv.create_text(cx + cw / 2, cy + 42, text=lab, font=tkfont.Font(size=8))
            cv.create_text(x0 + bw / 2, 46 + 2 * chh + 18,
                           text=f"P = {s['p'] * 100:.2f}%   R = {s['r'] * 100:.2f}%   F1 = {s['f1'] * 100:.2f}%".replace(".", ","),
                           font=self.app.bold)


def main():
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
    root = tk.Tk()
    if "--selftest" in sys.argv:
        root.withdraw()
    try:
        root.tk.call("tk", "scaling", max(1.0, root.winfo_fpixels("1i") / 72.0))
    except tk.TclError:
        pass
    app = App(root)
    if "--selftest" in sys.argv:
        app.tab_step.finish()
        t = app.tab_step
        if sorted(t.ac_matches) != sorted(t.kmp_matches) or len(t.ac_matches) != 3 or len(app.nb.tabs()) != 4:
            raise RuntimeError("Kiểm tra demo thất bại")
        root.destroy()
        return
    if sys.platform == "darwin":
        root.lift()
        root.attributes("-topmost", True)
        root.after(600, lambda: root.attributes("-topmost", False))
        root.focus_force()
    root.mainloop()


if __name__ == "__main__":
    main()
