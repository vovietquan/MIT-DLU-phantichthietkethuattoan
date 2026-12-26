"""Chạy các kịch bản thực nghiệm E00–E11 và ghi kết quả CSV vào thư mục results/.

Cách dùng:  python src/bench.py [--quick] [--only E01,E02]
"""
import argparse, csv, json, os, platform, random, statistics, sys, time, tracemalloc
from bisect import bisect_right

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from matchers import KMPMulti, AhoCorasick, AhoCorasickDFA          # noqa: E402
from signatures import base_signatures, scaled_patterns              # noqa: E402
from evaluation import group_report, read_labels
from normalize import normalize, raw                                 # noqa: E402
import datagen                                                       # noqa: E402

ROOT = os.path.dirname(HERE)
RES = os.environ.get("AK_RESULTS") or os.path.join(ROOT, "results")
DATA = os.path.join(ROOT, "data")
MB = 1_000_000

try:
    import ahocorasick as pyac
except ImportError:
    pyac = None


RAW = []   # mọi lần đo riêng lẻ -> results/raw_timings.csv


def timed(fn, reps, tag=None):
    """Đo fn() reps lần, trả về (trung vị, các lần đo, kết quả). tag: dict mô tả cấu hình."""
    ts, out = [], None
    for r in range(reps):
        out = None  # giải phóng kết quả cũ bên ngoài khoảng đo
        t0 = time.perf_counter()
        out = fn()
        ts.append(time.perf_counter() - t0)
        if tag is not None:
            RAW.append({**tag, "rep": r + 1, "time_s": round(ts[-1], 9)})
    return statistics.median(ts), ts, out


def tagstr(**kw):
    return {"experiment": kw.pop("exp"), "algo": kw.pop("algo"),
            "config": ";".join(f"{a}={b}" for a, b in kw.items())}


def build_measure(cls, pats):
    tracemalloc.start()
    t0 = time.perf_counter()
    m = cls(pats)
    bt = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return m, bt, peak


def write_csv(name, rows):
    if not rows:
        return
    path = os.path.join(RES, name)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("  ->", os.path.basename(path), flush=True)


_corpus_cache = {}


def corpus(n_bytes, attack_ratio=0.05, seed=2026):
    """Văn bản đã chuẩn hóa dài khoảng n_bytes ký tự (các dòng nối bằng '\\n')."""
    key = (attack_ratio, seed)
    if key not in _corpus_cache:
        rows = datagen.generate(60000, attack_ratio, seed)
        _corpus_cache[key] = "\n".join(normalize(l) for l, _, _ in rows)
    base = _corpus_cache[key]
    reps = n_bytes // len(base) + 1
    return (base * reps)[:n_bytes] if reps > 1 else base[:n_bytes]


def pyac_search(A, text):
    return sorted((end, pid) for end, ids in A.iter(text) for pid in ids)


def make_pyac(pats):
    A = pyac.Automaton()
    ids = {}
    for i, p in enumerate(pats):
        ids.setdefault(p, []).append(i)
    for p, group in ids.items():
        A.add_word(p, group)
    A.make_automaton()
    return A


# ------------------------------------------------------------------ E00
def e00():
    import importlib.util
    spec = importlib.util.spec_from_file_location("tc", os.path.join(ROOT, "tests", "test_correctness.py"))
    tc = importlib.util.module_from_spec(spec); spec.loader.exec_module(tc)
    cases, z = tc.run()
    text = corpus(2 * MB)
    pats = scaled_patterns(105)
    r_kmp = KMPMulti(pats).search(text)
    r_ac = AhoCorasick(pats).search(text)
    r_dfa = AhoCorasickDFA(pats).search(text)
    r_py = pyac_search(make_pyac(pats), text) if pyac else None
    if not (r_kmp == r_ac == r_dfa and (r_py is None or r_py == r_ac)):
        raise AssertionError("Kết quả E00 không trùng khớp")
    rows = [{"check": "random_vs_naive", "cases": cases, "matches": z, "agree": True},
            {"check": "http_log_2MB_k105", "cases": 1, "matches": len(r_ac),
             "agree": True}]
    write_csv("e00_correctness.csv", rows)


# ------------------------------------------------------------------ E01: tăng n
def e01(quick):
    pats = scaled_patterns(105)
    sizes = [0.25, 0.5, 1, 2, 4, 8] if not quick else [0.25, 0.5]
    rows = []
    algos = [("KMP", KMPMulti), ("AC", AhoCorasick), ("AC-DFA", AhoCorasickDFA)]
    for s in sizes:
        text = corpus(int(s * MB))
        for name, cls in algos:
            m = cls(pats)
            reps = 3 if name == "KMP" else 5
            med, ts, out = timed(lambda: m.search(text), reps, tagstr(exp="E01", algo=name, n_MB=s, k=len(pats)))
            rows.append({"algo": name, "n_MB": s, "k": len(pats), "time_s": round(med, 4),
                         "throughput_MBps": round(s / med, 3), "matches": len(out), "reps": reps})
            print("E01", rows[-1], flush=True)
        if pyac:
            A = make_pyac(pats)
            med, _, out = timed(lambda: pyac_search(A, text), 5, tagstr(exp="E01", algo="pyahocorasick", n_MB=s, k=len(pats)))
            rows.append({"algo": "pyahocorasick", "n_MB": s, "k": len(pats), "time_s": round(med, 4),
                         "throughput_MBps": round(s / med, 3), "matches": len(out), "reps": 5})
    write_csv("e01_vary_n.csv", rows)


# ------------------------------------------------------------------ E02: tăng k
def e02(quick):
    text = corpus(int(0.5 * MB))
    ks = [1, 2, 3, 5, 10, 25, 50, 105, 250, 500, 1000, 2000, 5000, 10000] if not quick else [1, 10, 50, 105]
    rows = []
    for k in ks:
        pats = scaled_patterns(k)
        for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick), ("AC-DFA", AhoCorasickDFA)]:
            if name == "KMP" and k > 1000:
                continue
            _, bts, m = timed(lambda: cls(pats), 3, tagstr(exp="E02-build", algo=name, k=k, n_MB=0.5))
            reps = 3 if name == "KMP" else 5
            med, _, out = timed(lambda: m.search(text), reps, tagstr(exp="E02", algo=name, k=k, n_MB=0.5))
            rows.append({"algo": name, "k": k, "m_total": sum(map(len, pats)), "n_MB": 0.5,
                         "build_ms": round(statistics.median(bts) * 1000, 3),
                         "time_s": round(med, 4), "matches": len(out), "reps": reps})
            print("E02", rows[-1], flush=True)
        if pyac:
            A = make_pyac(pats)
            med, _, out = timed(lambda: pyac_search(A, text), 5, tagstr(exp="E02", algo="pyahocorasick", k=k, n_MB=0.5))
            rows.append({"algo": "pyahocorasick", "k": k, "m_total": sum(map(len, pats)), "n_MB": 0.5,
                         "build_ms": "", "time_s": round(med, 4), "matches": len(out), "reps": 5})
    write_csv("e02_vary_k.csv", rows)


# ------------------------------------------------------------------ E03: độ dài mẫu
def e03(quick):
    text = corpus(int(0.5 * MB))
    rows = []
    for L in ([4, 8, 16, 32, 64] if not quick else [4, 16]):
        rng = random.Random(L)
        # lấy k=100 chuỗi con thật của văn bản -> mỗi mẫu đều khớp ít nhất một lần
        pats = []
        while len(pats) < 100:
            i = rng.randrange(0, len(text) - L)
            p = text[i:i + L]
            if "\n" not in p and p not in pats:
                pats.append(p)
        for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick)]:
            m, bt, peak = build_measure(cls, pats)
            RAW.append({**tagstr(exp="E03-build", algo=name, pattern_len=L, k=100),
                        "rep": 1, "time_s": round(bt, 9), "peak_MB": round(peak / MB, 6)})
            med, _, out = timed(lambda: m.search(text), 3, tagstr(exp="E03", algo=name, pattern_len=L, k=100))
            rows.append({"algo": name, "pattern_len": L, "k": 100, "build_ms": round(bt * 1000, 3),
                         "time_s": round(med, 4), "matches": len(out),
                         "states": getattr(m, "n_states", ""), "build_peak_KB": round(peak / 1024, 1)})
            print("E03", rows[-1], flush=True)
    write_csv("e03_pattern_len.csv", rows)
    # Tách ảnh hưởng của z. Cùng văn bản, 100 điểm neo duy nhất cho cả 5 độ dài.
    buf = list(text)
    offsets = list(range(0, len(text), 5000))
    assert len(offsets) == 100 and "\x01" not in text
    for i, offset in enumerate(offsets):
        buf[offset:offset+64] = f"\x01{i:03d}" + "x"*60
    controlled = "".join(buf)
    control = []
    for length in ([4, 16] if quick else [4, 8, 16, 32, 64]):
        pats = [controlled[i:i+length] for i in offsets]
        expected = [(i+length-1, j) for j, i in enumerate(offsets)]
        for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick)]:
            m = cls(pats)
            med, _, out = timed(lambda: m.search(controlled), 3,
                                tagstr(exp="E03-fixed", algo=name, pattern_len=length, k=100))
            if out != expected:
                raise AssertionError("Sai vị trí ở thử nghiệm kiểm soát z")
            control.append(dict(algo=name, pattern_len=length, k=100, n_chars=len(controlled),
                                matches=len(out), time_s=round(med, 6), reps=3))
    write_csv("e03_fixed_z.csv", control)


# ------------------------------------------------------------------ E04: mật độ khớp z
def e04(quick):
    pats = scaled_patterns(105)
    rows = []
    for ratio in ([0.0, 0.05, 0.2, 0.5, 1.0] if not quick else [0.0, 0.5]):
        text = corpus(int(1 * MB), attack_ratio=ratio, seed=11)
        for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick), ("AC-DFA", AhoCorasickDFA)]:
            m = cls(pats)
            reps = 3 if name == "KMP" else 5
            med, _, out = timed(lambda: m.search(text), reps, tagstr(exp="E04", algo=name, attack_ratio=ratio, n_MB=1))
            rows.append({"algo": name, "attack_ratio": ratio, "n_MB": 1, "matches_z": len(out),
                         "time_s": round(med, 4)})
            print("E04", rows[-1], flush=True)
    write_csv("e04_match_density.csv", rows)


# ------------------------------------------------------------------ E05 + E06: xây dựng, bộ nhớ
def e05(quick):
    rows = []
    text = corpus(int(0.5 * MB))
    for k in ([105, 1000, 5000, 10000, 20000] if not quick else [105, 1000]):
        pats = scaled_patterns(k)
        for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick), ("AC-DFA", AhoCorasickDFA)]:
            bts, peaks = [], []
            for r in range(3):
                m, bt, peak = build_measure(cls, pats)
                bts.append(bt); peaks.append(peak)
                RAW.append({**tagstr(exp="E05-build", algo=name, k=k), "rep": r + 1, "time_s": round(bt, 9),
                            "peak_MB": round(peak / MB, 3)})
            scan = ""
            if name != "KMP":
                scan, _, _ = timed(lambda: m.search(text), 3, tagstr(exp="E05-scan", algo=name, k=k, n_MB=0.5))
                scan = round(scan, 4)
            rows.append({"algo": name, "k": k, "m_total": sum(map(len, pats)),
                         "states": getattr(m, "n_states", ""),
                         "alphabet": getattr(m, "width", ""),
                         "cells": m.memory_cells(),
                         "build_ms": round(statistics.median(bts) * 1000, 2),
                         "build_peak_MB": round(statistics.median(peaks) / MB, 3),
                         "scan_0.5MB_s": scan})
            print("E05", rows[-1], flush=True)
    write_csv("e05_build_memory.csv", rows)


# ------------------------------------------------------------------ E09: phân rã chi phí quy trình
def e09(quick):
    """Tách: (1) lõi so khớp, (2) sắp xếp z kết quả, (3) ánh xạ kết quả về dòng bằng tìm kiếm nhị phân."""
    pats = scaled_patterns(105)
    rows = []
    for ratio in ([0.05, 1.0] if not quick else [0.05]):
        lines_text = corpus(int(2 * MB), attack_ratio=ratio, seed=11)
        starts, pos = [], 0
        for l in lines_text.split("\n"):
            starts.append(pos); pos += len(l) + 1
        for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick)]:
            m = cls(pats)
            reps = 3 if name == "KMP" else 5
            cfg = dict(attack_ratio=ratio, n_MB=2, k=105)
            t_core, _, res = timed(lambda: m.search(lines_text, sort=False), reps, tagstr(exp="E09-core", algo=name, **cfg))
            t_sort, _, sres = timed(lambda: sorted(res), reps, tagstr(exp="E09-sort", algo=name, **cfg))
            t_map, _, _ = timed(lambda: [bisect_right(starts, e) - 1 for e, _ in sres], reps,
                                tagstr(exp="E09-map", algo=name, **cfg))
            rows.append({"algo": name, "attack_ratio": ratio, "n_MB": 2, "k": 105, "z": len(res),
                         "lines": len(starts), "core_s": round(t_core, 4), "sort_s": round(t_sort, 4),
                         "map_s": round(t_map, 4), "total_s": round(t_core + t_sort + t_map, 4),
                         "post_share_pct": round(100 * (t_sort + t_map) / (t_core + t_sort + t_map), 2)})
            print("E09", rows[-1], flush=True)
    write_csv("e09_cost_breakdown.csv", rows)


# ------------------------------------------------------------------ E10: vùng ít mẫu, đo lặp xen kẽ
def e10(quick):
    """Đo các cặp KMP và AC xen kẽ ở k = 1, 2, 3, 5 cho kiểm định Wilcoxon dấu-hạng."""
    text = corpus(int(0.5 * MB))
    reps = 15 if not quick else 5
    rows = []
    for k in [1, 2, 3, 5]:
        pats = scaled_patterns(k)
        ms = {"KMP": KMPMulti(pats), "AC": AhoCorasick(pats)}
        ts = {n: [] for n in ms}
        for r in range(reps):
            for n, m in (ms.items() if r % 2 == 0 else reversed(list(ms.items()))):
                t0 = time.perf_counter(); m.search(text); dt = time.perf_counter() - t0
                ts[n].append(dt)
                RAW.append({**tagstr(exp="E10", algo=n, k=k, n_MB=0.5), "rep": r + 1, "time_s": round(dt, 9)})
        for n in ms:
            rows.append({"algo": n, "k": k, "n_MB": 0.5, "reps": reps,
                         "median_s": round(statistics.median(ts[n]), 5),
                         "min_s": round(min(ts[n]), 5), "max_s": round(max(ts[n]), 5)})
            print("E10", rows[-1], flush=True)
    write_csv("e10_small_k.csv", rows)
    # Độ nhạy của k=2 theo nhóm và văn bản. Không gộp vào E10 chính.
    extra = []
    for seed in ([2026] if quick else [2026, 2027, 2028]):
        text = corpus(500_000, seed=seed)
        sigs = base_signatures()
        for group in dict.fromkeys(s[2] for s in sigs):
            pair = [s[1] for s in sigs if s[2] == group][:2]
            ms = {"KMP": KMPMulti(pair), "AC": AhoCorasick(pair)}
            if ms["KMP"].search(text) != ms["AC"].search(text):
                raise AssertionError(group)
            ts = {n: [] for n in ms}
            for r in range(reps):
                for n in (("AC","KMP") if r % 2 else ("KMP","AC")):
                    t0 = time.perf_counter()
                    ms[n].search(text)
                    ts[n].append(time.perf_counter()-t0)
                    RAW.append({**tagstr(exp="E10-pairs", algo=n, k=2, group=group, seed=seed),
                                "rep": r+1, "time_s": round(ts[n][-1], 6)})
            kmp, ac = (statistics.median(ts[n]) for n in ("KMP","AC"))
            extra.append(dict(group=group, seed=seed, reps=reps, kmp_s=round(kmp,6),
                              ac_s=round(ac,6), ratio=round(kmp/ac,4)))
    write_csv("e10_pairs.csv", extra)


# ------------------------------------------------------------------ E11: bộ kiểm thử độc lập HTTP CSIC 2010
CSIC_CSV = os.path.join(DATA, "csic", "csic_database.csv")


def _path_params(req):
    """Tách (đường dẫn, tập tên tham số) từ dòng yêu cầu 'METHOD URL HTTP/1.1 [thân]'."""
    parts = req.split(" ")
    url = parts[1] if len(parts) > 1 else ""
    path, _, query = url.partition("?")
    body = " ".join(parts[3:]) if len(parts) > 3 else ""
    names = set()
    for chunk in (query, body):
        for kv in chunk.split("&"):
            if "=" in kv:
                names.add(kv.split("=", 1)[0])
    return path, names


def e11(quick):
    """Phát hiện bằng 105 chữ ký (không điều chỉnh theo CSIC) và đo thời gian trên CSIC 2010."""
    if not os.path.exists(CSIC_CSV):
        print("   bỏ qua E11: không có", CSIC_CSV); return
    import csic_loader
    rows = csic_loader.read_csv_version(CSIC_CSV)
    lines = [r for r, _ in rows]; labels = [l for _, l in rows]
    sigs = base_signatures(); pats = [s for _, s, _, _ in sigs]; groups = [g for _, _, g, _ in sigs]
    # nhóm bất thường theo cách so với lưu lượng bình thường (chỉ để phân tích, không dùng khi phát hiện)
    norm_paths, norm_names = set(), set()
    for req, lab in rows:
        if lab == "normal":
            pth, nm = _path_params(req); norm_paths.add(pth); norm_names |= nm
    def category(req):
        pth, nm = _path_params(req)
        if pth not in norm_paths: return "A_unseen_resource"
        if nm - norm_names: return "B_unseen_param_name"
        return "C_param_value"
    ac = AhoCorasick(pats)
    summary, per_cat, per_group = [], [], []
    for mode, fn in [("normalized", normalize), ("raw", raw)]:
        text = "\n".join(fn(l) for l in lines)
        starts, pos = [], 0
        for l in text.split("\n"):
            starts.append(pos); pos += len(l) + 1
        assert len(starts) == len(lines)
        dt, _, matches = timed(lambda: ac.search(text), 5, tagstr(exp="E11-detection", algo="AC", mode=mode))
        hit = [set() for _ in lines]
        for end, pid in matches:
            hit[bisect_right(starts, end) - 1].add(pid)
        tp = sum(1 for h, l in zip(hit, labels) if h and l != "normal")
        fp = sum(1 for h, l in zip(hit, labels) if h and l == "normal")
        fn_ = sum(1 for h, l in zip(hit, labels) if not h and l != "normal")
        tn = len(lines) - tp - fp - fn_
        prec = tp / (tp + fp) if tp + fp else 0; rec = tp / (tp + fn_) if tp + fn_ else 0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
        summary.append({"mode": mode, "requests": len(lines), "anomalous": tp + fn_, "TP": tp, "FP": fp, "FN": fn_,
                        "TN": tn, "precision": round(prec, 4), "recall": round(rec, 4), "F1": round(f1, 4),
                        "scan_s": round(dt, 3), "text_MB": round(len(text.encode("utf-8")) / MB, 2)})
        print("E11", summary[-1], flush=True)
        if mode == "normalized":
            cats = {}
            for req, h, l in zip(lines, hit, labels):
                if l != "normal":
                    c = cats.setdefault(category(req), [0, 0]); c[1] += 1; c[0] += bool(h)
            per_cat = [{"category": c, "anomalous": t, "detected": d, "recall": round(d / t, 4)}
                       for c, (d, t) in sorted(cats.items())]
            g = {}
            for h, l in zip(hit, labels):
                if l != "normal":
                    for gg in {groups[p] for p in h}: g[gg] = g.get(gg, 0) + 1
            per_group = [{"group": k, "anomalous_lines_matched": v} for k, v in sorted(g.items(), key=lambda x: -x[1])]
            ntext = text
    write_csv("e11_csic_detection.csv", summary)
    write_csv("e11_csic_by_category.csv", per_cat)
    write_csv("e11_csic_by_group.csv", per_group)
    # thời gian quét trên văn bản CSIC đã chuẩn hóa
    trows = []
    for name, cls in [("KMP", KMPMulti), ("AC", AhoCorasick), ("AC-DFA", AhoCorasickDFA)]:
        m = cls(pats); reps = 3 if name == "KMP" else 5
        med, _, out = timed(lambda: m.search(ntext), reps, tagstr(exp="E11", algo=name, data="csic2010", k=105))
        trows.append({"algo": name, "k": 105, "text_MB": round(len(ntext.encode("utf-8")) / MB, 2), "time_s": round(med, 4),
                      "matches": len(out), "reps": reps})
        print("E11", trows[-1], flush=True)
    if pyac:
        A = make_pyac(pats)
        med, _, out = timed(lambda: pyac_search(A, ntext), 5, tagstr(exp="E11", algo="pyahocorasick", data="csic2010", k=105))
        trows.append({"algo": "pyahocorasick", "k": 105, "text_MB": round(len(ntext.encode("utf-8")) / MB, 2), "time_s": round(med, 4),
                      "matches": len(out), "reps": 5})
    write_csv("e11_csic_timing.csv", trows)


def export_inputs():
    """Ghi các đầu vào của thực nghiệm để kiểm tra độc lập."""
    write_csv("signatures_105.csv", [{"no": i + 1, "id": n, "signature": p, "group": g, "severity": d}
                                     for i, (n, p, g, d) in enumerate(base_signatures())])
    params = {"lines": 50000, "attack_ratio": 0.05, "seed": 2026,
              "variants": dict(zip(datagen.VARIANTS, datagen.VARIANT_WEIGHTS)),
              "bait_prob": datagen.BAIT_PROB, "bait_words": list(datagen.BAIT_WORDS),
              "scaled_patterns": "105 chữ ký gốc + mẫu ngẫu nhiên dài 5–16 ký tự (signatures.scaled_patterns, seed cố định)",
              "corpus": "bench.corpus(n_bytes, attack_ratio, seed): log tổng hợp đã chuẩn hóa, lặp lại khi cần độ dài lớn"}
    with open(os.path.join(RES, "datagen_params.json"), "w", encoding="utf-8") as f:
        json.dump(params, f, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ E08: khả năng phát hiện
def e08():
    sigs = base_signatures()
    pats = [s for _, s, _, _ in sigs]
    groups = [g for _, _, g, _ in sigs]
    path = os.path.join(DATA, "http_access_labeled")
    lines = open(path + ".log", encoding="utf-8").read().split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    labels = read_labels(path + "_labels.csv", len(lines))
    mismatches = []
    ac = AhoCorasick(pats)
    summary, per_group, per_variant = [], [], []
    for mode, fn in [("normalized", normalize), ("raw", raw)]:
        text = "\n".join(fn(l) for l in lines)
        starts, pos = [], 0
        for l in text.split("\n"):
            starts.append(pos); pos += len(l) + 1
        dt, _, matches = timed(lambda: ac.search(text), 5, tagstr(exp="E08", algo="AC", mode=mode))
        hit = [set() for _ in lines]
        for end, pid in matches:
            li = bisect_right(starts, end) - 1
            hit[li].add(pid)
        tp = fp = fn_ = tn = 0
        v_stat = {}
        for i, row in enumerate(labels):
            is_att = row["label"] != "normal"
            flagged = bool(hit[i])
            if is_att and flagged: tp += 1
            elif is_att: fn_ += 1
            elif flagged: fp += 1
            else: tn += 1
            if is_att:
                if row["variant"] != "-":
                    v = v_stat.setdefault(row["variant"], [0, 0]); v[1] += 1; v[0] += flagged
        prec = tp / (tp + fp) if tp + fp else 0
        rec = tp / (tp + fn_) if tp + fn_ else 0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
        summary.append({"mode": mode, "lines": len(lines), "attacks": tp + fn_, "TP": tp, "FP": fp,
                        "FN": fn_, "TN": tn, "precision": round(prec, 4), "recall": round(rec, 4),
                        "F1": round(f1, 4), "scan_s": round(dt, 3)})
        gr, mis = group_report(labels, hit, sigs, mode)
        per_group.extend(gr)
        mismatches.extend(mis)
        for v, (d, t) in sorted(v_stat.items()):
            per_variant.append({"mode": mode, "variant": v, "attacks": t, "detected": d, "recall": round(d / t, 4)})
        print("E08", summary[-1], flush=True)
    write_csv("e08_detection_summary.csv", summary)
    write_csv("e08_recall_by_group.csv", per_group)
    write_csv("e08_group_mismatches.csv", mismatches)
    write_csv("e08_recall_by_variant.csv", per_variant)
    # các chữ ký gây báo động nhầm nhiều nhất trên dòng bình thường
    fp_sig = {}
    text_lines = [normalize(l) for l in lines]
    for i, row in enumerate(labels):
        if row["label"] == "normal":
            for pid in set(pid for _, pid in ac.search(text_lines[i])):
                fp_sig[pats[pid]] = fp_sig.get(pats[pid], 0) + 1
    write_csv("e08_false_positive_signatures.csv",
              [{"signature": s, "group": groups[pats.index(s)], "fp_lines": c}
               for s, c in sorted(fp_sig.items(), key=lambda x: -x[1])])
    # log thật OpenSSH (Loghub): đếm khớp theo nhóm ssh
    ssh_path = os.path.join(DATA, "loghub", "OpenSSH_2k.log")
    if os.path.exists(ssh_path):
        sl = [normalize(l) for l in open(ssh_path, encoding="utf-8", errors="replace").read().splitlines()]
        flagged, cnt = 0, {}
        for l in sl:
            r = ac.search(l)
            if r:
                flagged += 1
            for pid in set(p for _, p in r):
                cnt[pats[pid]] = cnt.get(pats[pid], 0) + 1
        write_csv("e08_openssh_loghub.csv",
                  [{"signature": s, "lines": c} for s, c in sorted(cnt.items(), key=lambda x: -x[1])]
                  + [{"signature": "__flagged_lines__", "lines": flagged},
                     {"signature": "__total_lines__", "lines": len(sl)}])


def _pyac_version():
    try:
        from importlib.metadata import version
        return version("pyahocorasick")
    except Exception:
        return None


def env_info():
    info = {"python": platform.python_version(), "implementation": platform.python_implementation(),
            "platform": platform.platform(), "machine": platform.machine(),
            "cpu_count": os.cpu_count(), "pyahocorasick": _pyac_version()}
    try:
        for l in open("/proc/cpuinfo"):
            if l.startswith("model name"):
                info["cpu"] = l.split(":", 1)[1].strip(); break
        for l in open("/proc/meminfo"):
            if l.startswith("MemTotal"):
                info["mem"] = l.split(":", 1)[1].strip(); break
    except OSError:
        pass
    if os.name == "nt":
        import ctypes, winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            info["cpu"] = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        kb = ctypes.c_ulonglong()
        if ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kb)):
            info["mem"] = str(kb.value) + " kB"
    from datetime import datetime
    from importlib.metadata import version, PackageNotFoundError
    for pkg in ["scipy", "matplotlib", "numpy"]:
        try:
            info[pkg] = version(pkg)
        except PackageNotFoundError:
            info[pkg] = None
    info["started"] = datetime.now().astimezone().isoformat()
    info["command"] = sys.argv[1:]
    info["units"] = "1 MB = 1000000 bytes (UTF-8)"
    info["source_files"] = {}
    import hashlib
    for name in sorted(os.listdir(HERE)):
        if name in {"bench.py","signatures.py","matchers.py","normalize.py","datagen.py","csic_loader.py","evaluation.py"}:
            with open(os.path.join(HERE, name), "rb") as stream:
                info["source_files"][name] = hashlib.sha256(stream.read()).hexdigest()
    global ENV
    ENV = info
    with open(os.path.join(RES, "environment.json"), "w") as f:
        json.dump(info, f, indent=2, ensure_ascii=False)
    print(info, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="chạy bản rút gọn để thử")
    ap.add_argument("--only", default="", help="vd: E01,E02")
    a = ap.parse_args()
    global RES
    if a.quick and not os.environ.get("AK_RESULTS"):
        RES = os.path.join(ROOT, "results-quick")
    os.makedirs(RES, exist_ok=True)
    if not os.path.exists(os.path.join(DATA, "http_access_labeled.log")):
        rows = datagen.generate(50000, 0.05, 2026)
        with open(os.path.join(DATA, "http_access_labeled.log"), "w") as f:
            f.writelines(l + "\n" for l, _, _ in rows)
        with open(os.path.join(DATA, "http_access_labeled_labels.csv"), "w", newline="") as f:
            w = csv.writer(f); w.writerow(["line_no", "label", "variant"])
            w.writerows([i, lab, v] for i, (_, lab, v) in enumerate(rows, 1))
    only = set(x.strip().upper() for x in a.only.split(",") if x.strip())
    if only - {f"E{i:02d}" for i in range(12)}:
        ap.error("Chỉ nhận E00 đến E11")
    if "E06" in only:
        only.update(["E01", "E02", "E05"])
    if "E07" in only:
        only.update(["E01", "E02"])
    if pyac is None and (not only or only.intersection({"E00","E01","E02","E07","E11"})):
        ap.error("Cần cài pyahocorasick theo requirements.txt trước khi đo")
    if (not only or "E11" in only) and not os.path.isfile(CSIC_CSV):
        ap.error("Thiếu data/csic/csic_database.csv")
    env_info()
    export_inputs()
    steps = [("E00", e00), ("E01", lambda: e01(a.quick)), ("E02", lambda: e02(a.quick)),
             ("E03", lambda: e03(a.quick)), ("E04", lambda: e04(a.quick)),
             ("E05", lambda: e05(a.quick)), ("E09", lambda: e09(a.quick)), ("E10", lambda: e10(a.quick)), ("E08", e08), ("E11", lambda: e11(a.quick))]
    for name, fn in steps:
        if only and name not in only:
            continue
        print(f"== {name}", flush=True)
        t0 = time.perf_counter(); fn(); print(f"   xong sau {time.perf_counter() - t0:.1f} s", flush=True)
        save_raw()
        with open(os.path.join(RES, "environment_"+name+".json"), "w", encoding="utf8") as stream:
            json.dump(dict(ENV, experiment=name), stream, indent=2, ensure_ascii=False)


def save_raw():
    """Gộp các lần đo mới vào raw_timings.csv; thí nghiệm nào chạy lại thì thay phần của thí nghiệm đó."""
    path = os.path.join(RES, "raw_timings.csv")
    old = []
    if os.path.exists(path):
        done = {r["experiment"].split("-")[0] for r in RAW}
        old = [r for r in csv.DictReader(open(path, encoding="utf-8"))
               if r["experiment"].split("-")[0] not in done]
    rows = old + RAW
    keys = []
    for r in rows:
        keys += [k for k in r if k not in keys]
    if rows:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=keys, restval=""); w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    main()
