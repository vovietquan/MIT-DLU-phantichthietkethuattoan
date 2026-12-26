"""Kiểm định thống kê trên kết quả đo (mức ý nghĩa 0,05).

- Wilcoxon signed-rank (hai phía) khi so hai thuật toán, ghép cặp theo cấu hình (instance).
- Friedman khi so từ ba thuật toán trở lên trên cùng các cấu hình, kèm hậu kiểm
  Wilcoxon từng cặp có hiệu chỉnh Holm.
- Wilcoxon dấu-hạng trên các cặp cùng số vòng E10, hiệu chỉnh Holm theo k (vùng ít mẫu).

Mỗi "cấu hình" là một tổ hợp (thí nghiệm, tham số) trong E01, E02, E03, E04; giá trị dùng
để xếp hạng là thời gian trung vị của cấu hình đó. Kết quả ghi vào results/stats_tests.csv.

Cách dùng:  python src/stats_tests.py
"""
import csv, os, statistics
from itertools import combinations

from scipy.stats import friedmanchisquare, rankdata
from paired import signed_rank, holm

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.environ.get("AK_RESULTS") or os.path.join(ROOT, "results")
ALPHA = 0.05


def load(name):
    with open(os.path.join(RES, name), encoding="utf-8") as f:
        return list(csv.DictReader(f))


def instances():
    """{(thí nghiệm, tham số): {thuật toán: thời gian trung vị}}"""
    inst = {}
    for r in load("e01_vary_n.csv"):
        inst.setdefault(("E01", "n=" + r["n_MB"]), {})[r["algo"]] = float(r["time_s"])
    for r in load("e02_vary_k.csv"):
        inst.setdefault(("E02", "k=" + r["k"]), {})[r["algo"]] = float(r["time_s"])
    for r in load("e03_pattern_len.csv"):
        inst.setdefault(("E03", "len=" + r["pattern_len"]), {})[r["algo"]] = float(r["time_s"])
    for r in load("e04_match_density.csv"):
        inst.setdefault(("E04", "ratio=" + r["attack_ratio"]), {})[r["algo"]] = float(r["time_s"])
    # Ưu tiên trung vị chưa làm tròn trong nhật ký để tránh tạo đồng hạng giả.
    samples = {}
    for r in load("raw_timings.csv"):
        exp = r["experiment"]
        if exp not in ("E01","E02","E03","E04"):
            continue
        cfg = dict(kv.split("=") for kv in r["config"].split(";"))
        label, field = {"E01": ("n", "n_MB"), "E02": ("k", "k"),
                        "E03": ("len", "pattern_len"), "E04": ("ratio", "attack_ratio")}[exp]
        key = (exp, label + "=" + cfg[field])
        samples.setdefault((key, r["algo"]), []).append(float(r["time_s"]))
    for key, vals in inst.items():
        for algo in vals:
            vals[algo] = statistics.median(samples[key, algo])
    return inst


def common(inst, algos):
    keys = [key for key, v in inst.items() if all(a in v for a in algos)]
    return keys, [[inst[key][a] for key in keys] for a in algos]


def pair_row(test, scope, a, b, xa, xb, p_adj=None):
    W, p_raw = signed_rank(xa, xb)
    ratio = statistics.median([x / y for x, y in zip(xa, xb)])
    p = p_raw if p_adj is None else p_adj
    return {"test": test, "scope": scope, "algorithms": f"{a} vs {b}", "n_instances": len(xa),
            "statistic": round(float(W), 4), "p_value": f"{p_raw:.5g}",
            "p_holm": "" if p_adj is None else f"{p_adj:.5g}",
            "wins_first": sum(x < y for x, y in zip(xa, xb)),
            "median_ratio_first_over_second": round(ratio, 3),
            "significant_0.05": bool(p < ALPHA)}


def main():
    inst = instances()
    rows = []
    # 1) Hai thuật toán: Wilcoxon signed-rank
    for a, b in [("KMP", "AC"), ("AC", "AC-DFA")]:
        keys, (xa, xb) = common(inst, [a, b])
        rows.append(pair_row("Wilcoxon signed-rank", "E01-E04", a, b, xa, xb))
    # 2) Từ ba thuật toán: Friedman + hậu kiểm Holm
    for algos in [("KMP", "AC", "AC-DFA"), ("KMP", "AC", "AC-DFA", "pyahocorasick")]:
        keys, data = common(inst, algos)
        st = friedmanchisquare(*data)
        ranks = [0.0] * len(algos)
        for j in range(len(keys)):
            for i, rank in enumerate(rankdata([x[j] for x in data])):
                ranks[i] += float(rank)
        rows.append({"test": "Friedman", "scope": "E01-E04 (cấu hình có đủ thuật toán)",
                     "algorithms": ", ".join(algos), "n_instances": len(keys),
                     "statistic": round(float(st.statistic), 4), "p_value": f"{st.pvalue:.3g}",
                     "p_holm": "", "wins_first": "",
                     "median_ratio_first_over_second": "mean ranks: " + "; ".join(
                         f"{a}={ranks[i] / len(keys):.2f}" for i, a in enumerate(algos)),
                     "significant_0.05": bool(st.pvalue < ALPHA)})
        pairs = list(combinations(range(len(algos)), 2))
        ps = [signed_rank(data[i], data[j])[1] for i, j in pairs]
        for (i, j), pa in zip(pairs, holm(ps)):
            rows.append(pair_row("post-hoc Wilcoxon (Holm)", f"sau Friedman {len(algos)} thuật toán",
                                 algos[i], algos[j], data[i], data[j], pa))
    # 3) E10: ghép theo vòng đo, hiệu chỉnh bốn giá trị k cùng một họ.
    raw = [r for r in load("raw_timings.csv") if r["experiment"] == "E10"]
    samples = []
    for config in sorted({r["config"] for r in raw}, key=lambda c: int(c.split(";")[0].split("=")[1])):
        by_algo = [{int(r["rep"]): float(r["time_s"]) for r in raw
                    if r["config"] == config and r["algo"] == name} for name in ("KMP","AC")]
        if by_algo[0].keys() != by_algo[1].keys():
            raise ValueError("Thiếu cặp đo " + config)
        a, b = [[x[i] for i in sorted(x)] for x in by_algo]
        samples.append((config, a, b))
    adjusted = holm([signed_rank(a, b)[1] for _, a, b in samples])
    for (config, a, b), p in zip(samples, adjusted):
        r = pair_row("Wilcoxon ghép cặp (Holm)", "E10 " + config, "KMP", "AC", a, b, p)
        r["median_ratio_first_over_second"] = round(statistics.median(a)/statistics.median(b), 4)
        rows.append(r)
    with open(os.path.join(RES, "stats_tests.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
