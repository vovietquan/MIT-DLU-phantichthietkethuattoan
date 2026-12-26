"""Vẽ biểu đồ từ các tệp CSV trong results/ vào figures/."""
import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.environ.get("AK_RESULTS") or os.path.join(ROOT, "results")
FIG = os.environ.get("AK_FIGURES") or os.path.join(ROOT, "figures")
plt.rcParams.update({"font.family": "DejaVu Serif", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.alpha": 0.3})
COL = {"KMP": "#c0392b", "AC": "#1f77b4", "AC-DFA": "#2ca02c", "pyahocorasick": "#7f7f7f"}
MARK = {"KMP": "o", "AC": "s", "AC-DFA": "^", "pyahocorasick": "D"}


def load(name):
    return list(csv.DictReader(open(os.path.join(RES, name), encoding="utf-8")))


def series(rows, x, y, algo):
    pts = [(float(r[x]), float(r[y])) for r in rows if r["algo"] == algo and r[y] != ""]
    pts.sort()
    return [p[0] for p in pts], [p[1] for p in pts]


def save(fig, name):
    fig.savefig(os.path.join(FIG, name), dpi=200, bbox_inches="tight"); plt.close(fig)
    print("->", name)


def main():
    os.makedirs(FIG, exist_ok=True)
    r = load("e01_vary_n.csv")
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    for a in COL:
        xs, ys = series(r, "n_MB", "time_s", a)
        if xs:
            ax.plot(xs, ys, marker=MARK[a], color=COL[a], label=a)
    ax.set_xscale("log", base=2); ax.set_yscale("log")
    ticks = [0.25, 0.5, 1, 2, 4, 8]
    ax.set_xticks(ticks); ax.set_xticklabels(["0,25", "0,5", "1", "2", "4", "8"])
    ax.set_xlabel("Kích thước log n (MB)"); ax.set_ylabel("Thời gian quét (s, thang log)")
    ax.legend(loc="upper left", frameon=False, ncol=2, fontsize=9, handlelength=1.8, columnspacing=1.3)
    save(fig, "fig_e01_vary_n.png")

    r = load("e02_vary_k.csv")
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    for a in COL:
        xs, ys = series(r, "k", "time_s", a)
        if xs:
            ax.plot(xs, ys, marker=MARK[a], color=COL[a], label=a)
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("Số mẫu k (thang log)"); ax.set_ylabel("Thời gian quét 0,5 MB (s, thang log)")
    ax.legend(frameon=False); save(fig, "fig_e02_vary_k.png")

    r = load("e05_build_memory.csv")
    fig, axs = plt.subplots(1, 2, figsize=(9.6, 3.6))
    for a in ["KMP", "AC", "AC-DFA"]:
        xs, ys = series(r, "k", "build_peak_MB", a)
        axs[0].plot(xs, ys, marker=MARK[a], color=COL[a], label=a)
        xs, ys = series(r, "k", "build_ms", a)
        axs[1].plot(xs, ys, marker=MARK[a], color=COL[a], label=a)
    for ax, t in zip(axs, ["Bộ nhớ đỉnh khi xây dựng (MB)", "Thời gian xây dựng (ms)"]):
        ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("Số mẫu k (thang log)"); ax.set_ylabel(t)
    axs[0].legend(frameon=False); save(fig, "fig_e05_build_memory.png")

    r = load("e08_recall_by_variant.csv")
    variants = ["plain", "urlenc", "double_urlenc", "mixed_case", "odd_space", "sql_comment"]
    names = ["nguyên bản", "mã hóa URL", "mã hóa URL kép", "hoa thường\nlẫn lộn", "khoảng trắng\nbất thường", "chèn chú thích\nSQL"]
    counts = {x["variant"]: int(x["attacks"]) for x in r if x["mode"]=="normalized"}
    names = [f"{name}\n(n={counts[v]})" for name,v in zip(names, variants)]
    fig, ax = plt.subplots(figsize=(8, 3.6))
    w = 0.38
    for j, (mode, lab, c) in enumerate([("raw", "Không chuẩn hóa", "#bbbbbb"), ("normalized", "Có chuẩn hóa", "#1f77b4")]):
        vals = []
        for v in variants:
            m = [x for x in r if x["mode"] == mode and x["variant"] == v]
            vals.append(float(m[0]["recall"]) * 100 if m else 0)
        xs = [i + (j - 0.5) * w for i in range(len(variants))]
        bars = ax.bar(xs, vals, w, label=lab, color=c)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}", ha="center", fontsize=8)
    ax.set_xticks(range(len(variants))); ax.set_xticklabels(names, fontsize=8.5)
    ax.set_ylabel("Recall (%)"); ax.set_ylim(0, 110)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.30), ncol=2)
    ax.grid(axis="x", visible=False); save(fig, "fig_e08_recall_variant.png")


if __name__ == "__main__":
    main()
