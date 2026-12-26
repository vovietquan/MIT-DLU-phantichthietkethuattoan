"""Phát hiện theo dòng, tùy chọn xuất từng vị trí trong dòng đã chuẩn hóa."""
import argparse
from bisect import bisect_right
import csv
from pathlib import Path
import time

from evaluation import RANK, group_report, read_labels
from matchers import KMPMulti, AhoCorasick, AhoCorasickDFA
from normalize import normalize, raw
from signatures import base_signatures

ALGOS = {"kmp": KMPMulti, "ac": AhoCorasick, "ac-dfa": AhoCorasickDFA}


def scan(lines, sigs, model, norm):
    patterns = [s[1] for s in sigs]
    if any("\n" in p for p in patterns):
        raise ValueError("Chữ ký không được chứa ký tự xuống dòng")
    norm_lines = [norm(line) for line in lines]
    starts, pos = [], 0
    for line in norm_lines:
        starts.append(pos)
        pos += len(line) + 1
    text = "\n".join(norm_lines)
    matcher = model(patterns)
    t0 = time.perf_counter()
    matches = matcher.search(text)
    dt = time.perf_counter()-t0
    hits, positions = {}, []
    for end, pid in matches:
        i = bisect_right(starts, end)-1
        local_end = end-starts[i]
        hits.setdefault(i, set()).add(pid)
        positions.append((i+1, local_end-len(patterns[pid])+1, local_end, sigs[pid][0]))
    return hits, positions, dt


def export(path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--log", type=Path, required=True)
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--algo", choices=ALGOS, default="ac")
    ap.add_argument("--no-normalize", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("output/alerts.csv"))
    ap.add_argument("--positions", type=Path, help="CSV từng lần khớp, vị trí 0-based trong dòng")
    a = ap.parse_args()
    paths = [p.resolve() for p in (a.log, a.labels, a.out, a.positions) if p]
    if len(set(paths)) != len(paths):
        ap.error("Tệp đầu ra phải khác nhau và khác tệp đầu vào")
    sigs = base_signatures()
    with a.log.open(encoding="utf-8-sig", errors="replace") as f:
        lines = [s.rstrip("\r\n") for s in f]
    labels = read_labels(a.labels, len(lines)) if a.labels else []
    hits, positions, dt = scan(lines, sigs, ALGOS[a.algo], raw if a.no_normalize else normalize)
    def alerts():
        for i in sorted(hits):
            ids = sorted(hits[i])
            groups = sorted({sigs[j][2] for j in ids})
            level = max((sigs[j][3] for j in ids), key=RANK.get)
            fragment = lines[i][:300]
            if fragment.lstrip().startswith(("=", "+", "-", "@")):
                fragment = "'" + fragment
            yield i+1, ";".join(sigs[j][0] for j in ids), ";".join(groups), level, fragment
    export(a.out, ["line_no", "signature_ids", "groups", "max_severity", "line"], alerts())
    if a.positions:
        export(a.positions, ["line_no", "start_0", "end_0_inclusive", "signature_id"], positions)
    print(f"{len(lines)} dòng, {len(positions)} lần khớp, {len(hits)} dòng cảnh báo, quét {dt:.3f} s")
    if labels:
        tp = sum(row["label"] != "normal" and i in hits for i, row in enumerate(labels))
        fp = len(hits)-tp
        fn = sum(row["label"] != "normal" for row in labels)-tp
        tn = len(labels)-tp-fp-fn
        p, r = tp/max(1,tp+fp), tp/max(1,tp+fn)
        print(f"TP={tp} FP={fp} FN={fn} TN={tn} precision={p:.4f} recall={r:.4f} F1={2*tp/max(1,2*tp+fp+fn):.4f}")
        rows, _ = group_report(labels, hits, sigs, "raw" if a.no_normalize else "normalized")
        for row in rows:
            if row["correct_group"] != "":
                print(f"{row['group']}: cảnh báo {row['detected']}/{row['attacks']}, "
                      f"đúng nhóm {row['correct_group']}/{row['attacks']}, "
                      f"đúng mức quy ước {row['severity_consistent']}/{row['attacks']}")


if __name__ == "__main__":
    main()
