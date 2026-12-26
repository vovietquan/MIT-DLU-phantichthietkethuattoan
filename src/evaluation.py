"""Đo riêng cảnh báo, nhóm và mức độ theo từ điển chữ ký."""
import csv
from collections import defaultdict

RANK = {"medium": 1, "high": 2, "critical": 3}


def read_labels(path, size):
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows or any(not (r.get("label") or "").strip() or not r.get("line_no") for r in rows):
        raise ValueError("Nhãn phải có line_no và label hợp lệ")
    rows.sort(key=lambda r: int(r["line_no"]))
    if len(rows) != size or any(int(r["line_no"]) != i for i, r in enumerate(rows, 1)):
        raise ValueError("Tệp nhãn phải chứa đúng một nhãn cho từng dòng log từ 1 đến N")
    for r in rows:
        r["label"] = r["label"].strip()
        r["variant"] = r.get("variant") or "-"
    return rows


def group_report(labels, hits, sigs, mode):
    severity = {s[2]: s[3] for s in sigs}
    stats = defaultdict(lambda: [0, 0, 0, 0])
    errors = []
    for i, row in enumerate(labels):
        name = row["label"]
        if name == "normal":
            continue
        ids = hits.get(i, ()) if isinstance(hits, dict) else hits[i]
        groups = {sigs[j][2] for j in ids}
        level = max((sigs[j][3] for j in ids), key=RANK.get, default="")
        expected = severity.get(name)
        a = stats[name]
        a[0] += 1
        a[1] += bool(ids)
        a[2] += name in groups
        a[3] += level == expected
        if expected and ids and (name not in groups or level != expected):
            errors.append(dict(mode=mode, line_no=i+1, label=name,
                               predicted=";".join(sorted(groups)),
                               signature_ids=";".join(sigs[j][0] for j in sorted(ids)),
                               expected_severity=expected, max_severity=level))
    rows = []
    for name, (n, flagged, correct, consistent) in sorted(stats.items()):
        known = name in severity
        rows.append(dict(mode=mode, group=name, attacks=n, detected=flagged,
                         recall=round(flagged/n, 6), correct_group=correct if known else "",
                         group_recall=round(correct/n, 6) if known else "",
                         severity_consistent=consistent if known else "",
                         severity_rate=round(consistent/n, 6) if known else ""))
    return rows, errors
