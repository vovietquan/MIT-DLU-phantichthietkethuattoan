"""Chuyển bộ dữ liệu HTTP CSIC 2010 [27] sang dạng một yêu cầu trên một dòng + tệp nhãn,
để chạy src/detect.py như với dữ liệu tổng hợp.

Tải thủ công từ https://www.tic.itefi.csic.es/dataset/ các tệp normalTrafficTest.txt và
anomalousTrafficTest.txt, rồi chạy:
  python src/csic_loader.py --normal normalTrafficTest.txt --anomalous anomalousTrafficTest.txt --out data/csic2010
  python src/detect.py --log data/csic2010.log --labels data/csic2010_labels.csv
Hoặc với bản CSV (csic_database.csv, có cột Method, URL, content, classification):
  python src/csic_loader.py --csv csic_database.csv --out data/csic2010

Lưu ý: bộ chuyển đổi dựa trên định dạng mô tả công khai của CSIC 2010 (mỗi yêu cầu bắt đầu
bằng dòng 'GET|POST|PUT <url> HTTP/1.1', thân POST nằm sau dòng trống) và chưa được chạy thử
trên tệp gốc trong đề tài; hãy kiểm tra số yêu cầu đọc được (khoảng 36.000 bình thường và
25.000 bất thường) trước khi dùng kết quả.
"""
import argparse, csv, re

START = re.compile(r"^(GET|POST|PUT|DELETE|HEAD) \S+ HTTP/\d\.\d")


def read_requests(path):
    reqs, cur = [], None
    for line in open(path, encoding="latin-1"):
        line = line.rstrip("\r\n")
        if START.match(line):
            if cur: reqs.append(cur)
            cur = {"req": line, "body": []}
        elif cur is not None and line and ":" not in line.split(" ")[0]:
            cur["body"].append(line)          # thân yêu cầu (không phải dòng header 'Tên: giá trị')
    if cur: reqs.append(cur)
    return [r["req"] + (" " + "&".join(r["body"]) if r["body"] else "") for r in reqs]


def read_csv_version(path):
    """Bản CSV phổ biến (csic_database.csv) cần các cột Method, URL, content, classification.
    classification: 0 hoặc 'Normal' = bình thường, còn lại = bất thường."""
    rows = []
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        rd = csv.DictReader(f)
        cols = {c.strip().lower(): c for c in (rd.fieldnames or [])}
        need = ["method", "url", "content", "classification"]
        miss = [c for c in need if c not in cols]
        if miss:
            raise SystemExit(f"Tệp thiếu cột {miss}; có các cột: {rd.fieldnames}")
        for r in rd:
            url = (r[cols["url"]] or "").strip()
            if not url:
                continue
            req = f"{r[cols['method']]} {url}" + (f" {r[cols['content']]}" if r[cols["content"]] else "")
            lab = str(r[cols["classification"]]).strip().lower()
            rows.append((" ".join(req.split()), "normal" if lab in ("0", "normal", "0.0") else "anomalous"))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--normal"); ap.add_argument("--anomalous")
    ap.add_argument("--csv", help="bản CSV có cột Method, URL, content, classification")
    ap.add_argument("--out", default="data/csic2010")
    a = ap.parse_args()
    if a.csv:
        rows = read_csv_version(a.csv)
    else:
        if not (a.normal and a.anomalous):
            ap.error("cần --csv hoặc cả --normal và --anomalous")
        rows = [(r, "normal") for r in read_requests(a.normal)] + [(r, "anomalous") for r in read_requests(a.anomalous)]
    with open(a.out + ".log", "w", encoding="utf-8") as f:
        f.writelines(r + "\n" for r, _ in rows)
    with open(a.out + "_labels.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["line_no", "label"])
        w.writerows((i, lab) for i, (_, lab) in enumerate(rows, 1))
    print(f"{sum(1 for _, l in rows if l == 'normal')} bình thường, {sum(1 for _, l in rows if l != 'normal')} bất thường")


if __name__ == "__main__":
    main()
