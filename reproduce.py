"""Chạy thí nghiệm trong thư mục riêng, giữ nguyên các mốc tham chiếu."""
import argparse
from datetime import datetime
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="Giảm số cấu hình hoặc lượt đo")
    parser.add_argument("--only", help="Chọn thí nghiệm, ví dụ E03,E10")
    parser.add_argument("--out", type=Path, help="Thư mục mới để ghi kết quả")
    args = parser.parse_args()
    selected = [t.strip().upper() for t in (args.only or "").split(",") if t.strip()]
    if args.only is not None and (not selected or set(selected) - {f"E{i:02d}" for i in range(12)}):
        parser.error("Dùng mã E00 đến E11, phân tách bằng dấu phẩy")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target = (args.out or ROOT/"runs"/stamp).resolve()
    try:
        target.mkdir(parents=True)
    except FileExistsError:
        parser.error("Thư mục đã tồn tại. Hãy chọn tên mới để giữ nguyên kết quả cũ.")
    results = target/"results"
    results.mkdir()
    env = dict(os.environ, AK_RESULTS=str(results), AK_FIGURES=str(target/"figures"),
               PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    print("Thư mục kết quả", target, flush=True)

    def run(filename, log, *params):
        print("Đang chạy", filename, *params, flush=True)
        with (results/log).open("w", encoding="utf-8") as outfile:
            proc = subprocess.Popen([sys.executable, "-B", "-u", filename, *params],
                                    env=env, cwd=ROOT, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, encoding="utf-8")
            with proc, proc.stdout:
                for line in proc.stdout:
                    outfile.write(line)
                    outfile.flush()
                    print(line, end="", flush=True)
        if proc.returncode:
            raise SystemExit(f"Lỗi tại {filename}. Xem {results/log}")

    run("tests/test_correctness.py", "test_log.txt")
    run("tests/test_pipeline.py", "pipeline_log.txt")
    flags = ["--quick"] if args.quick else []
    if selected:
        flags.extend(["--only", ",".join(selected)])
    run("src/bench.py", "bench_log.txt", *flags)
    if selected:
        print("Chạy riêng từng phần nên bỏ qua biểu đồ và kiểm định tổng hợp.")
    else:
        run("src/stats_tests.py", "stats_log.txt")
        run("src/plots.py", "plots_log.txt")
    print("Hoàn tất", target)


if __name__ == "__main__":
    main()
