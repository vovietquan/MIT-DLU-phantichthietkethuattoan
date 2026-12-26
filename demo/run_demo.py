"""Dựng một bản demo từ mã và dữ liệu cùng thư mục dự án."""
from pathlib import Path
import argparse
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CORE = ("datagen", "csic_loader", "evaluation", "matchers", "normalize", "paired", "signatures")


def prepare(dest):
    (dest/"core").mkdir(parents=True, exist_ok=False)
    (dest/"data").mkdir()
    (dest/"thesis").mkdir()
    (dest/"core"/"__init__.py").write_text("", encoding="utf-8")
    for name in CORE:
        shutil.copyfile(ROOT/"src"/(name+".py"), dest/"core"/(name+".py"))
    for name in ("http_access_labeled.log", "http_access_labeled_labels.csv",
                 "loghub/Apache_2k.log", "loghub/Linux_2k.log", "loghub/OpenSSH_2k.log",
                 "csic/csic_database.csv"):
        shutil.copyfile(ROOT/"data"/name, dest/"data"/Path(name).name)
    for f in (ROOT/"results").glob("e*.csv"):
        shutil.copyfile(f, dest/"thesis"/f.name)
    shutil.copyfile(ROOT/"demo"/"demo_chuong4.py", dest/"demo_chuong4.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build", type=Path, help="Tạo thư mục app mới, không mở giao diện")
    mode.add_argument("--test", action="store_true", help="Tự kiểm tra bốn thẻ với Tk")
    args = parser.parse_args()
    if args.build:
        if args.build.exists():
            parser.error("Thư mục đích phải là thư mục mới")
        prepare(args.build)
        print(args.build.resolve())
        return
    with tempfile.TemporaryDirectory(prefix="demo-ac-") as tmp:
        dest = Path(tmp)/"app"
        prepare(dest)
        script = ROOT/"tests"/"test_demo.py" if args.test else dest/"demo_chuong4.py"
        subprocess.run([sys.executable, "-B", str(script)], cwd=dest.parent, check=True)


if __name__ == "__main__":
    main()
