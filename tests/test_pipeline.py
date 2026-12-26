"""Kiểm tra quy trình, chỉ số đánh giá và thống kê bằng thư viện chuẩn."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"src"))
from detect import scan, ALGOS
from evaluation import group_report, read_labels
from normalize import normalize, raw
from paired import signed_rank, holm
from signatures import base_signatures
from csic_loader import read_csv_version


class TestPipeline(unittest.TestCase):
    def test_local_coordinates(self):
        sigs = [("A", "aa", "x", "high"), ("B", "aa", "y", "critical")]
        for matcher in ALGOS.values():
            hits, found, _ = scan(["a", "a", "", "AAA"], sigs, matcher, normalize)
            self.assertEqual(hits, {3:{0,1}})
            self.assertEqual(found, [(4,0,1,"A"), (4,0,1,"B"), (4,1,2,"A"), (4,1,2,"B")])
            self.assertEqual(scan([], sigs, matcher, raw)[0], {})
            self.assertRaises(ValueError, scan, ["a","a"], [("a","a\na","x","high")], matcher, raw)

    def test_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"labels.csv"
            path.write_text("line_no,label\n2,y\n1,x\n", encoding="utf8")
            self.assertEqual(read_labels(path, 2)[0]["label"], "x")
            self.assertRaises(ValueError, read_labels, path, 3)
            path.write_text("line_no,label\n1,x\n1,y\n", encoding="utf8")
            self.assertRaises(ValueError, read_labels, path, 2)

    def test_normalization(self):
        self.assertEqual(normalize("  A%2520B+&amp;%09C  "), "a b & c")

    def test_signed_rank(self):
        self.assertEqual(signed_rank([2,3], [2,3]), (0,1))
        self.assertEqual(signed_rank([4,5,6], [1,2,3]), (0, .25))
        self.assertEqual(signed_rank([1,2], [2,1]), (1.5,1))
        self.assertAlmostEqual(signed_rank([2]*15, [1]*15)[1], 2/32768)
        self.assertEqual(holm([.02, .001, .06]), [.04,.003,.06])

    def test_e08(self):
        sigs = base_signatures()
        log = ROOT/"data/http_access_labeled.log"
        lines = log.read_text(encoding="utf-8").splitlines()
        labels = read_labels(log.with_name("http_access_labeled_labels.csv"), len(lines))
        self.assertEqual(len(lines), 50000)
        for fn, tp, fp, correct, wrong in [(normalize,2495,163,391,43), (raw,1419,76,146,25)]:
            hits, _, _ = scan(lines, sigs, ALGOS["ac"], fn)
            rows, errors = group_report(labels, hits, sigs, fn.__name__)
            cmd = next(r for r in rows if r["group"]=="cmdi")
            self.assertEqual(sum(r["detected"] for r in rows), tp)
            self.assertEqual(len(hits), tp+fp)
            self.assertEqual(cmd["correct_group"], correct)
            self.assertEqual(cmd["severity_consistent"], correct)
            self.assertEqual(len(errors), wrong)
            self.assertEqual({r["signature_ids"] for r in errors}, {"TRAVERSAL-003"})
            self.assertEqual(sum(r["variant"]!="-" for r in labels), 1687)

    def test_e11(self):
        rows = read_csv_version(ROOT/"data/csic/csic_database.csv")
        self.assertEqual(len(rows), 61065)
        self.assertEqual(sum(y=="anomalous" for _,y in rows), 25065)
        for fn, expected in [(normalize,3006), (raw,186)]:
            hits, _, _ = scan([x for x,_ in rows], base_signatures(), ALGOS["ac"], fn)
            self.assertEqual(len(hits), expected)
            self.assertTrue(all(rows[i][1]=="anomalous" for i in hits))


if __name__ == "__main__":
    unittest.main(verbosity=2)
