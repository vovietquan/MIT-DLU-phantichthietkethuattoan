"""E00: kiểm thử ngẫu nhiên, đối chiếu KMP, AC, AC-DFA với thuật toán ngây thơ."""
import os, random, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from matchers import naive_search, KMPMulti, AhoCorasick, AhoCorasickDFA


def random_case(rng):
    sigma = rng.choice(["ab", "abc", "acgt", "abcdefgh"])
    n = rng.randint(0, 300)
    text = "".join(rng.choice(sigma) for _ in range(n))
    k = rng.randint(1, 12)
    pats = ["".join(rng.choice(sigma) for _ in range(rng.randint(1, 8))) for _ in range(k)]
    if rng.random() < 0.3 and pats:
        pats.append(pats[0])          # mẫu trùng lặp
    return text, pats


def run(trials=3000, seed=2026):
    rng = random.Random(seed)
    fixed = [("ushers", ["he", "she", "his", "hers"]),          # ví dụ gốc của Aho–Corasick
             ("aaaaaa", ["a", "aa", "aaa"]),                     # chồng lấn dày
             ("abababab", ["abab", "bab"]),
             ("", ["a"]), ("abc", ["abcd"])]
    cases = fixed + [random_case(rng) for _ in range(trials)]
    total_matches = 0
    for text, pats in cases:
        ref = naive_search(text, pats)
        for M in (KMPMulti, AhoCorasick, AhoCorasickDFA):
            got = M(pats).search(text)
            assert got == ref, (M.__name__, text, pats, got, ref)
        total_matches += len(ref)
    # mẫu rỗng và tập mẫu rỗng phải bị từ chối
    for M in (KMPMulti, AhoCorasick, AhoCorasickDFA):
        for bad in ([], ["a", ""]):
            try:
                M(bad)
            except ValueError:
                continue
            raise AssertionError((M.__name__, bad, "không báo lỗi"))
    # sort=False trả về cùng tập kết quả (chỉ khác thứ tự)
    text, pats = "ushershishe", ["he", "she", "his", "hers", "he"]
    for M in (KMPMulti, AhoCorasick, AhoCorasickDFA):
        assert sorted(M(pats).search(text, sort=False)) == naive_search(text, pats)
    return len(cases), total_matches


if __name__ == "__main__":
    c, z = run()
    print(f"E00 PASS: {c} bộ thử, {z} lần khớp, KMP = AC = AC-DFA = ngây thơ")
