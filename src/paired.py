"""Kiểm định Wilcoxon dấu-hạng hai phía, ghép theo vòng đo (không cần SciPy)."""
from collections import Counter
from math import erfc, sqrt


def signed_rank(a, b):
    """Loại chênh lệch 0, dùng hạng trung bình khi bằng nhau. Trả về W và p."""
    if len(a) != len(b) or not a:
        raise ValueError("Cần hai dãy cùng độ dài và khác rỗng")
    diffs = [round(x-y, 9) for x, y in zip(a, b) if round(x-y, 9)]
    if not diffs:
        return 0.0, 1.0
    freq = Counter(abs(x) for x in diffs)
    ranks, first = {}, 1
    for value, count in sorted(freq.items()):
        ranks[value] = 2*first + count-1  # nhân 2 để mọi hạng đều là số nguyên
        first += count
    weights = [ranks[abs(x)] for x in diffs]
    total = sum(weights)
    positive = sum(w for w, d in zip(weights, diffs) if d > 0)
    small = min(positive, total-positive)
    if len(diffs) <= 50:
        ways = [1] + [0]*small
        for w in weights:
            for i in range(small, w-1, -1):
                ways[i] += ways[i-w]
        p = min(1.0, 2*sum(ways)/(2**len(diffs)))
    else:
        p = erfc((total-2*small)/sqrt(2*sum(w*w for w in weights)))
    return small/2, p


def holm(ps):
    """Hiệu chỉnh Holm trong cùng họ phép thử."""
    order = sorted(range(len(ps)), key=ps.__getitem__)
    adj, running = [0.0]*len(ps), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(ps)-rank)*ps[i]))
        adj[i] = running
    return adj
