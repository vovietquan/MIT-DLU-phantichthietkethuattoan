"""Thuật toán so khớp chuỗi: ngây thơ, KMP (đơn mẫu và đa mẫu), Aho–Corasick.

Mọi hàm tìm kiếm trả về danh sách bộ (vị_trí_kết_thúc, chỉ_số_mẫu), với
vị_trí_kết_thúc là chỉ số (0-based) của ký tự cuối cùng của lần khớp trong văn bản.
Cách quy ước này giúp so sánh trực tiếp kết quả của các thuật toán.
"""
from array import array
from collections import deque


# ---------------------------------------------------------------- Ngây thơ
def naive_search(text, patterns):
    """Thuật toán ngây thơ O(n * sum|p|), dùng làm chuẩn đối chiếu tính đúng."""
    out = []
    n = len(text)
    for pid, p in enumerate(patterns):
        m = len(p)
        for i in range(n - m + 1):
            if text[i:i + m] == p:
                out.append((i + m - 1, pid))
    out.sort()
    return out


# ---------------------------------------------------------------- KMP
def prefix_function(p):
    """pi[i] = độ dài border dài nhất (tiền tố thực sự đồng thời là hậu tố) của p[0..i]."""
    m = len(p)
    pi = [0] * m
    k = 0
    for i in range(1, m):
        while k > 0 and p[i] != p[k]:
            k = pi[k - 1]
        if p[i] == p[k]:
            k += 1
        pi[i] = k
    return pi


def kmp_search_one(text, p, pi=None, pid=0, out=None):
    """Tìm mọi vị trí xuất hiện của một mẫu p trong text, O(n + m)."""
    if out is None:
        out = []
    if pi is None:
        pi = prefix_function(p)
    m = len(p)
    q = 0
    for i, c in enumerate(text):
        while q > 0 and c != p[q]:
            q = pi[q - 1]
        if c == p[q]:
            q += 1
            if q == m:
                out.append((i, pid))
                q = pi[q - 1]
    return out


def _check(patterns):
    pats = list(patterns)
    if not pats:
        raise ValueError("tập mẫu rỗng")
    if any(len(p) == 0 for p in pats):
        raise ValueError("không chấp nhận mẫu rỗng")
    return pats


class KMPMulti:
    """Đa mẫu bằng KMP: tiền xử lý k hàm tiền tố, quét văn bản k lần. O(k*n + m)."""

    def __init__(self, patterns):
        self.patterns = _check(patterns)
        self.pis = [prefix_function(p) for p in self.patterns]

    def search(self, text, sort=True):
        """sort=False: chỉ lõi so khớp; sort=True: thêm bước sắp xếp O(z log z)."""
        out = []
        for pid, (p, pi) in enumerate(zip(self.patterns, self.pis)):
            kmp_search_one(text, p, pi, pid, out)
        if sort:
            out.sort()
        return out

    def memory_cells(self):
        return sum(len(p) for p in self.patterns)


# ---------------------------------------------------------------- Aho–Corasick
class AhoCorasick:
    """Aho–Corasick với goto lưu bằng dict, liên kết thất bại và liên kết đầu ra.

    Xây dựng: O(m) lần thao tác dict (m = tổng độ dài mẫu); tìm kiếm: O(n + z).
    """

    def __init__(self, patterns):
        self.patterns = _check(patterns)
        self._dups = {}           # trạng thái -> các mã mẫu trùng lặp thêm vào sau
        self.goto = [{}]          # goto[s][c] = trạng thái con
        self.fail = [0]
        self.out = [-1]           # chỉ số mẫu kết thúc đúng tại s (-1 nếu không)
        self.dict_link = [0]      # trạng thái gần nhất theo chuỗi fail có out != -1
        for pid, p in enumerate(self.patterns):
            self._insert(p, pid)
        self._build_links()

    def _insert(self, p, pid):
        s = 0
        for c in p:
            nxt = self.goto[s].get(c)
            if nxt is None:
                nxt = len(self.goto)
                self.goto[s][c] = nxt
                self.goto.append({})
                self.fail.append(0)
                self.out.append(-1)
                self.dict_link.append(0)
            s = nxt
        if self.out[s] == -1:
            self.out[s] = pid
        else:                      # mẫu trùng lặp: giữ danh sách phụ
            self._dups.setdefault(s, []).append(pid)

    def _build_links(self):
        q = deque()
        for c, s in self.goto[0].items():
            self.fail[s] = 0
            q.append(s)
        while q:
            r = q.popleft()
            for c, s in self.goto[r].items():
                q.append(s)
                f = self.fail[r]
                while f and c not in self.goto[f]:
                    f = self.fail[f]
                self.fail[s] = self.goto[f].get(c, 0) if self.goto[f].get(c, 0) != s else 0
                fs = self.fail[s]
                self.dict_link[s] = fs if self.out[fs] != -1 else self.dict_link[fs]

    @property
    def n_states(self):
        return len(self.goto)

    def _emit(self, s, i, res):
        dups = self._dups
        if self.out[s] != -1:
            res.append((i, self.out[s]))
            if dups and s in dups:
                res.extend((i, d) for d in dups[s])
        t = self.dict_link[s]
        while t:
            res.append((i, self.out[t]))
            if dups and t in dups:
                res.extend((i, d) for d in dups[t])
            t = self.dict_link[t]

    def search(self, text, sort=True):
        goto, fail, out, dl = self.goto, self.fail, self.out, self.dict_link
        res = []
        s = 0
        for i, c in enumerate(text):
            while s and c not in goto[s]:
                s = fail[s]
            s = goto[s].get(c, 0)
            if out[s] != -1 or dl[s]:
                self._emit(s, i, res)
        if sort:
            res.sort()
        return res

    def memory_cells(self):
        """Số ô lưu trữ: cạnh goto + 3 mảng trạng thái."""
        return sum(len(g) for g in self.goto) + 3 * len(self.goto)


class AhoCorasickDFA(AhoCorasick):
    """Biến thể automaton đầy đủ (DFA): tính trước delta(s, c) cho mọi s và mọi lớp ký tự.

    Bảng chuyển phẳng kích thước n_states x (|Σ'|+1), Σ' = các ký tự xuất hiện trong
    tập mẫu, cột cuối dành cho "ký tự khác". Mỗi bước quét đúng một phép tra bảng.
    """

    def __init__(self, patterns):
        super().__init__(patterns)
        alphabet = sorted({c for p in self.patterns for c in p})
        self.cls = {c: i for i, c in enumerate(alphabet)}
        self.width = len(alphabet) + 1
        W = self.width
        delta = array("i", [0]) * (self.n_states * W)
        order = self._bfs_order()
        for s in order:
            base = s * W
            fbase = self.fail[s] * W
            g = self.goto[s]
            for c, ci in self.cls.items():
                t = g.get(c)
                if t is not None:
                    delta[base + ci] = t
                elif s:
                    delta[base + ci] = delta[fbase + ci]
            # cột "ký tự khác" luôn về 0
        self.delta = delta

    def _bfs_order(self):
        order, q = [], deque([0])
        while q:
            s = q.popleft()
            order.append(s)
            q.extend(self.goto[s].values())
        return order

    def search(self, text, sort=True):
        delta, W, cls = self.delta, self.width, self.cls
        other = W - 1
        out, dl = self.out, self.dict_link
        res = []
        s = 0
        get = cls.get
        for i, c in enumerate(text):
            s = delta[s * W + get(c, other)]
            if out[s] != -1 or dl[s]:
                self._emit(s, i, res)
        if sort:
            res.sort()
        return res

    def memory_cells(self):
        return len(self.delta) + 3 * self.n_states
