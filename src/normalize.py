"""Chuẩn hóa dòng log trước khi so khớp."""
import html
from urllib.parse import unquote_plus


def normalize(line, decode_rounds=2):
    """Giải mã URL tối đa decode_rounds lần (bắt mã hóa kép), giải mã thực thể HTML,
    chuyển chữ thường, gộp khoảng trắng."""
    s = line
    for _ in range(decode_rounds):
        t = unquote_plus(s)
        if t == s:
            break
        s = t
    s = html.unescape(s)
    s = s.lower()
    s = " ".join(s.split())
    return s


def raw(line):
    """Không chuẩn hóa (dùng để đo ảnh hưởng của chuẩn hóa)."""
    return line
