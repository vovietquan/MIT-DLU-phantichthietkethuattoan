"""Tập mẫu chữ ký (so khớp chính xác, sau chuẩn hóa chữ thường).

Mỗi mẫu: (mã, chuỗi, nhóm tấn công, mức độ). Các chuỗi được chọn lọc thủ công
theo các nhóm tấn công phổ biến trong OWASP Top 10 (Injection) và các dấu hiệu
quen thuộc trong tập luật OWASP CRS / Snort; đây là tập mẫu minh họa cho thực nghiệm,
không phải bản sao của tập luật nào.
"""
import random

_BASE = {
    "sqli": ["union select", "union all select", "' or '1'='1", "' or 1=1", "\" or \"1\"=\"1",
             "or 1=1--", "' and 1=1", "' and 1=2", "order by 1--", "sleep(", "benchmark(",
             "waitfor delay", "information_schema", "@@version", "load_file(", "into outfile",
             "xp_cmdshell", "; drop table", "group_concat(", "concat(0x", "char(", "extractvalue(",
             "updatexml(", "pg_sleep(", "sysobjects", "'--", "admin'--", "' #"],
    "xss": ["<script", "</script>", "javascript:", "onerror=", "onload=", "onmouseover=",
            "<img src=", "<svg", "<iframe", "document.cookie", "alert(", "prompt(",
            "eval(", "string.fromcharcode", "<body onload", "src=javascript", "<object", "<embed"],
    "traversal": ["../", "..\\", "/etc/passwd", "/etc/shadow", "c:\\windows\\win.ini",
                  "boot.ini", "/proc/self/environ", "file://", "php://filter", "php://input",
                  "expect://", "data://text"],
    "cmdi": [";cat ", "|cat ", "; ls", "|ls", "&& whoami", "; whoami", "|id", "`id`", "$(id)",
             "/bin/sh", "/bin/bash", "nc -e", "wget http", "curl http", "; uname", "ping -c"],
    "scanner": ["sqlmap", "nikto", "nmap", "acunetix", "masscan", "dirbuster", "wpscan",
                "zgrab", "nessus", "openvas", "gobuster", "hydra"],
    "sensitive": ["/.env", "/.git/", "/wp-config.php", "/phpmyadmin", "/server-status",
                  "/.htaccess", "/web.config", "/backup.sql", "/config.php.bak", "/.ds_store",
                  "/id_rsa", "/actuator/env"],
    "ssh": ["failed password for", "invalid user", "possible break-in attempt",
            "authentication failure", "maximum authentication attempts exceeded",
            "did not receive identification string", "bad protocol version identification"],
}

SEVERITY = {"sqli": "high", "xss": "high", "traversal": "high", "cmdi": "critical",
            "scanner": "medium", "sensitive": "medium", "ssh": "medium"}


def base_signatures():
    sigs = []
    for group, items in _BASE.items():
        for s in items:
            sigs.append((f"{group.upper()}-{len([x for x in sigs if x[2] == group]) + 1:03d}",
                         s.lower(), group, SEVERITY[group]))
    return sigs


def scaled_patterns(k, seed=7, min_len=5, max_len=16):
    """Tập k mẫu dùng cho thực nghiệm quy mô: mẫu chữ ký thật + mẫu bổ sung sinh ngẫu nhiên
    (chữ thường, chữ số, ký tự đặc biệt thường gặp trong payload), hầu như không khớp."""
    real = [s for _, s, _, _ in base_signatures()]
    if k <= len(real):
        return real[:k]
    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_-=/<>'\"();."
    extra, seen = [], set(real)
    while len(real) + len(extra) < k:
        p = "".join(rng.choice(alphabet) for _ in range(rng.randint(min_len, max_len)))
        if p not in seen:
            seen.add(p)
            extra.append(p)
    return real + extra


if __name__ == "__main__":
    sigs = base_signatures()
    print(len(sigs), "chữ ký;", {g: sum(1 for s in sigs if s[2] == g) for g in _BASE})
