# muskan_parsers/dirsearch_parser.py
from pathlib import Path
import re, json, urllib.parse

def parse_dirsearch(txt_path: str, base_url: str = None):
    p = Path(txt_path)
    if not p.exists():
        return {"urls": [], "candidates": []}
    text = p.read_text(errors="ignore")
    urls = []
    candidates = []
    for line in text.splitlines():
        line = line.strip()
        m = re.search(r"(https?://\S+|/[\w\-/\.\?\=\&%]+)", line)
        if m:
            u = m.group(1)
            if u.startswith("/") and base_url:
                u = urllib.parse.urljoin(base_url, u)
            urls.append(u)
            status_m = re.search(r"\[(\d{3})\]", line)
            candidates.append({"line": line, "url": u, "status": int(status_m.group(1)) if status_m else None})
    uniq = []
    seen=set()
    for c in candidates:
        if c["url"] not in seen:
            seen.add(c["url"])
            uniq.append(c)
    return {"urls":[c["url"] for c in uniq], "candidates": uniq}
