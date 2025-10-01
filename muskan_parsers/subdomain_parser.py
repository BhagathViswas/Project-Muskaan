# muskan_parsers/subdomain_parser.py
from pathlib import Path
import socket, json

def parse_subdomains(path: str, resolve: bool = False):
    p = Path(path)
    if not p.exists():
        return {"subdomains": []}
    lines = [l.strip() for l in p.read_text().splitlines() if l.strip()]
    uniq = sorted(set(lines))
    out=[]
    for s in uniq:
        item = {"domain": s}
        if resolve:
            try:
                item["ips"] = socket.gethostbyname_ex(s)[2]
            except:
                item["ips"] = []
        out.append(item)
    return {"count": len(out), "subdomains": out}
