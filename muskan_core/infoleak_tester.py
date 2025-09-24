cat > muskan_core/infoleak_tester.py <<'PY'
# muskan_core/infoleak_tester.py
"""
Information leakage checks
- probes common paths that accidentally leak secrets or configuration
- conservative: only GETs and records if 200 / contains suspicious strings
Outputs: run_dir/infoleak_findings.json
"""
from pathlib import Path
import json, time, re
from typing import List, Dict, Any
import requests
from urllib.parse import urlparse, urljoin

COMMON_PATHS = [
    "/.env", "/.git/config", "/.git/HEAD", "/.htpasswd", "/config.php", "/.DS_Store", "/robots.txt", "/backup.zip", "/.git/index"
]

KEYWORDS = ["DB_PASSWORD","DB_USER","AWS_ACCESS_KEY_ID","PRIVATE_KEY","BEGIN RSA PRIVATE KEY","password","secret","api_key"]

def safe_get(url, timeout=6):
    try:
        return requests.get(url, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}

def _roots_from_endpoints(endpoints: List[Any]) -> List[str]:
    roots = set()
    for e in endpoints or []:
        if isinstance(e,str):
            u = e
        elif isinstance(e,dict):
            u = e.get("url") or e.get("uri") or e.get("link")
        else:
            u = None
        if not u:
            continue
        try:
            p = urlparse(u)
            root = f"{p.scheme}://{p.netloc}"
            roots.add(root)
        except Exception:
            pass
    return sorted(roots)

def run_infoleak_tests(run_dir: Path, endpoints: List[Any], max_checks:int=200) -> List[Dict[str,Any]]:
    run_dir = Path(run_dir); run_dir.mkdir(parents=True, exist_ok=True)
    findings = []
    roots = _roots_from_endpoints(endpoints)
    checked = 0
    for root in roots:
        for p in COMMON_PATHS:
            if checked >= max_checks:
                break
            checked += 1
            url = urljoin(root, p)
            resp = safe_get(url)
            if isinstance(resp, dict) and resp.get("error"):
                continue
            status = getattr(resp,"status_code",None)
            text = getattr(resp,"text","") or ""
            if status == 200:
                suspicious = []
                for k in KEYWORDS:
                    if k.lower() in text.lower():
                        suspicious.append(k)
                findings.append({"type":"infoleak","url":url,"status":status,"suspicious":suspicious,"len":len(text),"timestamp":time.time()})
    out = run_dir / "infoleak_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
PY
