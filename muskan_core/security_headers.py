# muskan_core/security_headers.py
"""
Simple security headers & cookie flag checker.
Reads nmap/xml or performs a simple HEAD/GET to the target and collects headers.
Outputs security_headers.json.
"""

import requests
import json
from pathlib import Path
from urllib.parse import urlparse

SAFE_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

def check_headers(target: str) -> dict:
    if not (target.startswith("http://") or target.startswith("https://")):
        target = "http://" + target
    try:
        r = requests.get(target, timeout=10, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}
    headers = {k.lower(): v for k, v in r.headers.items()}
    missing = [h for h in SAFE_HEADERS if h not in headers]
    cookies = r.headers.get("Set-Cookie", "")
    cookie_issues = []
    if "httponly" not in cookies.lower():
        cookie_issues.append("httponly_missing")
    if "secure" not in cookies.lower():
        cookie_issues.append("secure_missing")
    if "samesite" not in cookies.lower():
        cookie_issues.append("samesite_missing")
    return {"headers": headers, "missing": missing, "cookie_issues": cookie_issues}

def run_security_headers(run_dir: Path, target: str):
    res = check_headers(target)
    out = run_dir / "security_headers.json"
    out.write_text(json.dumps(res, indent=2))
    return res
