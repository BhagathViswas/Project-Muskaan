cat > muskan_core/auth_tester.py <<'PY'
# muskan_core/auth_tester.py
"""
Authentication & Session Tester
- Checks cookie flags (HttpOnly, Secure, SameSite)
- Looks for login forms on common login endpoints in the crawler results
- Performs a safe "session fixation" probe by requesting the page with a synthetic cookie
Outputs: run_dir/auth_findings.json
"""
import time
import json
from pathlib import Path
from typing import List, Dict, Any, Optional
import re
import requests
from urllib.parse import urljoin

def safe_get(url, headers=None, cookies=None, timeout=8):
    try:
        return requests.get(url, headers=headers, cookies=cookies, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}

def _normalize(endpoints: List[Any]) -> List[str]:
    out = []
    for e in endpoints or []:
        if isinstance(e, str):
            out.append(e)
        elif isinstance(e, dict):
            u = e.get("url") or e.get("uri") or e.get("link")
            if u:
                out.append(u)
    return sorted(set(out))

LOGIN_CANDIDATES = [
    "/login", "/user/login", "/users/login", "/signin", "/account/login", "/auth/login"
]

def analyze_cookies(resp) -> List[Dict[str,str]]:
    findings = []
    if resp is None:
        return findings
    if isinstance(resp, dict):
        hdrs = resp.get("headers") or {}
    else:
        hdrs = getattr(resp, "headers", {}) or {}
    setcookie = hdrs.get("set-cookie") or hdrs.get("Set-Cookie") or hdrs.get("set-cookie".lower())
    if not setcookie and isinstance(hdrs, dict):
        # requests returns dict of header keys; there might be multiple Set-Cookie entries
        cookies = []
        for k, v in hdrs.items():
            if k.lower() == "set-cookie":
                cookies.append(v)
        if cookies:
            setcookie = "\n".join(cookies)
    if not setcookie:
        return findings
    # parse multiple cookies
    for line in str(setcookie).splitlines():
        cookie = line.strip()
        if not cookie:
            continue
        flags = {}
        flags['raw'] = cookie
        flags['httponly'] = bool(re.search(r';\s*httponly', cookie, flags=re.IGNORECASE))
        flags['secure'] = bool(re.search(r';\s*secure', cookie, flags=re.IGNORECASE))
        m = re.match(r'([^=]+)=', cookie)
        flags['name'] = m.group(1) if m else None
        # sameSite
        flags['samesite'] = None
        m2 = re.search(r'SameSite\s*=\s*([^;]+)', cookie, flags=re.IGNORECASE)
        if m2:
            flags['samesite'] = m2.group(1)
        findings.append(flags)
    return findings

def run_auth_tests(run_dir: Path, endpoints: List[Any], headers: Dict[str,str]=None, cookies: Dict[str,str]=None, max_checks:int=200) -> List[Dict[str,Any]]:
    run_dir = Path(run_dir); run_dir.mkdir(parents=True, exist_ok=True)
    urls = _normalize(endpoints)
    findings = []
    checked = 0

    # quick: probe root + candidate login paths on same host (if any)
    root_sites = set()
    for u in urls:
        try:
            from urllib.parse import urlparse
            p = urlparse(u)
            root_sites.add(f"{p.scheme}://{p.netloc}")
        except Exception:
            pass

    probe_urls = list(root_sites)
    for base in list(root_sites):
        for p in LOGIN_CANDIDATES:
            probe_urls.append(urljoin(base, p))

    for url in probe_urls:
        if checked >= max_checks:
            break
        checked += 1
        try:
            resp = safe_get(url, headers=headers, cookies=cookies, timeout=8)
            if isinstance(resp, dict) and resp.get("error"):
                findings.append({"type":"auth","url":url,"error":resp.get("error"),"timestamp":time.time()})
                continue
            status = getattr(resp, "status_code", None)
            text = getattr(resp, "text", "")[:3000] if not isinstance(resp, dict) else resp.get("text","")[:3000]
            cookie_info = analyze_cookies(resp)
            note = ""
            # detect form-based login
            login_detected = False
            if isinstance(text, str) and re.search(r'<form[^>]+(login|signin|password|username|user)', text, flags=re.IGNORECASE):
                login_detected = True
                note = "login form detected"
            findings.append({
                "type":"auth",
                "url": url,
                "status": status,
                "login_form": login_detected,
                "cookie_info": cookie_info,
                "note": note,
                "timestamp": time.time()
            })
        except Exception as e:
            findings.append({"type":"auth","url":url,"error":str(e),"timestamp":time.time()})

    # session fixation check: pick one root and request with synthetic cookie value to see if response differs
    for base in list(root_sites)[:2]:
        if checked >= max_checks:
            break
        checked += 1
        test_url = base + "/"
        try:
            resp_orig = safe_get(test_url, timeout=6)
            resp_fix = safe_get(test_url, cookies={"muskan_test_fix":"1"}, timeout=6)
            # simple fingerprint
            def fp(r):
                if r is None: return None
                if isinstance(r, dict): return (r.get("status"), len(r.get("text","")))
                return (getattr(r,"status_code",None), len(getattr(r,"text","") or ""))
            if fp(resp_orig) != fp(resp_fix):
                findings.append({"type":"auth","url":test_url,"issue":"session_response_diff_on_cookie","note":"response differs when sending arbitrary cookie (possible session fixation or cookie-influenced behavior)","timestamp":time.time()})
        except Exception:
            pass

    out = Path(run_dir)/ "auth_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
PY
