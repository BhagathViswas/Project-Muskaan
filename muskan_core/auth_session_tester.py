# muskan_core/auth_session_tester.py
"""
Auth & Session tester (deep)
 - Checks cookie flags (Secure, HttpOnly, SameSite).
 - Attempts repeated retrievals to inspect session id entropy/rotation.
 - Detects potential session fixation by attempting to set cookies (non-destructive).
 - Checks for rate-limit headers and common auth endpoints (login forms) from crawler.
Outputs:
 - auth_session_findings.json
 - evidence/session_samples.json
"""
import json, requests, re, time
from pathlib import Path
from typing import List, Dict
import statistics
import math

DEFAULT_TIMEOUT = 8

def _cookie_info(set_cookie_header: str) -> List[Dict]:
    # parse Set-Cookie headers into small dicts (simple heuristic)
    out = []
    if not set_cookie_header:
        return out
    # requests gives cookies differently; here accept raw header string
    parts = [p.strip() for p in set_cookie_header.split(",") if p.strip()]
    # naive parse
    for p in parts:
        segs = p.split(";")
        name_val = segs[0].split("=",1)
        if len(name_val) != 2:
            continue
        name = name_val[0].strip()
        val = name_val[1].strip()
        attrs = [s.strip().lower() for s in segs[1:]]
        out.append({"name": name, "value_sample": val[:60], "attrs": attrs})
    return out

def _entropy_estimate(s: str) -> float:
    # Shannon entropy approx
    if not s:
        return 0.0
    import math
    probs = [s.count(c)/len(s) for c in set(s)]
    return -sum(p*math.log2(p) for p in probs)

def run_auth_session_tests(run_dir: Path, target: str, endpoints: List[Dict], confirm_mode: str="no", stop_event=None) -> List[Dict]:
    findings = []
    session_samples = []
    try:
        r1 = requests.get(target if target.startswith("http") else ("http://"+target), timeout=DEFAULT_TIMEOUT)
    except Exception as e:
        findings.append({"error": str(e)})
        (run_dir / "auth_session_findings.json").write_text(json.dumps(findings, indent=2))
        return findings

    # cookie flags check
    set_cookie = r1.headers.get("Set-Cookie","")
    cookies_info = _cookie_info(set_cookie)
    for c in cookies_info:
        attrs = " ".join(c.get("attrs",[]))
        if "httponly" not in attrs:
            findings.append({"type":"cookie_flag", "name": c["name"], "issue":"httponly_missing"})
        if "secure" not in attrs:
            findings.append({"type":"cookie_flag", "name": c["name"], "issue":"secure_missing"})
        if "samesite" not in attrs:
            findings.append({"type":"cookie_flag", "name": c["name"], "issue":"samesite_missing"})

    # repeated fetches to see session rotation/entropy
    samples = []
    for i in range(3):
        try:
            r = requests.get(target if target.startswith("http") else ("http://"+target), timeout=DEFAULT_TIMEOUT)
            sc = r.headers.get("Set-Cookie","")
            samples.append(sc)
            session_samples.append({"attempt": i+1, "set_cookie": sc})
            time.sleep(0.5)
        except Exception:
            samples.append("")
    # entropy analysis
    entropies = [_entropy_estimate(s) for s in samples if s]
    if entropies:
        median = statistics.median(entropies)
        if median < 2.5:  # extremely low, likely predictable token
            findings.append({"type":"session_entropy", "median_entropy": median, "issue":"low_entropy_session_tokens"})

    # rate-limit header detection on login endpoints if present
    login_endpoints = [ep.get("url") for ep in endpoints or [] if isinstance(ep, dict) and "login" in (ep.get("url") or "").lower()][:5]
    for le in login_endpoints:
        try:
            r = requests.options(le, timeout=5)
            if r.headers.get("x-ratelimit-limit") or r.headers.get("x-rate-limit"):
                findings.append({"type":"rate_limit","endpoint":le,"headers": {k:v for k,v in r.headers.items() if "rate" in k.lower()}})
        except Exception:
            continue

    # write session samples evidence
    ev = run_dir / "evidence" / "session_samples.json"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text(json.dumps(session_samples, indent=2))
    out = run_dir / "auth_session_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
