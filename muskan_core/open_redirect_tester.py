# muskan_core/open_redirect_tester.py
"""
Open redirect passive detector.

- Scans crawler endpoints and parameters for commonly-named redirect params.
- Generates PoC URLs (do not auto-follow).
- Optionally, if confirm_mode == "yes", performs a single request to see if redirect occurs.
"""

import json
import os
import re
import shlex
import requests
from pathlib import Path
from typing import List, Dict

REDIRECT_PARAM_NAMES = ["redirect", "next", "url", "target", "dest", "destination", "return", "callback"]

def _looks_like_redirect_param(name: str) -> bool:
    if not name:
        return False
    ln = name.lower()
    for p in REDIRECT_PARAM_NAMES:
        if p in ln:
            return True
    return False

def find_redirect_candidates(ep: Dict) -> List[Dict]:
    candidates = []
    # forms
    forms = ep.get("forms") or []
    for f in forms:
        action = f.get("action") or ep.get("url") or ""
        inputs = f.get("inputs") or f.get("fields") or []
        for inp in inputs:
            if isinstance(inp, dict):
                name = inp.get("name") or ""
            else:
                name = str(inp)
            if _looks_like_redirect_param(name):
                candidates.append({"endpoint": action, "param": name, "method": f.get("method", "GET").upper()})
    # querystrings
    url = ep.get("url") or ""
    if "?" in url:
        qs = url.split("?",1)[1]
        for pair in qs.split("&"):
            if "=" in pair:
                k, _ = pair.split("=",1)
                if _looks_like_redirect_param(k):
                    candidates.append({"endpoint": url.split("?")[0], "param": k, "method": "GET"})
    return candidates

def run_open_redirect_tests(run_dir: Path, endpoints: List[Dict], confirm_mode: str="no", stop_event=None, max_checks:int=500) -> List[Dict]:
    findings = []
    checked = 0
    for ep in endpoints:
        if stop_event and stop_event.is_set():
            break
        candidates = find_redirect_candidates(ep)
        for c in candidates:
            if checked >= max_checks:
                break
            checked += 1
            poc_target = "https://example.com/"
            poc_url = f"{c['endpoint']}?{c['param']}={poc_target}"
            finding = {
                "type": "open_redirect",
                "endpoint": c["endpoint"],
                "param": c["param"],
                "poc": poc_url,
                "reason": "redirect-like parameter detected"
            }
            if confirm_mode == "yes":
                try:
                    r = requests.get(poc_url, timeout=8, allow_redirects=False)
                    finding["probe_status"] = {"rc": r.status_code, "headers": dict(r.headers)}
                    # If the server sends a Location header pointing to our poc target, it's likely vulnerable
                    loc = r.headers.get("Location","")
                    if poc_target in loc:
                        finding["confirmed"] = True
                except Exception as e:
                    finding["probe_error"] = str(e)
            findings.append(finding)

    out = run_dir / "openredirect_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
