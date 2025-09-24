# muskan_core/idor_tester.py

import json
import re
import threading
from pathlib import Path
from typing import List, Dict, Any, Optional
import requests

# --------------------------
# Helpers
# --------------------------
def safe_request_get(url, cookies=None, headers=None, timeout=10):
    """Safe GET wrapper around requests, returns requests.Response or None."""
    try:
        resp = requests.get(url, cookies=cookies, headers=headers, timeout=timeout)
        return resp
    except Exception:
        return None


def response_fingerprint(resp):
    """Return a compact fingerprint for comparison. Works with requests.Response or fake dicts (for tests)."""
    if not resp:
        return None

    if isinstance(resp, dict):  # fake object in tests
        return {
            "status": resp.get("status"),
            "len": len(resp.get("text") or ""),
            "snippet": (resp.get("text") or "")[:80],
        }

    return {
        "status": resp.status_code,
        "len": len(resp.text or ""),
        "snippet": (resp.text[:80] if resp.text else ""),
    }


def mutate_url(url: str, value: str, newval: str) -> str:
    """Replace a parameter value in URL with a new one."""
    return re.sub(rf"({value})(\b)", newval, url)


# --------------------------
# IDOR main logic
# --------------------------
def run_idor_tests(
    run_dir: Path,
    endpoints: List[Any],
    consent: Dict[str, Any],
    stop_event: Optional[threading.Event] = None,
    max_checks: int = 200,
    cookies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """
    Try to detect IDOR issues by mutating numeric IDs, UUIDs, filenames.
    Returns list of findings.
    """
    findings = []
    checked = 0

    for ep in endpoints:
        if stop_event and stop_event.is_set():
            break
        url = ep.get("url") if isinstance(ep, dict) else str(ep)

        # Extract parameters
        if "?" not in url:
            continue
        base, qs = url.split("?", 1)
        params = qs.split("&")

        for p in params:
            if "=" not in p:
                continue
            k, v = p.split("=", 1)

            # Original response
            orig = safe_request_get(url, cookies=cookies, headers=headers)
            orig_fp = response_fingerprint(orig)

            # Try mutations
            candidates = []
            if v.isdigit():
                # Numeric ID: try +1, +2, -1
                try:
                    num = int(v)
                    candidates.extend([str(num + 1), str(num + 2), str(max(0, num - 1))])
                except Exception:
                    pass
            if re.match(r"^[0-9a-fA-F-]{8,}$", v):
                # UUID: tweak last char
                candidates.append(v[:-1] + ("a" if v[-1] != "a" else "b"))
            if v.endswith((".jpg", ".png", ".pdf", ".txt")):
                # File path: swap file number
                candidates.append(v.replace("1", "2"))

            for newv in candidates:
                newurl = mutate_url(url, v, newv)
                alt = safe_request_get(newurl, cookies=cookies, headers=headers)
                alt_fp = response_fingerprint(alt)

                if not alt_fp or not orig_fp:
                    continue

                # Heuristic difference
                diff = (
                    (orig_fp["status"] != alt_fp["status"]) or
                    abs(orig_fp["len"] - alt_fp["len"]) > 50
                )

                if diff:
                    findings.append({
                        "type": "idor",
                        "endpoint": url,
                        "param": k,
                        "original": v,
                        "alt": newv,
                        "orig_fp": orig_fp,
                        "alt_fp": alt_fp,
                    })

                checked += 1
                if checked >= max_checks:
                    break
            if checked >= max_checks:
                break
        if checked >= max_checks:
            break

    # Save
    outpath = run_dir / "idor_findings.json"
    outpath.write_text(json.dumps(findings, indent=2))
    return findings
