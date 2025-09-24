# muskan_core/clickjack_tester.py
"""
Clickjacking / Frame-Embedding Checker

Checks:
 - Presence and value of X-Frame-Options header
 - CSP frame-ancestors directive (if present)
 - Performs safe GETs for each endpoint (requests) and writes findings to disk.

Public API:
    run_clickjack_tests(run_dir: Path, endpoints: list, headers: dict=None, cookies: dict=None, max_checks: int=300) -> list

The function writes run_dir / "clickjack_findings.json" and returns the findings list.
It is safe for tests: `safe_request_get` can be monkeypatched to return a dict-like fake response.
"""
from pathlib import Path
import json
import re
import time
from typing import List, Dict, Any, Optional, Union
import requests

# ------------------------
# Safe request wrapper
# ------------------------
def safe_request_get(url: str, headers: Optional[Dict[str, str]] = None,
                     cookies: Optional[Dict[str, str]] = None, timeout: int = 10) -> Union[requests.Response, Dict[str, Any], None]:
    """
    Do a GET and return either requests.Response on success, a dict {'error': '...'} on failure,
    or None if something unexpected happens.

    Tests can monkeypatch this function to return dict-like fakes: {'status': 200, 'headers': {...}, 'text': '...'}
    """
    try:
        resp = requests.get(url, headers=headers, cookies=cookies, timeout=timeout, allow_redirects=True)
        return resp
    except Exception as e:
        return {"error": str(e)}

# ------------------------
# Helpers
# ------------------------
_CSP_FA_RE = re.compile(r"frame-ancestors\s+([^;]+)", flags=re.IGNORECASE)

def _parse_csp_for_frame_ancestors(csp_value: str) -> Optional[str]:
    if not csp_value:
        return None
    m = _CSP_FA_RE.search(csp_value)
    if not m:
        return None
    return m.group(1).strip()

def _normalize_endpoints(endpoints: List[Any]) -> List[str]:
    out: List[str] = []
    for e in endpoints or []:
        if isinstance(e, str):
            out.append(e)
        elif isinstance(e, dict):
            u = e.get("url") or e.get("uri") or e.get("link")
            if u:
                out.append(u)
    return out

def _headers_from_resp(resp: Union[requests.Response, Dict[str, Any]]) -> Dict[str, str]:
    """
    Return headers dictionary with lowercase keys.
    Supports requests.Response or dict-like with 'headers' key.
    """
    hdrs: Dict[str, str] = {}
    if resp is None:
        return hdrs
    if isinstance(resp, dict):
        raw = resp.get("headers") or {}
        # raw could be dict with mixed-case keys
        for k, v in raw.items():
            try:
                hdrs[str(k).lower()] = str(v)
            except Exception:
                pass
        return hdrs
    # requests.Response
    try:
        for k, v in resp.headers.items():
            hdrs[k.lower()] = v
    except Exception:
        pass
    return hdrs

def _status_from_resp(resp: Union[requests.Response, Dict[str, Any], None]) -> Optional[int]:
    if resp is None:
        return None
    if isinstance(resp, dict):
        return resp.get("status") or resp.get("status_code") or None
    try:
        return int(getattr(resp, "status_code", None))
    except Exception:
        return None

# ------------------------
# Main function
# ------------------------
def run_clickjack_tests(run_dir: Path,
                        endpoints: List[Any],
                        headers: Optional[Dict[str, str]] = None,
                        cookies: Optional[Dict[str, str]] = None,
                        max_checks: int = 300) -> List[Dict[str, Any]]:
    """
    Execute clickjacking checks for given endpoints.

    Args:
      run_dir: Path where findings file will be written
      endpoints: list of url strings or dicts with 'url'
      headers/cookies: optional request context
      max_checks: stop after this many URLs

    Returns:
      list of finding dicts
    """
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    findings: List[Dict[str, Any]] = []
    urls = _normalize_endpoints(endpoints)
    if not urls:
        (run_dir / "clickjack_findings.json").write_text(json.dumps(findings, indent=2))
        return findings

    checked = 0
    for url in urls:
        if checked >= max_checks:
            break
        checked += 1

        try:
            resp = safe_request_get(url, headers=headers, cookies=cookies, timeout=10)
            if resp is None:
                findings.append({
                    "type": "clickjacking",
                    "url": url,
                    "error": "no response",
                    "severity": "error",
                    "timestamp": time.time()
                })
                continue

            status = _status_from_resp(resp)
            hdrs = _headers_from_resp(resp)

            # Look for X-Frame-Options (case-insensitive) and CSP frame-ancestors
            xf = hdrs.get("x-frame-options")
            csp = hdrs.get("content-security-policy")
            fa = _parse_csp_for_frame_ancestors(csp) if csp else None

            # Determine severity and note
            if (not xf) and (not fa):
                severity = "high"
                note = "Missing X-Frame-Options and no CSP frame-ancestors — page likely embeddable"
            elif xf:
                xf_l = xf.lower()
                if "deny" in xf_l or "sameorigin" in xf_l:
                    severity = "low"
                    note = f"X-Frame-Options present and restrictive: {xf}"
                else:
                    severity = "medium"
                    note = f"X-Frame-Options present but non-standard/lenient: {xf}"
            elif fa:
                fa_s = fa.lower()
                if "none" in fa_s or "'none'" in fa_s:
                    severity = "low"
                    note = f"CSP frame-ancestors present and restrictive: {fa}"
                else:
                    severity = "medium"
                    note = f"CSP frame-ancestors present: {fa}"
            else:
                severity = "info"
                note = "No explicit frame protections detected, but no deterministic verdict."

            finding: Dict[str, Any] = {
                "type": "clickjacking",
                "url": url,
                "status": status,
                "x_frame_options": xf,
                "content_security_policy": csp,
                "csp_frame_ancestors": fa,
                "severity": severity,
                "note": note,
                "timestamp": time.time(),
            }
            findings.append(finding)

        except Exception as e:
            findings.append({
                "type": "clickjacking",
                "url": url,
                "error": str(e),
                "severity": "error",
                "timestamp": time.time()
            })

    # write results
    out = run_dir / "clickjack_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
