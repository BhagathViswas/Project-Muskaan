# muskan_core/cors_csp_tester.py
"""
CORS and CSP Tester

Checks:
- CORS misconfigurations (Access-Control-Allow-Origin: *, null, or reflection)
- CSP issues (missing CSP, weak directives, missing frame-ancestors)
"""

from pathlib import Path
import json
import time
from typing import List, Dict, Any, Optional
import requests


def safe_request_get(url: str, headers: dict = None, cookies: dict = None, timeout: int = 10):
    """Safe GET wrapper (allows monkeypatching in tests)."""
    try:
        return requests.get(url, headers=headers, cookies=cookies, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}


def analyze_cors(headers: Dict[str, str]) -> List[str]:
    issues = []
    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials")

    if acao:
        if acao == "*":
            issues.append("CORS_any_origin")
            if acac and acac.lower() == "true":
                issues.append("CORS_any_origin_with_credentials")
        elif "null" in acao.lower():
            issues.append("CORS_null_origin")
        # reflection check example: echoing back a specific origin
        if acao.startswith("http"):
            issues.append(f"CORS_reflects:{acao}")
    else:
        issues.append("CORS_missing")

    return issues


def analyze_csp(headers: Dict[str, str]) -> List[str]:
    issues = []
    csp = headers.get("content-security-policy")

    if not csp:
        issues.append("CSP_missing")
    else:
        # Check for frame-ancestors
        if "frame-ancestors" not in csp:
            issues.append("CSP_missing_frame_ancestors")

        # Check if wildcards are allowed
        if "*" in csp:
            issues.append("CSP_allows_wildcard")

        # Check unsafe-inline
        if "unsafe-inline" in csp:
            issues.append("CSP_allows_unsafe_inline")

    return issues


def run_cors_tests(run_dir: Path, endpoints: List[Any], headers: Dict[str, str] = None,
                   cookies: Dict[str, str] = None, max_checks: int = 300) -> List[Dict[str, Any]]:
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    findings: List[Dict[str, Any]] = []
    checked = 0

    for e in endpoints or []:
        if checked >= max_checks:
            break
        url = e if isinstance(e, str) else e.get("url")
        if not url:
            continue
        checked += 1

        try:
            resp = safe_request_get(url, headers=headers, cookies=cookies, timeout=10)

            if isinstance(resp, dict) and "error" in resp:
                findings.append({
                    "type": "cors_csp",
                    "url": url,
                    "error": resp["error"],
                    "severity": "error",
                    "timestamp": time.time()
                })
                continue

            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            cors_issues = analyze_cors(hdrs)
            csp_issues = analyze_csp(hdrs)

            for issue in cors_issues + csp_issues:
                findings.append({
                    "type": "cors_csp",
                    "url": url,
                    "issue": issue,
                    "status": resp.status_code,
                    "timestamp": time.time()
                })

        except Exception as e:
            findings.append({
                "type": "cors_csp",
                "url": url,
                "error": str(e),
                "severity": "error",
                "timestamp": time.time()
            })

    out = Path(run_dir) / "cors_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings

