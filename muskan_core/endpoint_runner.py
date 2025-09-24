# muskan_core/endpoint_runner.py
"""
Endpoint runner: queue endpoints discovered by crawler/dirsearch and run
all applicable tests per-endpoint concurrently with throttling and consent checks.
"""

import time
import json
import re
import math
import hashlib
import urllib.parse as urlparse
from pathlib import Path
from typing import List, Dict, Any, Callable, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

# Import testers (they should accept run_dir, endpoints or endpoint, consent, ...)
# We'll attempt graceful imports; testers should return list[dict] for findings.
def _import(mod, func):
    try:
        m = __import__(mod, fromlist=[func])
        return getattr(m, func)
    except Exception:
        return None

run_xss_tests = _import("muskan_core.xss_tester", "run_xss_tests")
run_sqli_tests = _import("muskan_core.sqli_tester", "run_sqli_tests")
run_idor_tests = _import("muskan_core.idor_tester", "run_idor_tests")
run_clickjack = _import("muskan_core.clickjack_tester", "run_clickjack_tests")
run_cors = _import("muskan_core.cors_csp_tester", "run_cors_tests")
run_ssrf = _import("muskan_core.ssrf_tester", "run_ssrf_tests")
run_fileupload = _import("muskan_core.file_upload_tester", "run_fileupload_tests")
run_auth = _import("muskan_core.auth_session_tester", "run_auth_tests")
run_infoleak = _import("muskan_core.infoleak_tester", "run_infoleak_tests")

SAFE_SCHEMES = {"http", "https"}

def _safe_filename_for_url(url: str) -> str:
    h = hashlib.sha1(url.encode("utf-8")).hexdigest()[:12]
    u = re.sub(r"[^a-zA-Z0-9\-_\.]", "_", urlparse.urlsplit(url).path or "root")
    u = (u[:40] + "..") if len(u) > 40 else u
    return f"{u}_{h}.json"

def _is_out_of_scope(url: str, consent: Dict[str,Any]) -> bool:
    if not consent:
        return False
    oos = consent.get("out_of_scope", []) or []
    # compare host or ip
    try:
        h = urlparse.urlsplit(url).hostname or ""
        for pattern in oos:
            if pattern == h or pattern in h:
                return True
            # allow CIDR strings in out_of_scope - naive check for prefix
            if "/" in pattern:
                try:
                    # avoid heavy imports; simple prefix match for local nets
                    if h.startswith(pattern.split("/")[0]):
                        return True
                except Exception:
                    pass
    except Exception:
        return False
    return False

def _normalize_url(base: Optional[str], raw: str) -> Optional[str]:
    raw = raw.strip()
    if raw.startswith("//"):
        raw = "http:" + raw
    if raw.startswith("mailto:") or raw.startswith("javascript:"):
        return None
    try:
        if base:
            out = urlparse.urljoin(base, raw)
        else:
            out = raw
        p = urlparse.urlsplit(out)
        if p.scheme.lower() not in SAFE_SCHEMES:
            return None
        # remove fragment
        new = urlparse.urlunsplit((p.scheme, p.netloc, p.path, p.query, ""))
        return new
    except Exception:
        return None

def build_endpoint_queue(run_dir: Path, crawler_json: Path, dirsearch_out: Path=None) -> List[str]:
    """
    Read crawler.json (list of endpoints or pages) and dirsearch output (plain text)
    and return deduped normalized list of URLs prioritized (dirsearch first).
    """
    urls = []
    seen = set()

    # dirsearch: includes lines like "200   49KB  http://host/path"
    if dirsearch_out and dirsearch_out.exists():
        for line in dirsearch_out.read_text(errors="ignore").splitlines():
            parts = line.strip().split()
            # find first substring that looks like http(s)://
            for p in parts:
                if p.startswith("http://") or p.startswith("https://"):
                    u = _normalize_url(None, p)
                    if u and u not in seen:
                        urls.append(u)
                        seen.add(u)
                    break

    # crawler json: assume list of URLs or dicts with 'url'
    if crawler_json and crawler_json.exists():
        try:
            cdata = json.loads(crawler_json.read_text())
            for item in cdata:
                u = None
                if isinstance(item, str):
                    u = _normalize_url(None, item)
                elif isinstance(item, dict):
                    # prefer 'url' or 'link' fields; also extract from 'forms'
                    u = _normalize_url(None, item.get("url") or item.get("link") or "")
                    # if forms present, include action urls
                    for f in item.get("forms", []) or []:
                        action = _normalize_url(None, f.get("action") or "")
                        if action and action not in seen:
                            urls.append(action); seen.add(action)
                if u and u not in seen:
                    urls.append(u); seen.add(u)
        except Exception:
            pass

    # fallback: run_dir may have subdomains.json or manual list
    subpath = run_dir / "subdomains.json"
    if subpath.exists():
        try:
            sdata = json.loads(subpath.read_text())
            for s in sdata:
                if isinstance(s, str):
                    possible = _normalize_url(None, f"http://{s}")
                    if possible and possible not in seen:
                        urls.append(possible); seen.add(possible)
        except Exception:
            pass

    return urls

def run_tests_on_endpoint(endpoint: str, run_dir: Path, consent: Dict[str,Any], testers: Dict[str, Callable], verbose: bool=False, confirm_mode: str="no") -> List[Dict[str,Any]]:
    """
    Run applicable testers on a single endpoint.
    Return list of findings for that endpoint.
    """
    findings = []
    if _is_out_of_scope(endpoint, consent):
        if verbose:
            print("    skipping OOS:", endpoint)
        return findings

    # write a small per-endpoint dir
    pedir = run_dir / "per_endpoint"
    pedir.mkdir(exist_ok=True)
    fname = _safe_filename_for_url(endpoint)
    outfile = pedir / fname

    # For paramized queries, parse query params
    parsed = urlparse.urlsplit(endpoint)
    params = urlparse.parse_qs(parsed.query)

    # Candidate tests:
    # 1) XSS -> needs list of params or use reflected injection on path/query
    if run_xss_tests:
        try:
            # Many xss testers accept run_dir, endpoints list, target etc.
            res = run_xss_tests(run_dir, [{"url": endpoint, "params": params}], parsed.hostname, max_checks=50)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 2) SQLi -> param-aware
    if run_sqli_tests and params:
        try:
            res = run_sqli_tests(run_dir, [{"url": endpoint, "params": params}], consent, confirm_mode=confirm_mode, max_checks=50)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 3) IDOR (if endpoint appears resource-like)
    if run_idor_tests:
        try:
            res = run_idor_tests(run_dir, [{"url": endpoint}], consent, confirm_mode="no", max_checks=20)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 4) Clickjacking / headers / CSP
    if run_clickjack:
        try:
            res = run_clickjack(run_dir, [{"url": endpoint}], max_checks=1)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 5) CORS/CSP specific
    if run_cors:
        try:
            res = run_cors(run_dir, [{"url": endpoint}], max_checks=5)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 6) SSRF check (for endpoints that accept URLs or file params)
    if run_ssrf:
        try:
            res = run_ssrf(run_dir, [{"url": endpoint}], max_checks=5)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 7) File upload detection
    if run_fileupload:
        try:
            res = run_fileupload(run_dir, [{"url": endpoint}], max_checks=5)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 8) Auth/session info leak
    if run_auth:
        try:
            res = run_auth(run_dir, [{"url": endpoint}], max_checks=5)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # 9) Info leak / headers
    if run_infoleak:
        try:
            res = run_infoleak(run_dir, [{"url": endpoint}], max_checks=2)
            if res:
                findings.extend(res)
        except Exception:
            pass

    # Save per-endpoint results
    try:
        outfile.write_text(json.dumps({"url": endpoint, "findings": findings}, indent=2))
    except Exception:
        pass
    return findings

def run_endpoint_queue(run_dir: Path, crawler_json: Path, dirsearch_out: Path=None, consent: Dict[str,Any]=None,
                       max_workers: int = 6, rate_limit_per_worker: float = 0.5, confirm_mode: str="no", stop_event=None):
    """
    Discover endpoints and process them concurrently.
    rate_limit_per_worker: minimum seconds between requests per worker (throttling)
    """
    consent = consent or {}
    endpoints = build_endpoint_queue(run_dir, crawler_json, dirsearch_out)
    if not endpoints:
        return []

    findings_all = []
    # finalize small closure for a worker executing a single endpoint
    def worker(endpoint):
        start = time.time()
        res = run_tests_on_endpoint(endpoint, run_dir, consent or {}, {}, confirm_mode=confirm_mode)
        # throttle
        elapsed = time.time() - start
        if rate_limit_per_worker > elapsed:
            time.sleep(rate_limit_per_worker - elapsed)
        return (endpoint, res)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(worker, ep): ep for ep in endpoints}
        for fut in as_completed(futures):
            if stop_event and stop_event.is_set():
                # cancel remaining
                break
            try:
                ep, res = fut.result()
                if res:
                    findings_all.extend(res)
            except Exception:
                pass

    # write aggregated findings
    out = run_dir / "per_endpoint_findings.json"
    try:
        out.write_text(json.dumps(findings_all, indent=2))
    except Exception:
        pass
    return findings_all
