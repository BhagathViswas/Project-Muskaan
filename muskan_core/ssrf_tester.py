cat > muskan_core/ssrf_tester.py <<'PY'
# muskan_core/ssrf_tester.py
"""
SSRF Probe (conservative)
- Extracts candidate parameters from crawler endpoints (keys like url, callback, next, redirect)
- For each candidate sends a harmless probe redirecting to internal addresses like http://127.0.0.1:9
- Records if the response differs (reflection or success) — conservative detection only
Writes ssrf_findings.json
"""
from pathlib import Path
import json
import re
import time
import requests
from typing import List, Dict, Any
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin

def safe_get(url, headers=None, cookies=None, timeout=8):
    try:
        return requests.get(url, headers=headers, cookies=cookies, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}

_PARAM_KEYS = ["url","callback","next","redirect","return","rurl","target","u","dest","continue","data"]

def _normalize_endpoints(endpoints: List[Any]) -> List[str]:
    out = []
    for e in endpoints or []:
        if isinstance(e,str): out.append(e)
        elif isinstance(e,dict):
            u = e.get("url") or e.get("uri") or e.get("link")
            if u: out.append(u)
    return out

def _extract_candidates(url: str):
    try:
        p = urlparse(url)
        q = parse_qs(p.query)
        candidates = []
        for k in q:
            if k.lower() in _PARAM_KEYS or any(k.lower().endswith(s) for s in ["url","uri","redirect","callback","next","return"]):
                for v in q[k]:
                    candidates.append((k,v))
        return candidates
    except Exception:
        return []

def run_ssrf_tests(run_dir: Path, endpoints: List[Any], headers: Dict[str,str]=None, cookies: Dict[str,str]=None, max_checks:int=300) -> List[Dict[str,Any]]:
    run_dir = Path(run_dir); run_dir.mkdir(parents=True, exist_ok=True)
    findings = []
    urls = _normalize_endpoints(endpoints)
    checked = 0
    probe_targets = ["http://127.0.0.1:9", "http://192.168.0.1:9", "http://localhost:9"]

    for url in urls:
        if checked >= max_checks:
            break
        checked += 1
        try:
            candidates = _extract_candidates(url)
            if not candidates:
                continue
            # baseline
            baseline = safe_get(url, headers=headers, cookies=cookies, timeout=6)
            base_fp = (baseline.get("status") if isinstance(baseline,dict) else getattr(baseline,"status_code",None), (baseline.get("text","") if isinstance(baseline,dict) else (getattr(baseline,"text","") or ""))[:400])
            for (param, val) in candidates:
                for probe in probe_targets[:1]:  # conservative: only first probe
                    try:
                        # build modified url
                        new_q = {}
                        from urllib.parse import parse_qsl
                        p = urlparse(url)
                        qsl = parse_qsl(p.query, keep_blank_values=True)
                        qsl_mod = [(k, (probe if k==param else v)) for (k,v) in qsl]
                        new_query = urlencode(qsl_mod)
                        new_url = urlunparse((p.scheme,p.netloc,p.path,p.params,new_query,p.fragment))
                        resp = safe_get(new_url, headers=headers, cookies=cookies, timeout=6)
                        fp = (resp.get("status") if isinstance(resp,dict) else getattr(resp,"status_code",None), (resp.get("text","") if isinstance(resp,dict) else (getattr(resp,"text","") or ""))[:400])
                        if fp != base_fp:
                            findings.append({
                                "type":"ssrf",
                                "url": url,
                                "param": param,
                                "probe": probe,
                                "evidence": {"baseline": base_fp, "probe": fp},
                                "timestamp": time.time(),
                                "note":"response changed when injecting internal URL (possible SSRF or reflection)"
                            })
                    except Exception as e:
                        findings.append({"type":"ssrf","url":url,"param":param,"error":str(e),"timestamp":time.time()})
        except Exception as e:
            findings.append({"type":"ssrf","url":url,"error":str(e),"timestamp":time.time()})
    out = run_dir / "ssrf_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
PY
