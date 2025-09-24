cat > muskan_core/file_upload_tester.py <<'PY'
# muskan_core/file_upload_tester.py
"""
File upload tester (conservative)
- Locates upload endpoints from crawler (paths containing 'upload' or common endpoints)
- Tries a benign text file upload and notes response code / content-type
- DOES NOT attempt to execute or upload malicious payloads
Outputs: run_dir/fileupload_findings.json
"""
from pathlib import Path
import json
import time
from typing import List, Dict, Any
import requests

def safe_post(url, files=None, data=None, headers=None, timeout=8):
    try:
        return requests.post(url, files=files, data=data, headers=headers, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}

def _normalize(endpoints: List[Any]) -> List[str]:
    out = []
    for e in endpoints or []:
        if isinstance(e,str):
            out.append(e)
        elif isinstance(e,dict):
            u = e.get("url") or e.get("uri") or e.get("link")
            if u: out.append(u)
    return sorted(set(out))

COMMON_UPLOAD_HINTS = ["upload","file","upload.php","upload_file","attachment"]

def run_fileupload_tests(run_dir: Path, endpoints: List[Any], headers: Dict[str,str]=None, cookies: Dict[str,str]=None, max_checks:int=100) -> List[Dict[str,Any]]:
    run_dir = Path(run_dir); run_dir.mkdir(parents=True, exist_ok=True)
    urls = _normalize(endpoints)
    findings = []
    checked = 0
    for u in urls:
        if checked >= max_checks:
            break
        if not any(h in u.lower() for h in COMMON_UPLOAD_HINTS):
            continue
        checked += 1
        try:
            # attempt a benign text file upload
            files = {'file': ('test.txt', b'Hello Muskan test\n', 'text/plain')}
            resp = safe_post(u, files=files, headers=headers, timeout=8)
            if isinstance(resp, dict) and resp.get("error"):
                findings.append({"type":"fileupload","url":u,"error":resp.get("error"),"timestamp":time.time()})
                continue
            status = getattr(resp,"status_code",None)
            ctype = resp.headers.get("content-type") if hasattr(resp,"headers") else None
            findings.append({"type":"fileupload","url":u,"status":status,"content_type":ctype,"timestamp":time.time()})
        except Exception as e:
            findings.append({"type":"fileupload","url":u,"error":str(e),"timestamp":time.time()})
    out = run_dir / "fileupload_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
PY
