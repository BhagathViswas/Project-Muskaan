# muskan_core/csrf_tester.py
"""
Passive CSRF tester.
Reads crawler.json (list of pages with forms) and nmap/dirsearch outputs if needed.
Outputs csrf_findings.json with PoC HTML snippets (non-executing).
Safe: does not auto-submit POSTs or attempt destructive actions.
"""

import json
import re
from pathlib import Path
from html import escape
from typing import List, Dict

COMMON_TOKEN_NAMES = [
    "csrf", "_csrf", "csrf_token", "_token", "authenticity_token", "token", "csrfmiddlewaretoken"
]

def looks_like_token(name: str) -> bool:
    if not name:
        return False
    ln = name.lower()
    for t in COMMON_TOKEN_NAMES:
        if t in ln:
            return True
    return False

def analyze_forms(forms: List[Dict]) -> List[Dict]:
    findings = []
    for f in forms:
        try:
            action = f.get("action") or f.get("url") or ""
            method = (f.get("method") or "GET").upper()
            inputs = f.get("inputs") or f.get("fields") or []
            field_names = [i.get("name") if isinstance(i, dict) else i for i in inputs]
            has_token = any(looks_like_token(n or "") for n in field_names)
            # Heuristic: POST without token -> possible CSRF
            if method in ("POST","PUT","DELETE") and not has_token:
                poc = build_poc_html(action, inputs)
                findings.append({
                    "type": "csrf",
                    "endpoint": action,
                    "method": method,
                    "fields": field_names,
                    "reason": "state-changing form without obvious CSRF token",
                    "poc_html": poc
                })
        except Exception:
            continue
    return findings

def build_poc_html(action: str, inputs):
    # Build a minimal HTML that an operator can open to test PoC manually.
    safe_action = escape(action)
    inputs_html = []
    for i in inputs:
        name = (i.get("name") if isinstance(i, dict) else i) or "param"
        inputs_html.append(f'<input type="hidden" name="{escape(name)}" value="POC_VALUE">')
    form = f'''<!doctype html>
<html><body>
<h3>CSRF PoC for {safe_action}</h3>
<form action="{safe_action}" method="POST" enctype="application/x-www-form-urlencoded">
{''.join(inputs_html)}
<input type="submit" value="Submit PoC (manual)">
</form>
<p>Note: This is a passive PoC generator. Do NOT auto-submit without consent.</p>
</body></html>'''
    return form

def run_csrf_tests(run_dir: Path, crawler_json_path: Path) -> List[Dict]:
    findings = []
    # load crawler file
    if not crawler_json_path.exists():
        return findings
    try:
        pages = json.loads(crawler_json_path.read_text())
    except Exception:
        return findings

    # pages expected to be list of {url, forms: [{action, method, inputs: [{name,type}]}, ...]}
    all_forms = []
    for page in pages:
        # support two shapes: direct forms list or nested under 'forms'
        if isinstance(page, dict):
            forms = page.get("forms") or []
            # normalize
            for f in forms:
                frec = {"action": f.get("action") or page.get("url"), "method": f.get("method", "GET"), "inputs": []}
                # collect inputs
                try:
                    elems = f.get("inputs") or f.get("fields") or []
                    for el in elems:
                        if isinstance(el, dict):
                            frec["inputs"].append({"name": el.get("name"), "type": el.get("type")})
                        else:
                            frec["inputs"].append({"name": el})
                except Exception:
                    pass
                all_forms.append(frec)
    findings = analyze_forms(all_forms)

    # write findings
    out = run_dir / "csrf_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    # also write PoC files for each finding (for operator review)
    poc_dir = run_dir / "evidence" / "csrf_pocs"
    poc_dir.mkdir(parents=True, exist_ok=True)
    for i, f in enumerate(findings):
        filename = poc_dir / f"csrf_poc_{i+1}.html"
        filename.write_text(f.get("poc_html",""))
        f["poc_file"] = str(filename.name)
    out.write_text(json.dumps(findings, indent=2))
    return findings
