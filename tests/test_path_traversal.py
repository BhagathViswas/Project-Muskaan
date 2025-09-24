# tests/test_path_traversal.py
import json
from pathlib import Path
from muskan_core.path_traversal_tester import run_path_traversal_tests

def fake_safe_get(url, session=None, limiter=None, timeout=8):
    # return a fake response that looks like /etc/passwd when payload present
    class R: pass
    if "etc/passwd" in url or ".git/config" in url or "proc/self/environ" in url:
        return {"ok": True, "status": 200, "text": "root:x:0:0:root:/root:/bin/bash\n", "headers": {}}
    return {"ok": True, "status": 404, "text": "", "headers": {}}

def test_path_traversal_detects_passwd(monkeypatch, tmp_path):
    # monkeypatch safe_request_get used inside module
    import muskan_core.path_traversal_tester as pt
    monkeypatch.setattr("muskan_core.path_traversal_tester.safe_request_get", fake_safe_get)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    endpoints = [{"url":"http://example.local/vuln?file=1", "params":["file"]}]
    consent = {}  # no auth
    findings = run_path_traversal_tests(run_dir, endpoints, consent, confirm_mode="yes", max_checks=10)
    assert isinstance(findings, list)
    assert any("path_traversal" in f.get("type","") or "snippet_file" in f for f in findings)
