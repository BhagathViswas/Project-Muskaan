# muskan_runner/xss_runner.py
import requests, json
from pathlib import Path

def run_xss(target, outdir):
    # very light check: try injecting payload into common params via GET probe
    payload = "<script>alert(1)</script>"
    r = requests.get(target, params={"q":payload}, timeout=6)
    found = payload in (r.text or "")
    res = {"target": target, "payload_tested": payload, "reflected": found, "status": r.status_code}
    Path(outdir).mkdir(parents=True, exist_ok=True)
    (Path(outdir)/"xss_result.json").write_text(json.dumps(res, indent=2))
    return res
