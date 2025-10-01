# muskan_runner/param_fuzzer.py
import requests, json, time
from pathlib import Path

COMMON_BODY_KEYS = ["id","q","search","username","email","product_id","name"]
_SQL_ERRORS = ["sql syntax","mysql_fetch","you have an error in your sql syntax","sqlstate","pq: syntax error"]

def _get(u, timeout=8):
    try:
        return requests.get(u, timeout=timeout)
    except:
        return None

def _post_json(u, body, timeout=8):
    try:
        return requests.post(u, json=body, headers={"Content-Type":"application/json"}, timeout=timeout)
    except:
        return None

def _probe_get(url, token):
    base = _get(url)
    if base is None:
        return {"error":"base fail"}
    test = url + ("&musk=" + token if "?" in url else "?musk="+token)
    r = _get(test)
    if r is None:
        return {"error":"test get failed"}
    b = (r.text or "").lower()
    return {"test_url": test, "status": r.status_code, "reflected": token in b, "sql_error_like": any(e in b for e in _SQL_ERRORS)}

def _probe_post_json(url, token):
    res = []
    for k in COMMON_BODY_KEYS:
        body = {k: token}
        r = _post_json(url, body)
        if not r: continue
        b = (r.text or "").lower()
        res.append({"body": body, "status": r.status_code, "reflected": token in b, "sql_error_like": any(e in b for e in _SQL_ERRORS)})
    return res

def run_param_fuzzer(candidates, outdir, limit=50):
    outdir = Path(outdir); outdir.mkdir(parents=True, exist_ok=True)
    token = f"muskan_probe_{int(time.time())}"
    results = []
    for c in candidates[:limit]:
        entry = {"candidate": c}
        try:
            entry["get_probe"] = _probe_get(c, token)
            entry["post_json_probe"] = _probe_post_json(c, token)
        except Exception as e:
            entry["error"] = str(e)
        results.append(entry)
    (outdir/"param_fuzzer.json").write_text(json.dumps(results, indent=2))
    return {"tested": len(results), "out": str(outdir/"param_fuzzer.json")}
