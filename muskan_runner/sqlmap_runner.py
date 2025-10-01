# muskan_ai/sqlmap_runner.py
import subprocess, shlex, time, os, json
from pathlib import Path
from utils.retrieval import get_retriever

def _make_sqlmap_cmd(url, param=None, data=None, level=1, risk=1, cookies=None, outdir=None, batch=True):
    """
    Build a safe sqlmap commandline. Non-destructive by default (no --dump).
    The caller can escalate level/risk up to 3.
    """
    cmd = ["sqlmap", "-u", url]
    if param:
        cmd += ["-p", param]
    if data:
        cmd += ["--data", data]
    cmd += ["--batch"] if batch else []
    # Use level/risk
    cmd += ["--level", str(level), "--risk", str(risk)]
    # less noisy options
    if cookies:
        cmd += ["--cookie", cookies]
    # ensure output directory exists
    if outdir:
        Path(outdir).mkdir(parents=True, exist_ok=True)
        # sqlmap has --output-dir but it's not always used; we will capture stdout anyway
    return cmd

def run_sqlmap_staged(url, candidate_meta, run_dir, events_callback=None, stages=[(1,1),(2,2),(3,3)], timeout=180):
    """
    candidate_meta: dict with optional keys 'param', 'data', 'method', 'cookies'
    run_dir: path to directory where results will be saved
    events_callback: function(msg) -> None, used to emit progress events
    """
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    retriever = get_retriever()
    # Ask retrieval for likely params/payloads for this target (best-effort)
    suggested_params = []
    if retriever.available():
        q = f"sqli parameter names and payload examples for {url}"
        hits = retriever.retrieve(q, k=5)
        for h in hits:
            meta = h.get("meta", {})
            src = meta.get("source") or meta.get("url")
            # heuristic: look for 'id', 'search', 'q', 'name', 'product'
            if "id" in src and "id" not in suggested_params:
                suggested_params.append("id")
            # append more heuristics later
    # if candidate_meta provided param, prioritize it
    if candidate_meta.get("param"):
        suggested_params.insert(0, candidate_meta["param"])

    # fallback: parse querystring param
    if "?" in url and "=" in url:
        # crudely extract param before '='
        qpart = url.split("?",1)[1].split("&")[0]
        if "=" in qpart:
            p = qpart.split("=",1)[0]
            if p and p not in suggested_params:
                suggested_params.insert(0, p)

    if not suggested_params:
        suggested_params = [None]  # run w/o explicit -p (sqlmap will try heuristics)

    results = []
    for level, risk in stages:
        for param in suggested_params:
            if events_callback:
                events_callback(f"[progress] SQLi stage: level={level} risk={risk} param={param}")
            cmd = _make_sqlmap_cmd(url, param=param, data=candidate_meta.get("data"), level=level, risk=risk, cookies=candidate_meta.get("cookies"))
            ts = int(time.time())
            out_file = run_dir / f"sqlmap_{ts}_L{level}_R{risk}_{param or 'nop'}.txt"
            try:
                with out_file.open("w", encoding="utf-8") as fh:
                    fh.write(" ".join(shlex.quote(c) for c in cmd) + "\n\n")
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                    try:
                        out, _ = proc.communicate(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out = "TIMEOUT"
                    fh.write(out or "")
                # quick heuristic check: look for 'is vulnerable' or 'there is a ' or 'web application' lines
                txt = out.lower() if out else ""
                positive = any(k in txt for k in ("is vulnerable", "web application back-end", "is injectable", "sql syntax", "union select", "stacked queries"))
                results.append({"param": param, "level": level, "risk": risk, "out_file": str(out_file), "positive": positive})
                if events_callback:
                    events_callback(f"[progress] Tested {url} param={param} level={level} -> positive={positive}")
                # If found positive, we can early-return or continue to escalate for more info. We'll return positive.
                if positive:
                    return {"found": True, "results": results}
            except Exception as e:
                if events_callback:
                    events_callback(f"[progress] sqlmap error: {e}")
    return {"found": False, "results": results}

