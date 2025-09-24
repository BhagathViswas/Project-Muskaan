# muskan_core/sqli_tester.py
"""
SQLi probe harness.
- Accepts endpoints (from crawler) and consent dict.
- Discovers parameters and runs lightweight heuristics (response diffs) as conservative probes.
- Optional integration with sqlmap (via subprocess) when confirm_mode is 'yes' or 'interactive' (prompts).
- Supports stop_event with attribute .is_set() (threading.Event).
"""
import json
import shlex
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Optional

def run_subprocess_capture(cmd: str, timeout: int = 300):
    try:
        proc = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=timeout)
        return {"ok": proc.returncode == 0, "stdout": proc.stdout, "stderr": proc.stderr, "rc": proc.returncode}
    except FileNotFoundError:
        return {"ok": False, "error": "missing_tool", "cmd": cmd}
    except Exception as e:
        return {"ok": False, "error": str(e), "cmd": cmd}

def detect_params_from_endpoint(ep: Dict) -> List[str]:
    """Return list of parameter names from endpoint dict or URL."""
    params = ep.get("params") or []
    if not params:
        # try parse from url query
        url = ep.get("url","")
        if "?" in url:
            q = url.split("?",1)[1]
            for pair in q.split("&"):
                if "=" in pair:
                    params.append(pair.split("=",1)[0])
    return list(set(params))

def conservative_probe(run_dir: Path, ep: Dict, param: str) -> Optional[Dict]:
    """
    Simple conservative probe: request a benign payload and an injected payload and compare lengths.
    This function expects `curl` to be installed; otherwise it returns None.
    """
    url = ep.get("url")
    if not url:
        return None
    inj = "' OR '1'='1"
    benign = "normal123"
    # build curl commands (GET)
    if "?" in url:
        base = url.split("?",1)[0]
    else:
        base = url
    import urllib.parse
    # craft URLs
    if "?" in url:
        q = url.split("?",1)[1]
        # replace param value
        params = {}
        for pair in q.split("&"):
            if "=" in pair:
                k,v = pair.split("=",1)
                params[k]=v
        params[param] = benign
        bq = urllib.parse.urlencode(params)
        benign_url = base + "?" + bq
        params[param] = inj
        injq = urllib.parse.urlencode(params)
        inj_url = base + "?" + injq
    else:
        benign_url = base + f"?{param}={benign}"
        inj_url = base + f"?{param}={inj}"

    # use curl
    res1 = run_subprocess_capture(f"curl -s -L {shlex.quote(benign_url)}", timeout=15)
    res2 = run_subprocess_capture(f"curl -s -L {shlex.quote(inj_url)}", timeout=15)
    if not res1.get("ok") or not res2.get("ok"):
        return None
    l1 = len(res1.get("stdout",""))
    l2 = len(res2.get("stdout",""))
    diff = abs(l1 - l2)
    if diff > 50:  # heuristic threshold
        return {
            "status":"possible",
            "type":"sqli",
            "endpoint": inj_url,
            "param": param,
            "evidence": [{"kind":"response_diff","value": f"size_delta_{diff}"}],
            "suggested_action": f"Run sqlmap: sqlmap -u {shlex.quote(inj_url)} --batch --risk=1 --level=1"
        }
    return None

def run_sqli_tests(run_dir: Path, endpoints: List[Dict], consent: Dict, confirm_mode: str = "interactive", stop_event=None, max_checks: int = 200) -> List[Dict]:
    findings = []
    checked = 0
    sqlmap_bin = shutil = None
    try:
        import shutil
        sqlmap_bin = shutil.which("sqlmap")
    except Exception:
        sqlmap_bin = None

    # iterate endpoints
    for ep in endpoints:
        if stop_event and getattr(stop_event, "is_set", lambda: False)():
            break
        params = detect_params_from_endpoint(ep)
        for p in params:
            if checked >= max_checks:
                break
            checked += 1
            if stop_event and getattr(stop_event, "is_set", lambda: False)():
                break
            probe = conservative_probe(run_dir, ep, p)
            if probe:
                findings.append({"id": f"sqli_{int(time.time()*1000)}", **probe})
                # If confirm_mode=yes -> run sqlmap automatically (if installed and allowed by consent)
                if confirm_mode == "yes" and sqlmap_bin and "sqlmap" in consent.get("allowed_actions", []):
                    target_url = probe["endpoint"]
                    cmd = f"{sqlmap_bin} -u {shlex.quote(target_url)} --batch --risk=1 --level=1 -o"
                    # write output to evidence file under run_dir/evidence
                    evid_dir = run_dir / "evidence"
                    evid_dir.mkdir(exist_ok=True, parents=True)
                    outpath = evid_dir / f"sqlmap_{int(time.time()*1000)}.txt"
                    try:
                        with outpath.open("w", encoding="utf-8") as fh:
                            p = subprocess.Popen(shlex.split(cmd), stdout=fh, stderr=subprocess.STDOUT, text=True)
                            # wait but allow stop_event termination
                            while p.poll() is None:
                                if stop_event and getattr(stop_event, "is_set", lambda: False)():
                                    p.terminate()
                                    break
                                time.sleep(0.5)
                    except Exception:
                        pass
                    probe.setdefault("evidence",[]).append({"kind":"sqlmap_output", "file": str(outpath.name)})
                # If interactive -> ask
                elif confirm_mode == "interactive" and sqlmap_bin and "sqlmap" in consent.get("allowed_actions", []):
                    try:
                        resp = input(f"[confirm] Run sqlmap on {probe['endpoint']} param {probe['param']}? [y/N]: ").strip().lower()
                    except Exception:
                        resp = "n"
                    if resp == "y":
                        cmd = f"{sqlmap_bin} -u {shlex.quote(probe['endpoint'])} --batch --risk=1 --level=1 -o"
                        evid_dir = run_dir / "evidence"
                        evid_dir.mkdir(exist_ok=True, parents=True)
                        outpath = evid_dir / f"sqlmap_{int(time.time()*1000)}.txt"
                        try:
                            with outpath.open("w", encoding="utf-8") as fh:
                                p = subprocess.Popen(shlex.split(cmd), stdout=fh, stderr=subprocess.STDOUT, text=True)
                                while p.poll() is None:
                                    if stop_event and getattr(stop_event, "is_set", lambda: False)():
                                        p.terminate()
                                        break
                                    time.sleep(0.5)
                        except Exception:
                            pass
                        probe.setdefault("evidence",[]).append({"kind":"sqlmap_output", "file": str(outpath.name)})
                # else confirm_mode == no -> skip
    return findings
