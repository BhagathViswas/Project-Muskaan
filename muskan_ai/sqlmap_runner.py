# muskan_ai/sqlmap_runner.py
import subprocess, shlex, pathlib, json, time
from typing import Optional

def _append_event(run_dir: str, payload: dict):
    p = pathlib.Path(run_dir) / "events.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    payload.setdefault("ts", time.time())
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False) + "\n")

def run_sqlmap_for_target(run_dir: str, target_url: str, method: Optional[str]=None,
                          data: Optional[str]=None, param: Optional[str]=None,
                          level: int=1, risk: int=1, extra_args: list=None, timeout: int=600):
    """
    Runs sqlmap against target_url. Saves detailed outputs under run_dir/sqlmap_<ts>_*.txt
    Returns dict with keys: ok(bool), out_file, cmd, returncode
    """
    run_dir_p = pathlib.Path(run_dir)
    run_dir_p.mkdir(parents=True, exist_ok=True)
    ts = int(time.time())
    out_base = run_dir_p / f"sqlmap_{ts}"
    stdout_file = str(out_base) + ".stdout.txt"
    stderr_file = str(out_base) + ".stderr.txt"
    args = ["sqlmap", "-u", target_url, "--batch", f"--level={level}", f"--risk={risk}", "--threads=4", "--random-agent"]
    if method and method.upper() == "POST" and data:
        args += ["--data", data]
    if param:
        args += ["-p", param]
    if extra_args:
        args += extra_args
    # Non-destructive default: only detect, do not run heavy payloads (we respect levels)
    cmd = " ".join(shlex.quote(a) for a in args)
    _append_event(run_dir, {"status":"progress","message":f"sqlmap starting: {cmd}"})
    try:
        with open(stdout_file, "wb") as so, open(stderr_file, "wb") as se:
            proc = subprocess.run(args, stdout=so, stderr=se, timeout=timeout)
        rc = proc.returncode
        _append_event(run_dir, {"status":"progress","message":"sqlmap finished", "returncode": rc, "stdout": stdout_file, "stderr": stderr_file})
        # Optionally parse stdout to detect findings (search for 'is vulnerable' or injection types)
        text = ""
        try:
            text = open(stdout_file, "r", encoding="utf-8", errors="ignore").read()
        except:
            pass
        ok = ("is vulnerable" in text.lower()) or ("payload:" in text.lower()) or ("payload" in text.lower() and "type" in text.lower())
        return {"ok": ok, "out": stdout_file, "err": stderr_file, "cmd": cmd, "rc": rc}
    except subprocess.TimeoutExpired:
        _append_event(run_dir, {"status":"progress","message":"sqlmap timed out"})
        return {"ok": False, "out": stdout_file, "err": stderr_file, "cmd": cmd, "rc": -1}
    except FileNotFoundError:
        _append_event(run_dir, {"status":"progress","message":"sqlmap not available; skipping"})
        return {"ok": False, "out": None, "err": None, "cmd": cmd, "rc": None}
    except Exception as e:
        _append_event(run_dir, {"status":"progress","message":f"sqlmap error: {e}"})
        return {"ok": False, "out": None, "err": None, "cmd": cmd, "rc": None}
