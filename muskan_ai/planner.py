# muskan_ai/planner.py
"""
Planner / orchestrator for Muskan scans.

This planner runs staged scans for modes like "sqli" and "bugbounty".
It emits progress updates via emit_event(run_id, message) so the frontend
can stream live updates to the chat UI.

Notes:
 - External binaries used: nmap, ffuf, sqlmap
 - Missing binaries will be skipped (planner will continue).
 - Reports are saved under runs/<run_id> as JSON + simple HTML summary.
"""

import asyncio
import json
import os
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Tuple, Optional

# Import your project's event emitter helper
try:
    from muskan_ai.run_manager import emit_event
except Exception:
    # fallback - define a no-op to avoid import errors during tests
    async def emit_event(run_id, message):
        print(f"[event][{run_id}] {message}")


ROOT = Path.cwd()
RUNS_DIR = ROOT / "runs"
RUNS_DIR.mkdir(exist_ok=True)


# -------------------------
# Helper utilities
# -------------------------
def safe_filename(s: str) -> str:
    return re.sub(r"[^0-9A-Za-z_.-]", "_", s)[:200]


def ensure_run_dir(run_id: str) -> Path:
    run_dir = RUNS_DIR / safe_filename(run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


async def run_subprocess(cmd: List[str], cwd: Optional[Path] = None, timeout: int = 300) -> Tuple[int, str, str]:
    """
    Run subprocess asynchronously and return (exit_code, stdout, stderr).
    """
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(cwd) if cwd else None,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        return -1, "", f"Timeout after {timeout}s"
    return proc.returncode, stdout.decode(errors="ignore"), stderr.decode(errors="ignore")


def extract_query_params_from_url(url: str) -> List[str]:
    """Return list of parameter names found in query string (basic)."""
    params = []
    if "?" in url:
        query = url.split("?", 1)[1]
        pairs = query.split("&")
        for p in pairs:
            if "=" in p:
                k = p.split("=", 1)[0].strip()
                if k:
                    params.append(k)
    return list(dict.fromkeys(params))


def gather_default_candidates(target: str) -> List[str]:
    """Return common candidate endpoints for web apps (simple heuristics)."""
    base = target.rstrip("/")
    common_paths = [
        base + "/",
        base + "/api",
        base + "/api/",
        base + "/api/v1",
        base + "/api/v2",
        base + "/login",
        base + "/search",
        base + "/admin",
        base + "/user",
        base + "/graphql",
        base + "/api.php",
        base + "/index.php",
        base + "/wp-login.php",
    ]
    return common_paths


async def try_nmap(target_host: str, run_dir: Path, run_id: str):
    """Attempt a quick nmap scan (ports/service). Non-fatal if nmap missing."""
    try:
        await emit_event(run_id, f"Running quick nmap on {target_host} (-T4 -sV --open)")
        cmd = ["nmap", "-sS", "-Pn", "-T4", "-p-", "--open", "-oN", str(run_dir / f"nmap_{run_id}.txt"), "-sV", "--open", target_host]
        code, out, err = await run_subprocess(cmd, cwd=run_dir, timeout=120)
        if code == 0:
            await emit_event(run_id, f"nmap finished; output: nmap_{run_id}.txt")
        else:
            await emit_event(run_id, f"nmap execution failed: {err.strip() or 'exit ' + str(code)}")
    except Exception as e:
        await emit_event(run_id, f"nmap skipped/error: {e}")


async def try_ffuf(target: str, run_dir: Path, run_id: str, quick: bool = True) -> List[str]:
    """
    Run a quick ffuf directory discovery (if ffuf available). Returns discovered URLs (one per line).
    If ffuf is missing, returns empty list.
    """
    wordlist = "/usr/share/wordlists/dirb/common.txt"  # fallback
    out_file = run_dir / "dirsearch.txt"
    try:
        await emit_event(run_id, "Running directory discovery (ffuf) - quick")
        cmd = [
            "ffuf",
            "-u",
            f"{target}/FUZZ",
            "-w",
            wordlist,
            "-mc",
            "200,301,302,403,401",
            "-t",
            "20",
            "-o",
            str(out_file),
            "-of",
            "json",
        ]
        # quick mode: shorten timeout
        timeout = 120 if quick else 600
        code, out, err = await run_subprocess(cmd, cwd=run_dir, timeout=timeout)
        if code == 0 or (out_file.exists() and out_file.stat().st_size > 0):
            # parse ffuf json file if present (ffuf -of json writes to file)
            discovered = []
            try:
                # ffuf json format may vary; try to read lines and find "url": entries
                if out_file.exists():
                    jtxt = out_file.read_text(errors="ignore")
                    # find urls w/ simple regex
                    for m in re.finditer(r'"url"\s*:\s*"([^"]+)"', jtxt):
                        discovered.append(m.group(1))
            except Exception:
                pass
            await emit_event(run_id, f"ffuf finished; saved {len(discovered)} findings to dirsearch.txt")
            return discovered
        else:
            await emit_event(run_id, f"ffuf failed/returned non-zero: {err.strip()[:300]}")
            return []
    except FileNotFoundError:
        await emit_event(run_id, "ffuf not found; skipping directory discovery")
        return []
    except Exception as e:
        await emit_event(run_id, f"ffuf error: {e}")
        return []


async def run_sqlmap_target(url: str, param: Optional[str], run_dir: Path, run_id: str, risk: int = 1, level: int = 1) -> Dict:
    """
    Run sqlmap against a URL (optionally with a parameter).
    Returns a dict with 'positive':bool and 'output':str
    """
    await emit_event(run_id, f"Testing {url} with sqlmap (risk={risk},level={level})")
    tmpout = run_dir / f"sqlmap_{safe_filename(url)[:80]}_{risk}_{level}.txt"
    cmd = [
        "sqlmap",
        "-u",
        url,
        "--batch",
        f"--risk={risk}",
        f"--level={level}",
        "--random-agent",
        "--flush-session",
    ]
    if param:
        cmd.extend(["-p", param])
    # make sqlmap quieter — but capture output
    try:
        code, out, err = await run_subprocess(cmd, cwd=run_dir, timeout=600)
        combined = (out or "") + "\n" + (err or "")
        # save output
        tmpout.write_text(combined, encoding="utf-8", errors="ignore")
        # naive detection: sqlmap prints "is vulnerable" or "sql injection"
        ok = bool(re.search(r"is vulnerable|sql injection", combined, re.I))
        return {"positive": ok, "output": combined, "out_file": str(tmpout.name)}
    except FileNotFoundError:
        await emit_event(run_id, "sqlmap not installed; skipping sqlmap checks")
        return {"positive": False, "output": "sqlmap not installed", "out_file": ""}
    except Exception as e:
        await emit_event(run_id, f"sqlmap error: {e}")
        return {"positive": False, "output": str(e), "out_file": ""}


def save_report(run_dir: Path, report: Dict):
    """Save JSON and simple HTML summary for the run."""
    report_json = run_dir / "report.json"
    report_html = run_dir / "report.html"
    report_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    # simple HTML summary
    html_lines = [
        "<html><head><meta charset='utf-8'><title>Muskan report</title></head><body>",
        f"<h1>Muskan report for {report.get('target')}</h1>",
        f"<pre>{json.dumps(report, indent=2)}</pre>",
        "</body></html>",
    ]
    report_html.write_text("\n".join(html_lines), encoding="utf-8")


# -------------------------
# Main planner flow
# -------------------------
async def run_plan_for_mode(target: str, mode: str, run_id: str, run_dir_str: str, events_queue=None) -> Dict:
    """
    Orchestrate a scan for `mode` on `target`.
    - target: e.g. "http://127.0.0.1:3000"
    - mode: "sqli" or "bugbounty" (bugbounty does broader testing)
    - run_id: unique run id
    - run_dir_str: directory path as string to save outputs
    - events_queue: optional queue (ignored if not provided) — deprecated in favor of emit_event
    """
    run_dir = Path(run_dir_str)
    run_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "run_id": run_id,
        "target": target,
        "mode": mode,
        "timestamp": datetime.utcnow().isoformat() + " UTC",
        "candidates": [],
        "findings": [],
        "notes": [],
    }

    # Helper to emit events (prefer module-level emit_event)
    async def _emit(msg):
        try:
            await emit_event(run_id, msg)
        except Exception:
            # fallback: append to notes
            report["notes"].append(msg)

    await _emit(f"Planner started: mode={mode} target={target}")

    # Stage 1: quick nmap (non-fatal)
    parsed_host = target
    # try to strip / path for nmap
    m = re.match(r"^https?://([^/]+)", target)
    if m:
        parsed_host = m.group(1)
    await try_nmap(parsed_host, run_dir, run_id)

    # Stage 2: directory discovery (ffuf)
    discovered = await try_ffuf(target, run_dir, run_id, quick=True)

    # Stage 3: base candidate gathering
    candidates = set(gather_default_candidates(target))
    for d in discovered:
        candidates.add(d.rstrip("/"))

    # Add target itself
    candidates.add(target.rstrip("/"))

    # Stage 4: Try to discover query params from discovered URLs and add variants
    augmented = set()
    for c in list(candidates):
        params = extract_query_params_from_url(c)
        if params:
            for p in params:
                augmented.add(c)
        else:
            # add a fuzz candidate with sample param
            augmented.add(c + "?q=test")
            augmented.add(c + "?id=1")
    candidates.update(augmented)

    report["candidates"] = sorted(list(candidates))
    await _emit(f"Aggregated candidates: {len(report['candidates'])}")

    # Stage 5: param discovery lightweight (we'll parse for param names and mark)
    await _emit("Running param discovery (light)")

    # For each candidate, extract param names and try sqlmap in stages
    findings = []
    for candidate in report["candidates"]:
        await _emit(f"Testing candidate: {candidate}")
        # extract params
        params = extract_query_params_from_url(candidate)
        # if none, add some common param guesses
        if not params:
            params = ["q", "id", "search", "term"]
        # staged testing: low -> medium -> high
        positive_detected = False
        for (risk, level) in [(1, 1), (2, 2), (3, 3)]:
            if positive_detected:
                break
            for p in params:
                res = await run_sqlmap_target(candidate, p, run_dir, run_id, risk=risk, level=level)
                # record output files and status
                await _emit(f"Tested {candidate} (param={p}) (positive={res.get('positive')})")
                if res.get("positive"):
                    positive_detected = True
                    finding = {
                        "url": candidate,
                        "param": p,
                        "vuln": "sqli",
                        "risk": risk,
                        "level": level,
                        "evidence_file": res.get("out_file"),
                        "details": (res.get("output") or "")[:2000],
                    }
                    findings.append(finding)
                    await _emit(f"SQLi positive: {candidate} param={p}")
                    break

    report["findings"] = findings

    # Stage 6: Additional light checks for XSS (non-destructive)
    await _emit("Running XSS checks (light)")
    # very basic heuristic: if a candidate contains 'search' or 'q' test for reflected behaviour (non-destructive)
    xss_findings = []
    for c in report["candidates"]:
        if any(x in c for x in ["/search", "?q=", "?search=", "search"]):
            # placeholder non-destructive check: fetch and look for reflection
            try:
                import httpx
                r = httpx.get(c, timeout=10)
                if r.status_code == 200 and "<script>" in r.text.lower():
                    xsc = {"url": c, "vuln": "possible_xss", "notes": "page contains <script> tags"}
                    xss_findings.append(xsc)
                    await _emit(f"XSS heuristic positive at {c}")
            except Exception:
                pass

    report["findings"].extend(xss_findings)

    # Finalize
    report["summary"] = {
        "num_candidates": len(report["candidates"]),
        "num_findings": len(report["findings"]),
    }

    # Save report (JSON + simple HTML)
    try:
        save_report(run_dir, report)
        await _emit("Generating HTML report")
        await _emit("report ready")
    except Exception as e:
        await _emit(f"Failed saving report: {e}")

    await _emit("Scan finished")
    return report


# Backwards-compatible wrapper for synchronous callers
def run_plan_for_mode_sync(target: str, mode: str, run_id: str, run_dir_str: str):
    return asyncio.run(run_plan_for_mode(target, mode, run_id, run_dir_str))
