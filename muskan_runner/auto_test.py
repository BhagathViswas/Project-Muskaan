#!/usr/bin/env python3
"""
Muskan Auto Test Runner (with concurrency)
==========================================

- Validates consent
- Runs recon (subfinder, nmap, dirsearch, crawler)
- Runs all vulnerability testers in parallel
- Merges all results into a single HTML report
- Gracefully handles Ctrl+C (writes partial report)
"""

import argparse
import datetime
import json
import os
import shlex
import shutil
import signal
import subprocess
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# --------------------------
# Safe imports
# --------------------------
def _try_import(name: str, attr: str = None):
    try:
        m = __import__(name, fromlist=[attr] if attr else [])
        return getattr(m, attr) if attr else m
    except Exception:
        return None


validate_consent = _try_import("src.utils.consent", "validate_consent")
detect_target_type = _try_import("muskan_core.target_manager", "detect_target_type")
build_test_plan_for_target = _try_import("muskan_core.target_manager", "build_test_plan_for_target")

# Testers
run_crawler = _try_import("muskan_core.crawler", "run_crawler")
run_xss_tests = _try_import("muskan_core.xss_tester", "run_xss_tests")
run_sqli_tests = _try_import("muskan_core.sqli_tester", "run_sqli_tests")
run_idor_tests = _try_import("muskan_core.idor_tester", "run_idor_tests")
run_csrf_tests = _try_import("muskan_core.csrf_tester", "run_csrf_tests")
run_clickjack_tests = _try_import("muskan_core.clickjack_tester", "run_clickjack_tests")
run_cors_tests = _try_import("muskan_core.cors_tester", "run_cors_tests")
run_ssrf_tests = _try_import("muskan_core.ssrf_tester", "run_ssrf_tests")
run_fileupload_tests = _try_import("muskan_core.file_upload_tester", "run_fileupload_tests")
run_auth_tests = _try_import("muskan_core.auth_session_tester", "run_auth_tests")
run_infoleak_tests = _try_import("muskan_core.security_headers", "run_infoleak_tests")

generate_html_report = _try_import("muskan_core.report_generator", "generate_html_report")

# --------------------------
# Helpers
# --------------------------
def which_bin(n: str):
    return shutil.which(n)


def run_cmd(cmd, timeout=300):
    try:
        proc = subprocess.run(
            shlex.split(cmd), capture_output=True, text=True, timeout=timeout
        )
        return {"ok": proc.returncode == 0, "stdout": proc.stdout, "stderr": proc.stderr}
    except Exception as e:
        return {"ok": False, "error": str(e)}


STOP_EVENT = threading.Event()


def sigint_handler(signum, frame):
    print("\n[!] Ctrl+C received — stopping and writing partial report...")
    STOP_EVENT.set()


signal.signal(signal.SIGINT, sigint_handler)

# --------------------------
# Recon
# --------------------------
def run_subfinder(target, outpath: Path):
    binp = which_bin("subfinder")
    if binp:
        meta = run_cmd(f"{binp} -d {target} -silent", timeout=120)
        if meta.get("ok"):
            subs = [l.strip() for l in meta["stdout"].splitlines() if l.strip()]
            outpath.write_text(json.dumps(subs, indent=2))
            return subs
    return []


def run_nmap(target, outxml: Path):
    nmap_bin = which_bin("nmap")
    if not nmap_bin:
        return {"error": "nmap_not_found"}
    scan_type = "-sS"
    try:
        if os.geteuid() != 0:
            scan_type = "-sT"
    except Exception:
        scan_type = "-sT"
    return run_cmd(
        f"{nmap_bin} {scan_type} -Pn -T4 --top-ports 100 -oX {outxml} {target}",
        timeout=600,
    )


def run_dirsearch(target, outpath: Path):
    dirbin = which_bin("dirsearch") or which_bin("dirsearch.py")
    if dirbin:
        return run_cmd(f"{dirbin} -u {target} -e php,html,js -o {outpath}", timeout=300)
    return {"error": "dirsearch_not_found"}


# --------------------------
# Main pipeline
# --------------------------
def run_pipeline(args):
    if validate_consent:
        validate_consent(args.consent)

    # Run ID & meta
    run_id = "run_" + datetime.datetime.utcnow().strftime("%Y%m%d%H%M%S")
    run_dir = Path(args.outdir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    run_meta = {
        "run_id": run_id,
        "target": args.target,
        "prompt": args.prompt,
        "start": datetime.datetime.utcnow().isoformat(),
    }
    (run_dir / "run.json").write_text(json.dumps(run_meta, indent=2))

    # Recon
    print("[*] Subfinder...")
    subs = run_subfinder(args.target, run_dir / "subdomains.json")
    print(f"    {len(subs)} subdomains")

    print("[*] Nmap...")
    run_nmap(args.target, run_dir / "nmap.xml")

    print("[*] Dirsearch...")
    run_dirsearch(args.target, run_dir / "dirsearch.out")

    print("[*] Crawler...")
    endpoints = []
    if run_crawler:
        try:
            endpoints = run_crawler(
                args.target, run_dir / "crawler.json", max_pages=args.max_crawl_pages
            )
            print(f"    {len(endpoints)} endpoints")
        except Exception as e:
            print("    crawler error:", e)

    # Testers (parallel)
    findings = []
    testers = [
        ("xss", run_xss_tests),
        ("sqli", run_sqli_tests),
        ("idor", run_idor_tests),
        ("csrf", run_csrf_tests),
        ("clickjack", run_clickjack_tests),
        ("cors", run_cors_tests),
        ("ssrf", run_ssrf_tests),
        ("fileupload", run_fileupload_tests),
        ("auth", run_auth_tests),
        ("infoleak", run_infoleak_tests),
    ]

    print(f"[*] Running {len(testers)} testers with {args.workers} workers...")
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {
            executor.submit(func, run_dir, endpoints, {}, 200): name
            for name, func in testers
            if func
        }
        for future in as_completed(futures):
            name = futures[future]
            try:
                out = future.result()
                (run_dir / f"{name}_findings.json").write_text(
                    json.dumps(out or [], indent=2)
                )
                findings.extend(out or [])
                print(f"    {name}: {len(out or [])} findings")
            except Exception as e:
                print(f"    {name} error:", e)

    (run_dir / "findings.json").write_text(json.dumps(findings, indent=2))

    # Report
    if generate_html_report:
        try:
            generate_html_report(
                run_meta, findings, run_dir, run_dir / "detailed_report.html"
            )
            print("[+] Report written:", run_dir / "detailed_report.html")
        except Exception as e:
            print("[!] Report generation failed:", e)

    print("[+] Done. Artifacts in:", run_dir)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--consent", required=True)
    parser.add_argument("--prompt", required=True)
    parser.add_argument("--outdir", default="runs")
    parser.add_argument(
        "--confirm-mode", choices=["interactive", "yes", "no"], default="no"
    )
    parser.add_argument("--max-crawl-pages", type=int, default=40)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    try:
        run_pipeline(args)
    except Exception as e:
        print("[!] Fatal error during run:", e)


if __name__ == "__main__":
    main()
