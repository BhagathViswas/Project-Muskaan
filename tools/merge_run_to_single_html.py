# tools/merge_run_to_single_html.py
import os
import json
from html import escape

def merge_run(run_dir: str) -> str:
    """
    Read runs/<run_id>/info.json and produce runs/<run_id>/report.html.
    Returns the path to the produced report.
    """
    info_path = os.path.join(run_dir, "info.json")
    if not os.path.exists(info_path):
        # If info.json missing, attempt to produce a minimal wrapper from events if present
        # but prefer to fail clearly.
        raise FileNotFoundError(f"No info.json in {run_dir}")

    with open(info_path, "r", encoding="utf-8") as f:
        info = json.load(f)

    run_id = info.get("run_id", os.path.basename(run_dir))
    target = info.get("target", "unknown")
    mode = info.get("mode", "unknown")
    status = info.get("status", "unknown")
    events = info.get("events", [])

    # Build a simple HTML report
    html = [
        "<!doctype html>",
        "<html><head><meta charset='utf-8'><title>Muskan Report</title>",
        "<style>",
        "body{font-family:Arial,Helvetica,sans-serif;background:#111;color:#eee;padding:20px}",
        "h1{color:#9b59b6}",
        "ul{list-style:none;padding:0}",
        "li{background:#222;padding:10px;margin:8px 0;border-radius:6px}",
        ".meta{background:#000;padding:8px;border-radius:6px;margin-bottom:12px}",
        "</style>",
        "</head><body>",
        f"<h1>Muskan Report</h1>",
        f"<div class='meta'><b>Run ID:</b> {escape(run_id)} &nbsp; <b>Target:</b> {escape(target)} &nbsp; <b>Mode:</b> {escape(mode)} &nbsp; <b>Status:</b> {escape(status)}</div>",
        "<h2>Events</h2>",
        "<ul>"
    ]
    for ev in events:
        time_s = escape(ev.get("time", ""))
        msg = escape(str(ev.get("message", "")))
        html.append(f"<li><strong>{time_s}</strong> — {msg}</li>")
    html.append("</ul></body></html>")
    out = "\n".join(html)

    out_path = os.path.join(run_dir, "report.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(out)

    return out_path
