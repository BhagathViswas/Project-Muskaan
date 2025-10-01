# tools/generate_detailed_report.py
import json, pathlib, html, sys
from datetime import datetime

def read_events(run_dir):
    p = pathlib.Path(run_dir) / "events.jsonl"
    if not p.exists(): return []
    return [json.loads(l) for l in p.read_text(errors="ignore").splitlines() if l.strip()]

def read_summary(run_dir):
    p = pathlib.Path(run_dir) / "summary.json"
    if not p.exists(): return {}
    return json.loads(p.read_text())

def format_sqlmap_section(run_dir):
    run_dir = pathlib.Path(run_dir)
    rows = []
    for f in sorted(run_dir.glob("sqlmap_*.stdout.txt")):
        txt = f.read_text(errors="ignore")
        short = "\n".join(txt.splitlines()[:200])
        ok = ("is vulnerable" in txt.lower()) or ("payload:" in txt.lower())
        rows.append({"file": str(f.name), "summary": short, "vulnerable": ok})
    return rows

def build_html(run_dir):
    summary = read_summary(run_dir)
    events = read_events(run_dir)
    sqlmap_rows = format_sqlmap_section(run_dir)
    ts = datetime.utcfromtimestamp(summary.get("timestamp", 0)).isoformat() + "Z"
    html_parts = []
    html_parts.append(f"<h1>Detailed Report - {html.escape(run_dir)}</h1>")
    html_parts.append(f"<p>Target: <b>{html.escape(summary.get('target','unknown'))}</b> Mode: {html.escape(summary.get('mode','unknown'))} Candidates: {summary.get('candidates',0)} Generated: {ts}</p>")
    html_parts.append("<h2>Events (chronological)</h2><pre>"+html.escape('\n'.join(json.dumps(e) for e in events))+"</pre>")
    html_parts.append("<h2>Sqlmap runs</h2>")
    if not sqlmap_rows:
        html_parts.append("<p>No sqlmap outputs found.</p>")
    else:
        for r in sqlmap_rows:
            html_parts.append(f"<div style='border:1px solid #ddd;padding:8px;margin:6px'><b>{html.escape(r['file'])}</b> - vulnerable: {r['vulnerable']}<pre style='white-space:pre-wrap'>{html.escape(r['summary'])}</pre><p>Full output: <a href='{r['file']}'>download</a></p></div>")
    out = "<html><body>"+''.join(html_parts)+"</body></html>"
    outp = pathlib.Path(run_dir)/"report_detailed.html"
    outp.write_text(out, encoding="utf-8")
    print("Wrote", outp)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("usage: python3 tools/generate_detailed_report.py runs/<run_dir>")
        raise SystemExit(2)
    build_html(sys.argv[1])

