# muskan_parsers/report_generator.py
import json, glob
from pathlib import Path
from datetime import datetime

def build_report(target: str, outdir: str) -> str:
    out = Path(outdir)
    rpt = out / "report.html"
    summary = {}
    try:
        summary = json.loads((out/"summary.json").read_text())
    except:
        pass
    subs = []
    try:
        subs = json.loads((out/"subdomains_parsed.json").read_text()).get("subdomains", [])
    except:
        pass
    sqlmaps = []
    for p in glob.glob(str(out / "sqlmap_*.json")):
        try:
            sqlmaps.append(json.loads(Path(p).read_text()))
        except:
            sqlmaps.append({"raw": Path(p).read_text()[:2000]})
    stdout = ""
    try:
        stdout = (out/"sqlmap_stdout.txt").read_text()
    except:
        pass
    html = []
    html.append(f"<html><head><meta charset='utf-8'><title>Muskan report for {target}</title></head><body>")
    html.append(f"<h1>Muskan report for {target}</h1><p>{datetime.utcnow().isoformat()} UTC</p>")
    html.append("<h2>Summary</h2>")
    html.append(f"<pre>{json.dumps(summary, indent=2)}</pre>")
    html.append("<h2>Subdomains</h2><ul>")
    for s in subs:
        html.append(f"<li>{s if isinstance(s,str) else s.get('domain')}</li>")
    html.append("</ul>")
    html.append("<h2>Param Fuzzer</h2>")
    try:
        pf = json.loads((out/"param_fuzzer.json").read_text())
        html.append(f"<pre>{json.dumps(pf[:50], indent=2)}</pre>")
    except:
        pass
    html.append("<h2>Sqlmap outputs</h2>")
    for s in sqlmaps:
        html.append(f"<pre>{json.dumps(s, indent=2)}</pre>")
    html.append("<h2>Sqlmap tail</h2>")
    html.append(f"<pre>{stdout[-3000:]}</pre>")
    html.append("</body></html>")
    rpt.write_text("\n".join(html))
    return str(rpt)
