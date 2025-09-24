# muskan_core/report_generator.py
"""
generate_html_report(run_meta: dict, findings: list, run_dir: Path, outpath: Path)

This report generator consolidates:
 - run metadata (run_meta)
 - nmap XML (if present)
 - dirsearch output (if present)
 - crawler endpoints
 - subdomains
 - findings from each tester: xss, sqli, clickjack, cors, idor, csrf, ssrf, fileupload, auth, infoleak
 - results_summary.json (if present)

It writes a single self-contained HTML file at outpath.
"""

from pathlib import Path
import json
import html
import xml.etree.ElementTree as ET
from datetime import datetime

def _safe_read_text(path: Path):
    try:
        return path.read_text(errors="replace")
    except Exception:
        return None

def _parse_nmap_xml(xml_text: str):
    """Return a simple summary (hosts, open ports) parsed from nmap xml text"""
    if not xml_text:
        return None
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return {"raw": xml_text[:2000] + ("..." if len(xml_text) > 2000 else "")}
    hosts = []
    for host in root.findall("host"):
        addr = host.find("address")
        ip = addr.attrib.get("addr") if addr is not None else None
        ports = []
        for port in host.findall(".//port"):
            pid = port.attrib.get("portid")
            state_el = port.find("state")
            state = state_el.attrib.get("state") if state_el is not None else None
            svc = port.find("service")
            svcname = svc.attrib.get("name") if svc is not None else None
            ports.append({"port": pid, "state": state, "service": svcname})
        hosts.append({"ip": ip, "ports": ports})
    return {"hosts": hosts}

def _load_json_if_exists(path: Path):
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception:
            return None
    return None

def _render_table(headers, rows):
    header_html = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    rows_html = ""
    for r in rows:
        rows_html += "<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>\n"
    return f"<table class='grid'><thead><tr>{header_html}</tr></thead><tbody>{rows_html}</tbody></table>"

def generate_html_report(run_meta, findings, run_dir, outpath):
    """
    - run_meta: dict with run_id, target, prompt, start...
    - findings: list (optional) - aggregated findings
    - run_dir: Path or str - path to run folder where artifact files are stored
    - outpath: Path or str - output HTML file
    """
    run_dir = Path(run_dir)
    outpath = Path(outpath)

    # Read artifacts
    nmap_xml = _safe_read_text(run_dir / "nmap.xml")
    nmap_parsed = _parse_nmap_xml(nmap_xml) if nmap_xml else None

    dirsearch_txt = _safe_read_text(run_dir / "dirsearch.out")
    crawler_json = _load_json_if_exists(run_dir / "crawler.json") or _load_json_if_exists(run_dir / "crawler_endpoints.json")
    subdomains = _load_json_if_exists(run_dir / "subdomains.json") or []
    results_summary = _load_json_if_exists(run_dir / "results_summary.json") or {}
    # individual findings files we care about
    xss = _load_json_if_exists(run_dir / "xss_findings.json") or _load_json_if_exists(run_dir / "xss_findings.json")
    sqli = _load_json_if_exists(run_dir / "sqli_findings.json") or []
    clickjack = _load_json_if_exists(run_dir / "clickjack_findings.json") or _load_json_if_exists(run_dir / "clickjacking_findings.json") or []
    cors = _load_json_if_exists(run_dir / "cors_findings.json") or []
    idor = _load_json_if_exists(run_dir / "idor_findings.json") or []
    csrf = _load_json_if_exists(run_dir / "csrf_findings.json") or []
    ssrf = _load_json_if_exists(run_dir / "ssrf_findings.json") or []
    fileupload = _load_json_if_exists(run_dir / "fileupload_findings.json") or []
    auth = _load_json_if_exists(run_dir / "auth_findings.json") or []
    infoleak = _load_json_if_exists(run_dir / "infoleak_findings.json") or []

    # fallback aggregated findings
    if not findings:
        findings = []
        for arr in (xss, sqli, clickjack, cors, idor, csrf, ssrf, fileupload, auth, infoleak):
            if isinstance(arr, list):
                findings.extend(arr)

    title = f"Muskan Detailed Report — {run_meta.get('run_id','unknown')}"
    generated = datetime.utcnow().isoformat() + " UTC"

    # HTML header & CSS
    css = """
    body { font-family: Inter, Arial, sans-serif; line-height:1.45; padding:18px; background:#f7f8fb; color:#111; }
    h1,h2,h3 { color:#0b3d91 }
    .summary { background:#fff; padding:12px; border-radius:8px; box-shadow:0 1px 4px rgba(0,0,0,0.06); margin-bottom:12px; }
    .grid { width:100%; border-collapse:collapse; margin:10px 0; }
    .grid th, .grid td { border:1px solid #e6e9ef; padding:8px; font-size:13px; text-align:left; vertical-align:top; }
    pre { background:#0f1724; color:#e6eef8; padding:12px; border-radius:6px; overflow:auto; max-height:380px; }
    .badge { display:inline-block; padding:3px 8px; border-radius:999px; background:#eef2ff; color:#0b3d91; font-weight:600; margin-right:6px; }
    .section { margin-top:18px; }
    .two { display:flex; gap:12px; flex-wrap:wrap; }
    .card { background:#fff;padding:12px;border-radius:8px;flex:1;min-width:280px;box-shadow:0 1px 4px rgba(0,0,0,0.06); }
    """

    html_parts = []
    html_parts.append(f"<html><head><meta charset='utf-8'><title>{html.escape(title)}</title><style>{css}</style></head><body>")
    html_parts.append(f"<h1>{html.escape(title)}</h1>")
    html_parts.append(f"<div class='summary'><strong>Generated:</strong> {generated}<br><strong>Target:</strong> {html.escape(str(run_meta.get('target','')))}&nbsp;&nbsp;<strong>Prompt:</strong> {html.escape(str(run_meta.get('prompt','')))}<br><strong>Run ID:</strong> {html.escape(str(run_meta.get('run_id','')))}</div>")

    # quick summary boxes
    html_parts.append("<div class='two'>")
    html_parts.append(f"<div class='card'><h3>Counts</h3><p class='muted'><span class='badge'>Findings</span> {len(findings)}</p><p><span class='badge'>Subdomains</span> {len(subdomains or [])}</p><p><span class='badge'>Endpoints</span> {len(crawler_json or [])}</p></div>")
    html_parts.append(f"<div class='card'><h3>Results summary</h3><pre>{html.escape(json.dumps(results_summary, indent=2))}</pre></div>")
    html_parts.append("</div>")

    # Subdomains
    html_parts.append("<div class='section'><h2>Assets & Subdomains</h2>")
    if subdomains:
        try:
            if isinstance(subdomains, list):
                rows = []
                for s in subdomains:
                    if isinstance(s, dict):
                        rows.append([html.escape(s.get("hostname","")), html.escape(str(s.get("ip",""))), html.escape(s.get("tags","") and ",".join(s.get("tags",[])) or "")])
                    else:
                        rows.append([html.escape(str(s)), ""])
                html_parts.append(_render_table(["hostname","ip","tags"], rows))
            else:
                html_parts.append(f"<pre>{html.escape(str(subdomains))}</pre>")
        except Exception:
            html_parts.append(f"<pre>{html.escape(str(subdomains))}</pre>")
    else:
        html_parts.append("<p>No subdomains found.</p>")
    html_parts.append("</div>")

    # Nmap
    html_parts.append("<div class='section'><h2>Nmap</h2>")
    if nmap_parsed and isinstance(nmap_parsed, dict) and "hosts" in nmap_parsed:
        for h in nmap_parsed["hosts"]:
            html_parts.append(f"<div class='card'><h4>Host: {html.escape(str(h.get('ip', '')))}</h4>")
            if h.get("ports"):
                rows = []
                for p in h["ports"]:
                    rows.append([p.get("port"), p.get("state"), html.escape(str(p.get("service","")) or "")])
                html_parts.append(_render_table(["port","state","service"], rows))
            else:
                html_parts.append("<p>No ports parsed</p>")
            html_parts.append("</div>")
    elif nmap_xml:
        html_parts.append("<p>Raw Nmap XML (first 2000 chars):</p><pre>" + html.escape(nmap_xml[:2000]) + ("..." if len(nmap_xml) > 2000 else "") + "</pre>")
    else:
        html_parts.append("<p>No nmap data.</p>")
    html_parts.append("</div>")

    # Dirsearch
    html_parts.append("<div class='section'><h2>Dirsearch</h2>")
    if dirsearch_txt:
        # Show top 3000 chars and allow full download area
        html_parts.append("<p>Directory scan snippet (full output available in run folder)</p>")
        html_parts.append("<pre>" + html.escape(dirsearch_txt[:4000]) + ("..." if len(dirsearch_txt) > 4000 else "") + "</pre>")
    else:
        html_parts.append("<p>No dirsearch output.</p>")
    html_parts.append("</div>")

    # Crawler endpoints
    html_parts.append("<div class='section'><h2>Crawler (endpoints & forms)</h2>")
    if crawler_json:
        try:
            endpoints = crawler_json if isinstance(crawler_json, list) else crawler_json.get("endpoints", crawler_json)
            html_parts.append("<p>Pages crawled: %d</p>" % (len(endpoints) if isinstance(endpoints,(list,tuple)) else 0))
            if isinstance(endpoints, (list,tuple)):
                html_parts.append("<pre>" + html.escape("\n".join(str(e) for e in endpoints[:1000])) + "</pre>")
        except Exception:
            html_parts.append("<pre>" + html.escape(str(crawler_json)[:4000]) + "</pre>")
    else:
        html_parts.append("<p>No crawler results.</p>")
    html_parts.append("</div>")

    # Findings per category
    def render_findings_section(title_label, arr):
        html_parts.append(f"<div class='section'><h2>Findings — {html.escape(title_label)}</h2>")
        if not arr:
            html_parts.append("<p>No findings.</p></div>")
            return
        # render each finding in a card
        for f in arr:
            try:
                typ = html.escape(str(f.get("type", "")))
                sev = html.escape(str(f.get("severity", "")))
                endpoint = html.escape(str(f.get("endpoint", f.get("url", f.get("uri","")))))
                note = html.escape(str(f.get("note", "")))
                evidence = f.get("evidence") or f.get("evidence_files") or f.get("evidence_text") or ""
                html_parts.append("<div class='card'>")
                html_parts.append(f"<p><strong>{typ}</strong> &nbsp; <span class='badge'>{sev}</span></p>")
                if endpoint:
                    html_parts.append(f"<p><strong>Endpoint:</strong> {endpoint}</p>")
                if note:
                    html_parts.append(f"<p>{note}</p>")
                if evidence:
                    # evidence could be array/dict/string
                    html_parts.append("<details><summary>Evidence (click to expand)</summary><pre>")
                    if isinstance(evidence, (list,dict)):
                        html_parts.append(html.escape(json.dumps(evidence, indent=2)))
                    else:
                        html_parts.append(html.escape(str(evidence)[:4000]))
                    html_parts.append("</pre></details>")
                html_parts.append("</div>")
            except Exception:
                html_parts.append("<div class='card'><pre>" + html.escape(str(f)[:2000]) + "</pre></div>")
        html_parts.append("</div>")

    # Grouped sections
    render_findings_section("XSS", xss or [])
    render_findings_section("SQLi", sqli or [])
    render_findings_section("Clickjacking", clickjack or [])
    render_findings_section("CORS/CSP Issues", cors or [])
    render_findings_section("IDOR", idor or [])
    render_findings_section("CSRF", csrf or [])
    render_findings_section("SSRF", ssrf or [])
    render_findings_section("File Upload issues", fileupload or [])
    render_findings_section("Auth/session issues", auth or [])
    render_findings_section("Info leakage / Security headers", infoleak or [])

    # Raw artifacts listing
    html_parts.append("<div class='section'><h2>Artifacts</h2>")
    files = sorted([p.name for p in run_dir.glob("*") if p.is_file()])
    html_parts.append("<pre>" + html.escape("\n".join(files)) + "</pre>")
    html_parts.append("</div>")

    html_parts.append("<div style='margin-top:20px;color:#6b7280;font-size:12px'>This is an automated report from Muskan. Validate manually before submission.</div>")
    html_parts.append("</body></html>")

    outpath.write_text("\n".join(html_parts), encoding="utf-8")
    return outpath
