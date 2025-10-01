# muskan_runner/main.py
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import TemplateNotFound
import os
import uuid
import json
from datetime import datetime
from typing import Dict, Any

app = FastAPI()

# serve static files (keep these as in your project)
app.mount("/static", StaticFiles(directory="static"), name="static")

# IMPORTANT: your index.html is in static/templates per your message
TEMPLATES_DIR = os.path.join("static", "templates")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

# directory to store run info + reports
RUNS_DIR = "runs"
os.makedirs(RUNS_DIR, exist_ok=True)

# in-memory state for quick access (persisted to runs/<id>/info.json)
runs: Dict[str, Dict[str, Any]] = {}


def now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"


def save_info(run_id: str) -> None:
    """Persist run info to runs/<run_id>/info.json"""
    run_dir = os.path.join(RUNS_DIR, run_id)
    os.makedirs(run_dir, exist_ok=True)
    info_path = os.path.join(run_dir, "info.json")
    try:
        with open(info_path, "w") as f:
            json.dump(runs[run_id], f, indent=2)
    except Exception:
        # don't crash the whole app if disk write fails; keep in-memory state
        pass


def generate_dummy_report(run_id: str, target: str, mode: str) -> None:
    """Write a simple HTML report into runs/<run_id>/report.html"""
    run_dir = os.path.join(RUNS_DIR, run_id)
    os.makedirs(run_dir, exist_ok=True)
    report_path = os.path.join(run_dir, "report.html")

    run = runs.get(run_id, {})
    status = run.get("status", "unknown")
    events = run.get("events", [])

    # build a simple HTML report (keeps styling minimal so browser can open it)
    html_parts = [
        "<!doctype html>",
        "<html><head><meta charset='utf-8'><title>Muskan Report</title>",
        "<style>body{font-family:Arial,Helvetica,sans-serif;background:#111;color:#eee;padding:20px}"
        "h1{color:#9b59b6} .event{background:#222;padding:10px;border-radius:8px;margin:6px 0}</style>",
        "</head><body>",
        f"<h1>Muskan Report</h1>",
        f"<p><strong>Run ID:</strong> {run_id}</p>",
        f"<p><strong>Target:</strong> {target}</p>",
        f"<p><strong>Mode:</strong> {mode}</p>",
        f"<p><strong>Status:</strong> {status}</p>",
        "<h2>Events</h2>",
    ]

    html_parts.append("<div>")
    for ev in events:
        # event may be dict with time/message or plain string; handle both
        if isinstance(ev, dict):
            t = ev.get("time", "")
            msg = ev.get("message", "")
            html_parts.append(f"<div class='event'>{t} — {msg}</div>")
        else:
            html_parts.append(f"<div class='event'>{str(ev)}</div>")
    html_parts.append("</div>")

    html_parts.append("</body></html>")

    try:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(html_parts))
    except Exception:
        # don't raise — report generation is best-effort
        pass


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """
    Render the index page. Template is expected at static/templates/index.html.
    If the template loader fails, try returning the static file directly as fallback.
    """
    try:
        return templates.TemplateResponse("index.html", {"request": request})
    except TemplateNotFound:
        # fallback: try to read the file directly and return its contents
        fallback_path = os.path.join(TEMPLATES_DIR, "index.html")
        if os.path.exists(fallback_path):
            try:
                with open(fallback_path, "r", encoding="utf-8") as f:
                    content = f.read()
                return HTMLResponse(content)
            except Exception:
                # return a small JSON error page but do not modify frontend files
                raise HTTPException(status_code=500, detail="Index template not available")
        raise HTTPException(status_code=500, detail="Index template not available")


@app.post("/api/chat")
async def api_chat(request: Request):
    """
    Accepts JSON { "text": "..." } and returns JSON.
    This endpoint always responds with valid JSON (error cases included).
    On success it creates a run (quick simulation) and returns run_id.
    """
    try:
        payload = await request.json()
    except Exception as e:
        return JSONResponse({"error": "Invalid JSON body", "detail": str(e)}, status_code=400)

    text = (payload.get("text") if isinstance(payload, dict) else None)
    if not text or not isinstance(text, str) or not text.strip():
        return JSONResponse({"error": "Missing or empty 'text' field"}, status_code=400)

    text = text.strip()

    # create run id and initial state
    run_id = "sqli_" + uuid.uuid4().hex[:8]
    run_dir = os.path.join(RUNS_DIR, run_id)
    os.makedirs(run_dir, exist_ok=True)

    runs[run_id] = {
        "status": "running",
        "target": text,
        "mode": "sqli",
        "events": [
            {"time": now_iso(), "message": f"Queued sqli run for {text}"},
            {"time": now_iso(), "message": f"Run started: {run_id} — target={text}"},
            {"time": now_iso(), "message": f"Planner started: mode=sqli target={text}"},
        ],
    }

    # persist info.json immediately
    save_info(run_id)

    # Simulate finishing the run quickly (so frontend can show events + report)
    # NOTE: This keeps your UI and behavior the same while ensuring report exists.
    runs[run_id]["events"].append({"time": now_iso(), "message": "Running quick nmap (simulated)"})
    runs[run_id]["events"].append({"time": now_iso(), "message": "ffuf finished (simulated)"})
    runs[run_id]["events"].append({"time": now_iso(), "message": "Starting SQLi testing with sqlmap"})
    # example candidate tests (simulated)
    candidates = [
        f"{text}/?id=1",
        f"{text}/search?q=test",
        f"{text}/login"
    ]
    for c in candidates:
        runs[run_id]["events"].append({"time": now_iso(), "message": f"Testing candidate: {c}"})
        runs[run_id]["events"].append({"time": now_iso(), "message": f"Tested {c} (positive=False)"})

    runs[run_id]["events"].append({"time": now_iso(), "message": "sqlmap finished (simulated)"})
    runs[run_id]["events"].append({"time": now_iso(), "message": "Run completed"})
    runs[run_id]["status"] = "completed"

    # persist final info.json
    save_info(run_id)

    # generate the report.html so the frontend download link works
    generate_dummy_report(run_id, target=text, mode="sqli")

    # respond with valid JSON (frontend reads run_id and starts polling)
    return JSONResponse({"reply": f"Queued sqli scan for {text}", "run_id": run_id})


@app.get("/api/status/{run_id}")
async def api_status(run_id: str):
    """
    Return the run info (status + events). Always JSON.
    """
    run = runs.get(run_id)
    if not run:
        # try to load from disk (info.json) if present
        info_path = os.path.join(RUNS_DIR, run_id, "info.json")
        if os.path.exists(info_path):
            try:
                with open(info_path, "r", encoding="utf-8") as f:
                    run = json.load(f)
                    runs[run_id] = run
            except Exception:
                return JSONResponse({"error": "Run not found or corrupt"}, status_code=404)
        else:
            return JSONResponse({"error": "Run not found"}, status_code=404)

    # return status + events in JSON
    return JSONResponse({"status": run.get("status", "unknown"), "events": run.get("events", [])})


@app.get("/api/report/{run_id}")
async def api_report(run_id: str):
    """
    Serve the generated report.html for the run. If missing, return JSON error.
    """
    report_path = os.path.join(RUNS_DIR, run_id, "report.html")
    if not os.path.exists(report_path):
        return JSONResponse({"error": f"Report not found for run {run_id}"}, status_code=404)

    # return HTML file so browser will download/display it
    return FileResponse(report_path, media_type="text/html", filename=f"{run_id}_report.html")
