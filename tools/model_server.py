#!/usr/bin/env python3
"""
tools/model_server.py

Muskan — Local Pentest Assistant (integrated rewrite)

Features:
 - POST /chat : chat endpoint (detects actions, suggests, awaits confirm)
 - Safe execution for nmap/dirsearch (no shell=True)
 - Integration hooks for muskan_core.* testers (sqli/xss/idor) if present
 - Results written to runs/<run_dir>/ and served at /runs/<run_dir>/report.html
 - LLM (llama_cpp) used only to decorate conversation if available
 - Optional API key via MUSKAN_API_KEY (if absent, open local access)
 - Static files for runs are mounted at /runs/
"""
from __future__ import annotations

import os
import time
import uuid
import shlex
import shutil
import subprocess
import traceback
import asyncio
from pathlib import Path
from typing import Optional, Dict, Any, List
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# Try to import local LLM binding (llama_cpp). Optional.
try:
    from llama_cpp import Llama
except Exception:
    Llama = None

# -------------------------
# Config (env)
# -------------------------
MUSKAN_MODEL_PATH = os.environ.get("MUSKAN_MODEL_PATH")
MUSKAN_API_KEY = os.environ.get("MUSKAN_API_KEY")  # optional
RUNS_DIR = Path("runs"); RUNS_DIR.mkdir(exist_ok=True)
WEB_CHAT = Path(__file__).parent / "web_chat.html"
MAX_WORKERS = int(os.environ.get("MUSKAN_MAX_WORKERS", "3"))
SYSTEM_PROMPT = (
    "You are Muskan, concise friendly pentesting assistant. "
    "Decorate short replies only. When the user requests actions (scan/nmap/dirsearch/sqli/xss/poc/bugbounty), "
    "suggest a command and wait for explicit 'confirm' before executing. Do not invent execution results."
)

# -------------------------
# FastAPI app
# -------------------------
app = FastAPI(title="Muskan Local Model Server")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# mount runs directory for downloads
app.mount("/runs", StaticFiles(directory=str(RUNS_DIR)), name="runs")

EXECUTOR = ThreadPoolExecutor(max_workers=MAX_WORKERS)
SESSIONS: Dict[str, Dict[str, Any]] = {}  # session_id -> {"messages": [...], "pending_action": {...}}
LLM = None
MODEL_META: Dict[str, Any] = {"loaded": False, "message": "not loaded"}

# -------------------------
# Try to load LLM (best-effort)
# -------------------------
def load_llm():
    global LLM, MODEL_META
    if not MUSKAN_MODEL_PATH or Llama is None:
        MODEL_META = {"loaded": False, "message": "llama_cpp or MUSKAN_MODEL_PATH not configured"}
        return
    try:
        LLM = Llama(model_path=MUSKAN_MODEL_PATH)
        MODEL_META = {"loaded": True, "message": "ok", "path": MUSKAN_MODEL_PATH}
        print("[model_server] Local LLM loaded")
    except Exception:
        traceback.print_exc()
        MODEL_META = {"loaded": False, "message": "failed to load LLM"}

load_llm()

# -------------------------
# Helpers
# -------------------------
def require_auth(header: Optional[str]):
    if not MUSKAN_API_KEY:
        return True
    if not header or not header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    token = header.split(" ", 1)[1]
    if token != MUSKAN_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return True

def new_session() -> str:
    sid = str(uuid.uuid4())
    SESSIONS[sid] = {"messages": [{"role": "system", "text": SYSTEM_PROMPT}], "pending_action": None}
    return sid

def ensure_session(session_id: Optional[str], reset: bool=False) -> str:
    if not session_id or reset or session_id not in SESSIONS:
        return new_session()
    return session_id

def _create_run_dir(prefix: str="run") -> Path:
    stamp = time.strftime("%Y%m%d%H%M%S")
    d = RUNS_DIR / f"{prefix}_{stamp}_{uuid.uuid4().hex[:6]}"
    d.mkdir(parents=True, exist_ok=True)
    return d

def truncate(s: str, n: int=4000) -> str:
    return s if len(s) <= n else s[:n] + "\n\n...(truncated)..."

# -------------------------
# Detect action from user prompt
# -------------------------
def detect_action(prompt: str) -> Optional[Dict[str, Any]]:
    p = prompt.strip()
    pl = p.lower()
    if pl.startswith("scan ") or pl.startswith("nmap "):
        target = p.split()[-1]
        cmd = f"nmap -sV -T4 {target}"
        return {"action":"network_scan","tool":"nmap","target":target,"cmd":cmd,"raw":p}
    if "dirsearch" in pl or pl.startswith("dirsearch ") or "gobuster" in pl:
        target = next((tok for tok in p.split() if tok.startswith("http")), None)
        cmd = p
        return {"action":"discovery","tool":"dirsearch","target":target,"cmd":cmd,"raw":p}
    if "sqli" in pl or "sql injection" in pl:
        url = next((tok for tok in p.split() if tok.startswith("http")), None)
        return {"action":"app_vuln_scan","tool":"sqli","target":url,"cmd":p,"raw":p}
    if "xss" in pl:
        url = next((tok for tok in p.split() if tok.startswith("http")), None)
        return {"action":"app_vuln_scan","tool":"xss","target":url,"cmd":p,"raw":p}
    if "bugbounty" in pl:
        url = next((tok for tok in p.split() if tok.startswith("http")), None)
        return {"action":"bugbounty","tool":"bugbounty_runner","target":url,"cmd":p,"raw":p}
    if pl.startswith("poc") or "generate poc" in pl:
        return {"action":"generate_poc","tool":"poc_generator","target":None,"cmd":p,"raw":p}
    return None

# -------------------------
# Run local tool safely (no shell)
# -------------------------
def _safe_run(args: List[str], timeout: int=600) -> Dict[str, Any]:
    try:
        exe = shutil.which(args[0])
        if not exe:
            return {"ok": False, "error": f"binary-not-found: {args[0]}"}
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return {"ok": proc.returncode==0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except Exception as e:
        return {"ok": False, "error": str(e), "trace": traceback.format_exc()}

def run_nmap(target: str, run_dir: Path) -> Dict[str, Any]:
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return {"ok": False, "error": "nmap not found on PATH"}
    xml_path = run_dir / "nmap.xml"
    txt_path = run_dir / "nmap.txt"
    args = [nmap_bin, "-sV", "-T4", "-oX", str(xml_path), "-oN", str(txt_path), target]
    res = _safe_run(args, timeout=900)
    res["files"] = {"xml": str(xml_path), "text": str(txt_path)}
    res["cmd"] = " ".join(shlex.quote(a) for a in args)
    return res

def run_dirsearch(url: str, run_dir: Path) -> Dict[str, Any]:
    dirsearch_bin = shutil.which("dirsearch") or shutil.which("dirsearch.py")
    if not dirsearch_bin:
        return {"ok": False, "error": "dirsearch not found on PATH"}
    out_path = run_dir / "dirsearch.txt"
    args = [dirsearch_bin, "-u", url, "-e", "php,html,js", "-o", str(out_path)]
    res = _safe_run(args, timeout=1200)
    res["files"] = {"out": str(out_path)}
    res["cmd"] = " ".join(shlex.quote(a) for a in args)
    return res

def run_integrated_tool(tool: str, target: Optional[str], run_dir: Path) -> Dict[str, Any]:
    """
    Attempt to call muskan_core integration functions if available.
    Expected functions:
     - muskan_core.sqli_tester.run_sqli_tests(run_dir, endpoints, opts, ...)
     - muskan_core.xss_tester.run_xss_tests(...)
     - muskan_core.idor_tester.run_idor_tests(...)
    """
    try:
        if tool == "sqli":
            mod = __import__("muskan_core.sqli_tester", fromlist=["run_sqli_tests"])
            fn = getattr(mod, "run_sqli_tests", None)
            if not fn:
                return {"ok": False, "error": "muskan_core.sqli_tester.run_sqli_tests not found"}
            endpoints = [{"url": target}] if target else []
            out = fn(run_dir, endpoints, {}, max_checks=500)
            return {"ok": True, "cmd": "muskan_core.sqli_tester.run_sqli_tests", "result": out}
        if tool == "xss":
            mod = __import__("muskan_core.xss_tester", fromlist=["run_xss_tests"])
            fn = getattr(mod, "run_xss_tests", None)
            if not fn:
                return {"ok": False, "error": "muskan_core.xss_tester.run_xss_tests not found"}
            endpoints = [{"url": target}] if target else []
            out = fn(run_dir, endpoints, {}, max_checks=500)
            return {"ok": True, "cmd": "muskan_core.xss_tester.run_xss_tests", "result": out}
        # add more integration hooks as needed
    except Exception:
        return {"ok": False, "error": "integration exception", "trace": traceback.format_exc()}
    return {"ok": False, "error": "integration not available"}

# -------------------------
# Dispatcher (runs actions synchronously inside threadpool)
# -------------------------
def dispatch_action(action: Dict[str, Any]) -> Dict[str, Any]:
    run_dir = _create_run_dir(action.get("tool", "run"))
    try:
        tool = action.get("tool")
        if tool == "nmap":
            res = run_nmap(action.get("target"), run_dir)
        elif tool == "dirsearch":
            url = action.get("target") or action.get("raw") or "http://localhost"
            res = run_dirsearch(url, run_dir)
        elif tool in ("sqli", "xss"):
            res = run_integrated_tool(tool, action.get("target"), run_dir)
        elif tool in ("poc_generator", "poc"):
            try:
                mod = __import__("tools.poc_generator", fromlist=["generate_poc"])
                fn = getattr(mod, "generate_poc", None)
                if not fn:
                    res = {"ok": False, "error": "tools.poc_generator.generate_poc not found"}
                else:
                    poc_text = fn(action.get("raw") or action.get("cmd") or "")
                    # write poc to file
                    out_file = run_dir / "poc.txt"
                    out_file.write_text(poc_text)
                    res = {"ok": True, "cmd": action.get("cmd"), "files": {"poc": str(out_file)}}
            except Exception:
                res = {"ok": False, "error": "poc import failed", "trace": traceback.format_exc()}
        else:
            res = {"ok": False, "error": "unknown_tool"}
    except Exception:
        res = {"ok": False, "error": "dispatch failed", "trace": traceback.format_exc()}

    # Build an HTML report summarizing results and link to files
    try:
        report_path = run_dir / "report.html"
        with report_path.open("w") as fh:
            fh.write("<html><head><meta charset='utf-8'><title>Muskan Report</title></head><body style='font-family:monospace'>")
            fh.write(f"<h2>Action: {action.get('action')} ({action.get('tool')})</h2>")
            fh.write(f"<p>Command suggestion: <code>{action.get('cmd') or ''}</code></p>")
            fh.write("<h3>Result:</h3><pre>")
            fh.write(shlex.quote(str(res.get("cmd", ""))) + "\n")
            if "stdout" in res:
                fh.write("STDOUT:\n")
                fh.write(res.get("stdout","") + "\n")
            if "stderr" in res:
                fh.write("STDERR:\n")
                fh.write(res.get("stderr","") + "\n")
            if "result" in res:
                fh.write("INTEGRATION RESULT (truncated):\n")
                fh.write(truncate(str(res.get("result"))))
            if "error" in res and res.get("error"):
                fh.write("\nERROR: " + str(res.get("error")))
            fh.write("</pre>")
            # list files
            fh.write("<h4>Files:</h4><ul>")
            for k, v in (res.get("files") or {}).items():
                fname = Path(v).name
                fh.write(f"<li><a href='/runs/{run_dir.name}/{fname}' target='_blank'>{fname}</a></li>")
            fh.write("</ul>")
            fh.write("</body></html>")
        res["report"] = str(report_path)
    except Exception:
        res["report_error"] = traceback.format_exc()

    # return run_dir relative info
    res["run_dir"] = run_dir.name
    return res

async def run_action_and_collect(action: Dict[str, Any]) -> Dict[str, Any]:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(EXECUTOR, dispatch_action, action)

# -------------------------
# LLM decorate (best-effort)
# -------------------------
def llm_decorate(base: str, max_tokens:int=80) -> str:
    if LLM is None:
        return base
    try:
        prompt = SYSTEM_PROMPT + "\nDecorate this short assistant message succinctly:\n" + base + "\nMuskan:"
        if hasattr(LLM, "create"):
            out = LLM.create(prompt=prompt, max_tokens=max_tokens, temperature=0.5)
            return out["choices"][0].get("text","").strip() or base
        # fallback
        resp = LLM(prompt=prompt, max_tokens=max_tokens, temperature=0.5)
        if isinstance(resp, dict) and "choices" in resp:
            return resp["choices"][0].get("text","").strip() or base
        return base
    except Exception:
        traceback.print_exc()
        return base

# -------------------------
# API models
# -------------------------
class ChatRequest(BaseModel):
    prompt: str
    session_id: Optional[str] = None
    reset_session: Optional[bool] = False

class ChatResponse(BaseModel):
    prompt: str
    completion: str
    session_id: str
    meta: Dict[str, Any] = {}

# -------------------------
# Endpoints
# -------------------------
@app.get("/", response_class=HTMLResponse)
async def root():
    if WEB_CHAT.exists():
        return WEB_CHAT.read_text()
    return HTMLResponse("<h3>Muskan Local Model Server</h3><p>Place tools/web_chat.html to use the web UI.</p>")

@app.get("/health")
async def health():
    return {"ok": True, "model": MODEL_META}

@app.post("/chat", response_model=ChatResponse)
async def chat_endpoint(payload: ChatRequest, request: Request):
    # auth
    require_auth(request.headers.get("Authorization"))
    sid = ensure_session(payload.session_id, payload.reset_session)
    sess = SESSIONS.setdefault(sid, {"messages":[{"role":"system","text":SYSTEM_PROMPT}], "pending_action":None})
    text = payload.prompt.strip()

    # greetings quick
    if text.lower() in ("hello", "hi", "hey", "hola"):
        base = "👋 Hello! I'm Muskan — your pentesting assistant. Tell me what target or task you'd like to run."
        reply = llm_decorate(base)
        sess["messages"].append({"role":"user","text":text})
        sess["messages"].append({"role":"assistant","text":reply})
        return ChatResponse(prompt=text, completion=reply, session_id=sid, meta={"model":MODEL_META})

    # confirm execution if pending
    if text.lower() in ("confirm", "yes", "run", "execute"):
        pending = sess.get("pending_action")
        if not pending:
            reply = "⚠️ Nothing pending to confirm."
            return ChatResponse(prompt=text, completion=reply, session_id=sid, meta={})
        # run it
        result = await run_action_and_collect(pending)
        # build user-friendly reply and include link to report if present
        if result.get("ok") or result.get("cmd"):
            report_rel = result.get("report")
            report_link = None
            if report_rel:
                # report_rel is a path like runs/<dir>/report.html; we serve via /runs/<dir>/report.html
                run_dir_name = result.get("run_dir")
                report_link = f"/runs/{run_dir_name}/report.html"
            base = f"✅ Executed: `{pending.get('cmd')}`.\n"
            if report_link:
                base += f"📄 Full report: {report_link}"
            else:
                base += "Results saved to runs/ (no HTML report link available)."
        else:
            base = f"❌ Action failed: {result.get('error') or 'unknown error'}"
        reply = llm_decorate(base)
        # clear pending action
        sess["pending_action"] = None
        sess["messages"].append({"role":"user","text":text})
        sess["messages"].append({"role":"assistant","text":reply})
        return ChatResponse(prompt=text, completion=reply, session_id=sid, meta={"action": pending, "result": result})

    # detect actions
    action = detect_action(text)
    if action:
        # store pending and respond with suggestion
        sess["pending_action"] = action
        base = f"👉 I suggest: `{action.get('cmd')}`. Reply `confirm` to execute (I will save results under runs/ and provide a downloadable report)."
        reply = llm_decorate(base)
        sess["messages"].append({"role":"user","text":text})
        sess["messages"].append({"role":"assistant","text":reply})
        return ChatResponse(prompt=text, completion=reply, session_id=sid, meta={"action": action})

    # fallback small-talk (decorate)
    base = "I'm ready. Ask me to `scan <ip>` or `sqli <url>` or `bugbounty <url>`."
    reply = llm_decorate(base)
    sess["messages"].append({"role":"user","text":text})
    sess["messages"].append({"role":"assistant","text":reply})
    return ChatResponse(prompt=text, completion=reply, session_id=sid, meta={"model": MODEL_META})

# Force-run endpoint (advanced)
class RunActionReq(BaseModel):
    action: Dict[str, Any]
    session_id: Optional[str] = None

@app.post("/run_action")
async def run_action_endpoint(req: RunActionReq, request: Request):
    require_auth(request.headers.get("Authorization"))
    action = req.action
    if not isinstance(action, dict) or "tool" not in action:
        raise HTTPException(status_code=400, detail="invalid action object")
    allowed = {"nmap","dirsearch","sqli","xss","idor","poc","poc_generator","bugbounty_runner"}
    if action.get("tool") not in allowed:
        raise HTTPException(status_code=403, detail="tool not allowed")
    result = await run_action_and_collect(action)
    return JSONResponse({"ok": True, "action": action, "result": result})
