import asyncio
import json
import os
from datetime import datetime

async def run_scan(target, mode, run_id, run_dir, info_path):
    """
    Runs a simulated scan for the given target/mode.
    Always writes valid JSON to info.json, even on error.
    """
    try:
        # Load existing info.json
        if os.path.exists(info_path):
            with open(info_path, "r") as f:
                info = json.load(f)
        else:
            info = {"run_id": run_id, "target": target, "mode": mode, "status": "starting", "events": []}

        def add_event(message):
            evt = {
                "time": datetime.utcnow().isoformat() + "Z",
                "message": message
            }
            info["events"].append(evt)
            with open(info_path, "w") as f:
                json.dump(info, f, indent=2)

        # Mark as running
        info["status"] = "running"
        add_event(f"Run started: {mode} → {target}")

        # Example steps (replace with real nmap/sqlmap/ffuf calls)
        add_event(f"Running quick nmap scan on {target}")
        await asyncio.sleep(1)

        add_event(f"Running directory discovery on {target}")
        await asyncio.sleep(1)

        add_event(f"Starting SQLi testing with sqlmap on {target}")
        await asyncio.sleep(1)

        # Fake completion
        info["status"] = "completed"
        add_event("Run completed successfully.")

    except Exception as e:
        # Ensure we always log the error to info.json
        err_msg = f"Run failed: {str(e)}"
        try:
            if not os.path.exists(run_dir):
                os.makedirs(run_dir, exist_ok=True)
            info = {
                "run_id": run_id,
                "target": target,
                "mode": mode,
                "status": "error",
                "events": [
                    {"time": datetime.utcnow().isoformat() + "Z", "message": err_msg}
                ]
            }
            with open(info_path, "w") as f:
                json.dump(info, f, indent=2)
        except:
            # If even writing fails, swallow but don't crash FastAPI
            pass
