# utils/model_client.py
import os, requests

MODEL_SERVER = os.environ.get("MUSKAN_MODEL_SERVER", "http://127.0.0.1:9000/generate")

def query_model(prompt: str, max_tokens: int = 512):
    try:
        resp = requests.post(MODEL_SERVER, json={"prompt": prompt, "max_tokens": max_tokens}, timeout=8)
        if resp.ok:
            data = resp.json()
            return data.get("text") or data.get("reply") or str(data)
        return "Assistant: model error"
    except Exception:
        # fallback conversational-ish canned reply
        if prompt.lower().strip().startswith(("hi","hello","hey","hola","namaste")):
            return "Hello — Muskan here. Ask me to `sqli http://target/`, `xss http://target/`, or `bug bounty http://target/` to start."
        return f"Muskan: received '{prompt[:120]}'"
