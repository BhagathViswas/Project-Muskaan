# muskan_utils/command_parser.py
import re
from urllib.parse import urlparse

def normalize_target(t: str) -> str:
    t = (t or "").strip()
    if not t:
        return t
    if "#" in t:
        t = t.split("#",1)[0]
    if not t.startswith(("http://","https://")):
        t = "http://" + t
    return t.rstrip("/")

def parse_command(text: str):
    text = (text or "").strip()
    lower = text.lower()
    greetings = ("hi","hello","hey","hola","namaste","bonjour")
    if any(g in lower for g in greetings):
        return ("chat", None)
    m = re.search(r"(?:bug[\s-]*bounty|bugbounty|full\s*scan|recon|scan)\s+(\S+)", text, re.I)
    if m:
        return ("bugbounty", normalize_target(m.group(1)))
    m = re.search(r"(?:sqli|sqlmap|sql\s*injection)\s+(\S+)", text, re.I)
    if m:
        return ("sqli", normalize_target(m.group(1)))
    m = re.search(r"(?:xss)\s+(\S+)", text, re.I)
    if m:
        return ("xss", normalize_target(m.group(1)))
    # if user supplied URL by itself
    m = re.search(r"(https?://\S+)", text)
    if m:
        return ("bugbounty", normalize_target(m.group(1)))
    return ("chat", None)
