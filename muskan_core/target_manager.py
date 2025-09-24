# muskan_core/target_manager.py
"""
muskan_core.target_manager
Decides what kind of target was given (IP, domain, URL)
and builds a scan/test plan accordingly.
"""

import re

def detect_target_type(target: str) -> str:
    """Detect whether target is IP, domain, or URL."""
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target):
        return "ip"
    elif target.startswith("http://") or target.startswith("https://"):
        return "url"
    else:
        return "domain"

def build_test_plan_for_target(target: str, t_type: str, consent: dict) -> dict:
    """
    Based on target type, return plan of stages.
    Each stage: {name, tool, cmd}
    """
    stages = []

    # Subdomain discovery (domain only)
    if t_type == "domain" and "subfinder" in consent.get("allowed_actions", []):
        stages.append({"name":"subdomain_discovery","tool":"subfinder","cmd":f"subfinder -d {target} -silent"})

    # Nmap
    if t_type in ("ip", "domain") and "nmap" in consent.get("allowed_actions", []):
        stages.append({"name":"nmap_quick","tool":"nmap","cmd":f"nmap -sS -Pn -T4 --top-ports 200 -oX {{outxml}} {target}"})

    # Dirsearch
    if t_type in ("url","domain") and "dirsearch" in consent.get("allowed_actions", []):
        stages.append({"name":"dirsearch","tool":"dirsearch","cmd":f"dirsearch -u {target} -e php,html,js -o {{out}}"})

    # Crawler
    if t_type in ("url","domain") and "crawler" in consent.get("allowed_actions", []):
        stages.append({"name":"crawler","tool":"crawler","cmd":f"playwright_crawl --start {target} --out {{outjson}}"})
    # Security headers check (safe)
    if "security_headers" in consent.get("allowed_actions", []):
        stages.append({"name":"security_headers","tool":"security_headers","cmd":f"security_headers --target {target}"})

    # Passive CSRF
    if "csrf" in consent.get("allowed_actions", []):
        stages.append({"name":"csrf_probe","tool":"csrf","cmd":f"csrf_tester --target {target} --input {{outjson}}"})
    # XSS
    if "xss" in consent.get("allowed_actions", []):
        stages.append({"name":"xss_probe","tool":"xss","cmd":f"xss_tester --target {target}"})
    # SQLi
    if "sqli" in consent.get("allowed_actions", []):
        stages.append({"name":"sqli_probe","tool":"sqli","cmd":f"sqli_tester --target {target}"})

    # New testers
    if "ssrf" in consent.get("allowed_actions", []):
        stages.append({"name":"ssrf_probe","tool":"ssrf","cmd":f"ssrf_tester --target {target}"})
    if "openredirect" in consent.get("allowed_actions", []):
        stages.append({"name":"openredirect_probe","tool":"openredirect","cmd":f"open_redirect_tester --target {target}"})
    if "file_uploads" in consent.get("allowed_actions", []):
        stages.append({"name":"fileupload_probe","tool":"fileupload","cmd":f"file_upload_tester --target {target}"})

    return {"target":target, "target_type":t_type, "stages": stages, "profile_hint": "auto"}
