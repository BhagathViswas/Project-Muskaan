# muskan_core/crypto_tester.py
"""
Crypto/TLS tester:
 - Attempts TLS handshake to determine negotiated protocol and cipher.
 - Looks up certificate subject and expiry.
 - Checks for HSTS header via simple GET as well.
Outputs:
 - crypto_findings.json and evidence/cert_*.json
"""
from pathlib import Path
import ssl, socket, json, datetime, requests

DEFAULT_TIMEOUT = 6

def _get_tls_info(hostname: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT):
    info = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                info["tls_version"] = ssock.version()
                info["cipher"] = ssock.cipher()
                cert = ssock.getpeercert()
                info["cert_subject"] = cert.get("subject")
                info["cert_issuer"] = cert.get("issuer")
                info["not_before"] = cert.get("notBefore")
                info["not_after"] = cert.get("notAfter")
    except Exception as e:
        info["error"] = str(e)
    return info

def run_crypto_tests(run_dir: Path, target: str) -> list:
    findings = []
    host = target.replace("http://","").replace("https://","").split("/")[0]
    # get TLS info
    tls = _get_tls_info(host)
    # simple checks
    if tls.get("tls_version") and tls["tls_version"] not in ("TLSv1.2","TLSv1.3"):
        findings.append({"type":"weak_tls","host":host,"tls_version":tls.get("tls_version")})
    # check cert expiry
    if tls.get("not_after"):
        try:
            # parse format like 'Apr 12 12:00:00 2026 GMT'
            exp = datetime.datetime.strptime(tls["not_after"], "%b %d %H:%M:%S %Y %Z")
            days_left = (exp - datetime.datetime.utcnow()).days
            if days_left < 30:
                findings.append({"type":"cert_expiry","days_left":days_left})
        except Exception:
            pass
    # HSTS header presence
    try:
        r = requests.get(target if target.startswith("http") else ("https://"+host), timeout=DEFAULT_TIMEOUT)
        hsts = r.headers.get("strict-transport-security","")
        if not hsts:
            findings.append({"type":"hsts_missing"})
    except Exception as e:
        findings.append({"type":"hsts_check_failed","error":str(e)})
    # save TLS info
    ev = run_dir / "evidence" / f"tls_{host}.json"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text(json.dumps(tls, indent=2))
    out = run_dir / "crypto_findings.json"
    out.write_text(json.dumps(findings, indent=2))
    return findings
