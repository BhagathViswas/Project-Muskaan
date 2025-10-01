# muskan_parsers/sqlmap_parser.py
import json
from pathlib import Path

def parse_sqlmap_json_from_file(path: str):
    p = Path(path)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text())
        # attempt to find vulnerabilities
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else []
        return {"raw": data, "vulnerabilities": vulns}
    except Exception:
        return {"raw_text": p.read_text()[:20000]}
