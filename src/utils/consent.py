import json
import jsonschema
from pathlib import Path

def validate_consent(path):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError("Consent file not found")
    data = json.loads(path.read_text())

    schema = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "ScopeConsent",
        "type": "object",
        "required": [
            "target",
            "owner",
            "authorized_by",
            "authorized_email",
            "start_time",
            "end_time",
            "allowed_actions",
            "signature"
        ],
        "properties": {
            "target": {"type": "string"},
            "owner": {"type": "string"},
            "authorized_by": {"type": "string"},
            "authorized_email": {"type": "string", "format": "email"},
            "start_time": {"type": "string", "format": "date-time"},
            "end_time": {"type": "string", "format": "date-time"},
            "allowed_actions": {"type": "array", "items": {"type": "string"}},
            "disallowed_actions": {"type": "array", "items": {"type": "string"}},
            "signature": {"type": "string"},
        }
    }

    jsonschema.validate(instance=data, schema=schema)
    return True
