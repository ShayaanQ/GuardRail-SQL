import json
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Any, Dict, Optional

def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def last_hash(audit_path: Path) -> str:
    if not audit_path.exists():
        return "GENESIS"
    # Read last line efficiently (simple approach ok for MVP)
    last = audit_path.read_text(encoding="utf-8").strip().splitlines()[-1]
    try:
        obj = json.loads(last)
        return obj.get("hash", "GENESIS")
    except Exception:
        return "GENESIS"

def append_audit(audit_path: Path, entry: Dict[str, Any], tamper_evident: bool = True) -> None:
    entry = dict(entry)
    entry["ts"] = datetime.utcnow().isoformat() + "Z"

    if tamper_evident:
        prev = last_hash(audit_path)
        entry["prev_hash"] = prev
        # hash over stable json
        payload = json.dumps({k: entry[k] for k in sorted(entry.keys()) if k != "hash"}, sort_keys=True)
        entry["hash"] = _sha256(payload)

    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
