"""
Offline MITRE ATT&CK procedure, detection, and mitigation lookup.

Reads directly from core/frameworks/mitre_attack.json so exact technique IDs
(e.g. T1059.001, T1003.001) and keyword queries return full procedural context
without needing vector similarity search alone.
"""
import json
import os
from functools import lru_cache
from typing import Dict, List, Optional

_ATTACK_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "frameworks", "mitre_attack.json"
)


@lru_cache(maxsize=1)
def _load_entries() -> List[Dict[str, str]]:
    with open(_ATTACK_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def lookup_attack_id(technique_id: str) -> Optional[Dict[str, str]]:
    """Return the exact ATT&CK entry for *technique_id* (case-insensitive)."""
    tid = (technique_id or "").strip().upper()
    if not tid:
        return None
    for entry in _load_entries():
        if entry.get("id", "").upper() == tid:
            return entry
    return None


def search_attack_procedures(query: str, limit: int = 5) -> List[Dict[str, str]]:
    """Return ATT&CK entries matching an ID or keyword substring."""
    q = (query or "").strip()
    if not q:
        return []
    exact = lookup_attack_id(q)
    if exact:
        # Include sub-techniques when querying a parent ID like T1059
        prefix = exact["id"].upper() + "."
        children = [e for e in _load_entries() if e.get("id", "").upper().startswith(prefix)]
        return ([exact] + children)[:limit]

    terms = [t for t in q.lower().split() if len(t) >= 2]
    if not terms:
        return []
    scored = []
    for entry in _load_entries():
        hay = f"{entry.get('id', '')} {entry.get('title', '')} {entry.get('text', '')}".lower()
        hits = sum(1 for t in terms if t in hay)
        if hits:
            scored.append((hits, entry))
    scored.sort(key=lambda pair: (-pair[0], pair[1].get("id", "")))
    return [e for _, e in scored[:limit]]


def format_attack_context(technique_ids: List[str]) -> str:
    """Format exact ATT&CK procedure entries for prompt enrichment."""
    entries = []
    seen = set()
    for tid in technique_ids or []:
        entry = lookup_attack_id(tid)
        if entry and entry["id"] not in seen:
            seen.add(entry["id"])
            entries.append(entry)
    if not entries:
        return ""
    lines = ["=== MITRE ATT&CK technique & procedure details ==="]
    for e in entries:
        lines.append(f"[{e['id']} — {e['title']}] {e['text']}")
    return "\n".join(lines)
