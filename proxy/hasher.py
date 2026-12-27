"""Canonical tool fingerprinting (SHA-256) and schema diffing."""
import difflib
import hashlib
import json

FIELDS = ("name", "description", "inputSchema")


def normalize(tool: dict) -> dict:
    return {k: tool.get(k) for k in FIELDS}


def fingerprint(tool: dict) -> str:
    raw = json.dumps(normalize(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def pretty(tool: dict) -> list[str]:
    text = json.dumps(normalize(tool), sort_keys=True, indent=2, ensure_ascii=False)
    # Break on sentences and literal newlines so injected text shows on its own lines.
    return text.replace("\\n", "\n").replace(". ", ".\n").split("\n")


def diff(old: dict, new: dict) -> list[dict]:
    lines = difflib.ndiff(pretty(old), pretty(new))
    return [{"op": line[0], "text": line[2:]} for line in lines if line[0] != "?"]
