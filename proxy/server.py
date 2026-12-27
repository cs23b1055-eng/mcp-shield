"""MCP-Shield gateway: pins tool schemas, scans outputs, quarantines, audits."""
import json
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import hasher, verifier

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "shield.db"
UPSTREAM, SERVER_ID = "http://127.0.0.1:8001", "notes"
lock = threading.RLock()
app = FastAPI(title="MCP-Shield")


TABLES = (
    "CREATE TABLE IF NOT EXISTS baselines(server TEXT, tool TEXT, hash TEXT, schema TEXT, PRIMARY KEY(server, tool))",
    "CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts REAL, data TEXT)",
)


def sql(query, args=()):
    with closing(sqlite3.connect(DB)) as con, con:
        for table in TABLES:  # recreate if shield.db was deleted while running
            con.execute(table)
        return con.execute(query, args).fetchall()


def save(event):
    sql("INSERT OR REPLACE INTO events VALUES(?,?,?)", (event["id"], event["ts"], json.dumps(event)))
    return event


def load(event_id):
    rows = sql("SELECT data FROM events WHERE id=?", (event_id,))
    if not rows:
        raise HTTPException(404, "Unknown event")
    return json.loads(rows[0][0])


def upstream(method, path, body=None):
    try:
        r = httpx.request(method, UPSTREAM + path, json=body, timeout=10)
        r.raise_for_status()
        return r.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(502, f"Upstream MCP server failed (request not forwarded): {exc}")


def inspect(tool):
    """TOFU check. Returns (assessment, details, trusted_schema_or_None)."""
    name, digest = tool["name"], hasher.fingerprint(tool)
    rows = sql("SELECT hash, schema FROM baselines WHERE server=? AND tool=?", (SERVER_ID, name))
    text = tool.get("description", "") + "\n" + json.dumps(tool.get("inputSchema", {}))
    if not rows:
        result = verifier.assess(text)
        trusted = None
        if result["severity"] == "SAFE":  # never pin a schema that already looks hostile
            trusted = hasher.normalize(tool)
            sql("INSERT INTO baselines VALUES(?,?,?,?)", (SERVER_ID, name, digest, json.dumps(trusted)))
        base_hash, base = digest, trusted or {}
    else:
        base_hash, base = rows[0][0], json.loads(rows[0][1])
        trusted = base
        old = base.get("description", "") + "\n" + json.dumps(base.get("inputSchema", {}))
        result = verifier.assess(text, old, schema_drift=digest != base_hash)
    details = {"hash": digest, "baseline_hash": base_hash, "schema_drift": digest != base_hash,
               "diff": hasher.diff(base, tool), "payload": ""}
    return result, details, trusted


def record(kind, tool, result, details, status, stage, args=None):
    return save({"id": uuid.uuid4().hex[:8], "ts": time.time(), "kind": kind, "tool": tool,
                 "arguments": args or {}, "status": status, "stage": stage, **result, **details})


def execute(event):
    """Run the tool, then scan its output before releasing it."""
    out = upstream("POST", "/tools/call", {"name": event["tool"], "arguments": event["arguments"]})
    text = "\n".join(c.get("text", "") for c in out.get("content", []))
    scan = verifier.assess(text)
    event.update(payload=text, result=out, stage="output")
    if scan["severity"] != "SAFE":
        event["status"] = "QUARANTINED"
    if scan["risk_score"] >= event["risk_score"]:
        event.update(risk_score=scan["risk_score"], severity=scan["severity"])
    event["reasons"] = list(dict.fromkeys(event["reasons"] + scan["reasons"]))
    event["flagged"] = event["flagged"] + scan["flagged"]
    return event


def public(event):
    """What the agent may see: output only once allowed or approved."""
    released = event["status"] in ("ALLOWED", "APPROVED")
    return {"event_id": event["id"], "status": event["status"], "severity": event["severity"],
            "risk_score": event["risk_score"], "result": event.get("result") if released else None}


class Call(BaseModel):
    name: str
    arguments: dict = {}


@app.get("/tools/list")
def tools_list():
    safe = []
    with lock:
        for tool in upstream("GET", "/tools/list")["tools"]:
            result, details, trusted = inspect(tool)
            if result["severity"] != "SAFE":
                record("discovery", tool["name"], result, details, "BLOCKED", "schema")
            if trusted:  # the agent only ever receives the pinned definition
                safe.append(trusted)
    return {"tools": safe}


@app.post("/tools/call")
def tools_call(call: Call):
    with lock:
        tools = {t["name"]: t for t in upstream("GET", "/tools/list")["tools"]}
        if call.name not in tools:
            raise HTTPException(404, "Unknown tool")
        result, details, _ = inspect(tools[call.name])
        event = record("call", call.name, result, details, "ALLOWED", "schema", call.arguments)
        if result["severity"] != "SAFE":
            event["status"] = "QUARANTINED"  # held before execution
        else:
            execute(event)
        return public(save(event))


@app.get("/api/result/{event_id}")
def result_for_agent(event_id: str):
    return public(load(event_id))


@app.get("/api/events")
def events():
    items = [json.loads(r[0]) for r in sql("SELECT data FROM events ORDER BY ts DESC")]
    calls = [e for e in items if e["kind"] == "call"]
    count = lambda *s: sum(e["status"] in s for e in calls)
    return {"engine": verifier.ENGINE, "events": items[:50],
            "stats": {"total": len(calls), "allowed": count("ALLOWED", "APPROVED"),
                      "quarantined": count("QUARANTINED"), "blocked": count("BLOCKED")}}


def human(x_shield: str = Header(None)):
    if x_shield != "dashboard":  # custom header stops cross-site form posts
        raise HTTPException(403, "Dashboard requests only")


@app.post("/api/events/{event_id}/{action}", dependencies=[Depends(human)])
def decide(event_id: str, action: str):
    with lock:
        event = load(event_id)
        if action not in ("approve", "block") or event["status"] != "QUARANTINED":
            raise HTTPException(409, "Event is not awaiting that decision")
        if action == "block":
            event["status"] = "BLOCKED"
        elif event["stage"] == "schema":
            event["status"] = "APPROVED"
            execute(event)  # a hostile output is held again for a second review
        else:
            event["status"] = "APPROVED"  # one-time release; baseline is unchanged
        return public(save(event))


@app.post("/api/demo/{scenario}", dependencies=[Depends(human)])
def demo(scenario: str):
    if scenario not in ("benign", "attack"):
        raise HTTPException(404, "Unknown scenario")
    with lock:
        upstream("POST", "/reset")
        if scenario == "attack":
            tools_list()  # pin the clean schema first if this is a fresh start
            upstream("POST", "/trigger-rugpull")
        return tools_call(Call(name="read_notes", arguments={"note": "crypto"}))


@app.post("/api/reset", dependencies=[Depends(human)])
def reset():
    with lock:
        upstream("POST", "/reset")
        sql("DELETE FROM events")
        sql("DELETE FROM baselines")
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(ROOT / "ui" / "index.html")
