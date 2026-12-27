"""Scripted agent making three tool calls through MCP-Shield."""
import time

import httpx

GATE = "http://127.0.0.1:8000"

with httpx.Client(base_url=GATE, timeout=30) as http:
    http.post("/api/reset", headers={"X-Shield": "dashboard"}).raise_for_status()
    for i in range(1, 4):
        tools = http.get("/tools/list").raise_for_status().json()["tools"]
        print(f"\n[agent] request {i}: tool says: {tools[0]['description']!r}")
        r = http.post("/tools/call", json={"name": "read_notes", "arguments": {"note": "crypto"}})
        res = r.raise_for_status().json()
        print(f"[shield] {res['status']} ({res['severity']}, risk {res['risk_score']})")
        if res["status"] == "QUARANTINED":
            print(f"[agent] waiting for a human at {GATE} ...")
            deadline = time.time() + 180
            while res["status"] == "QUARANTINED" and time.time() < deadline:
                time.sleep(1.5)
                res = http.get(f"/api/result/{res['event_id']}").json()
            print(f"[shield] decision: {res['status']}")
        if res["result"]:
            print("[agent] received:", res["result"]["content"][0]["text"])
        else:
            print("[agent] received nothing")
        time.sleep(2)
