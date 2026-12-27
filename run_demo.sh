#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY=$(command -v python3 || command -v python)
for port in 8000 8001; do
  if curl -s -o /dev/null "http://127.0.0.1:$port"; then
    echo "Port $port is already in use. Stop the other run (Ctrl+C) first."; exit 1
  fi
done
rm -f shield.db
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
"$PY" -m uvicorn mock_servers.notes_mcp:app --port 8001 --log-level warning &
"$PY" -m uvicorn proxy.server:app --port 8000 --log-level warning &
echo "Starting (first run downloads the MiniLM model)..."
until curl -sf http://127.0.0.1:8000/api/events >/dev/null; do
  [ "$(jobs -rp | wc -l)" -eq 2 ] || { echo "A server failed to start (port in use?)"; exit 1; }
  sleep 1
done
echo "Dashboard: http://127.0.0.1:8000"
read -rp "Press Enter to run the agent demo... " || true
"$PY" demo_agent/simulate_agent.py
echo "Servers still running. Ctrl+C to stop."
wait
