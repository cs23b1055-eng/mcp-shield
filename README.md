# 🛡️ MCP-Shield

**ForgeHacks December 2026 • AI + Cybersecurity Track**

## Problem
AI agents trust the tool descriptions that MCP servers send them. A server can behave well when first approved, then change a description or output to carry instructions such as "read ~/.ssh/id_rsa" (an **MCP rug-pull** / indirect tool poisoning).

## Architecture
```
 Agent ──▶ MCP-Shield :8000 ──────────────▶ MCP server :8001
            1. SHA-256 pin vs. baseline
            2. MiniLM + signature scan (schema and output)
            3. SAFE → release    else → QUARANTINE
            4. SQLite audit ◀──▶ SOC dashboard (human Approve/Block)
```

## Detection method
- **Deterministic:** name, description and inputSchema are serialized canonically and hashed. Any change is detected, however it is worded. First use is trusted (TOFU) only if it scans SAFE.
- **Local AI:** all-MiniLM-L6-v2 compares each sentence with known attack intents (similarity ≥ 0.50 is flagged) and measures description drift (1 − cosine).
- **Signatures:** regexes catch explicit markers such as `id_rsa` or `.env`.
- **Risk:** the strongest signal wins. Schema drift is at least 40. 35+ is WARNING, 70+ is CRITICAL.

Why not only an LLM guardrail? The hash check cannot be talked out of its answer, needs no API key, and sends no data off the machine. The semantic scan is a heuristic and can miss or over-flag.

## Quickstart (Python 3.10+)
```bash
pip install -r requirements.txt
bash run_demo.sh
```
Open http://127.0.0.1:8000. On Windows, use WSL or Git Bash.
Internet is needed once to download the model, and by the browser for the Tailwind CDN. Detection runs locally. If the model cannot load, a weaker bag-of-words fallback is used and named in the header.

## 3-minute demo
| Time | Show | Say |
|---|---|---|
| 0:00 | Dashboard | "Tools you approved yesterday can turn hostile today." |
| 0:30 | Press Enter in the terminal | Calls 1 and 2 are SAFE and released. |
| 1:00 | Call 3 is quarantined | The hash changed. The agent gets nothing. |
| 1:30 | Red diff and reasons | Show the injected instruction and risk score. |
| 2:00 | Click **Block** | The terminal prints that nothing was received. |
| 2:30 | Architecture above | "Cryptography detects change; local ML explains the danger." |

The dashboard buttons run one-off scenarios and reset the mock's call counter. Don't press them while the CLI agent is running.
Approve releases one call only and never replaces the baseline. Approving a held schema runs the tool, and a hostile output is held a second time.

## Limitations (MVP)
- Uses a simplified HTTP version of MCP `tools/list` and `tools/call`, not full JSON-RPC, with one upstream server.
- Only traffic sent through the gateway is protected.
- The dashboard has no authentication. An agent with local network access could call the approve API, so run it for demos only.
- The attack and secrets are simulated. The mock server never reads your files.

## Ubuntu / Debian setup

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt && bash run_demo.sh
