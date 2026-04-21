# Risk & Decision Agent

This repo is a small playground for a “Risk & Decision” cybersecurity agent using:

- A Supabase-backed CERT tools layer (`cert_mcp_tools/`)
- A Decision Agent (`decision_agent.py`) that produces an explainable decision
- Minimal local JSON inputs under `local_data/` (policy + sample anomaly events)

---

## Architecture (high level)

- `cert_mcp_tools/` provides DB-backed context (Supabase).
- `decision_agent.py` gathers context + runs LLM reasoning + outputs a decision.
- `local_data/` holds the only non-DB inputs this repo relies on.

---

## Decision Agent (what it does)

The Decision Agent ([decision_agent.py](decision_agent.py)) is the “contextual intelligence” layer:

- Takes a Team-2 style anomaly event (base score + triggered rules + user/asset ids)
- Gathers context via MCP tools (identity + telemetry + rules + policy)
- Uses an LLM to recommend a bounded adjustment and produce explainable reasoning
- Outputs a final decision (ALLOW / MONITOR / ESCALATE / BLOCK)

For demo simplicity, it gathers a fixed set of context each run; repeated runs are fast due to caching.

---

## Running the demo

The demo loads anomaly events from `local_data/sample_anomaly_events.json`.

Recommended (Windows): use your venv interpreter explicitly:

```powershell
.\.venv\Scripts\python.exe decision_agent.py --event-index 0
```

---

## Using the LLM (TokenFactory)

The LLM integration is in `llm_reasoner.py`.

### 1) Install dependencies

```bash
pip install -r requirements.txt
```

### 2) Add your API key

Create a `.env` file in the repo root with:

```env
TOKENFACTORY_API_KEY=YOUR_KEY_HERE
```

Or set it in your environment using PowerShell:

```powershell
$env:TOKENFACTORY_API_KEY="YOUR_KEY_HERE"
```

### 3) Run the Decision Agent

Run the first anomaly event (index 0):

```bash
python decision_agent.py --event-index 0
```

---

## Real MCP mode (stdio)

This repo uses the real Model Context Protocol (MCP) for tool calls (stdio).

### 1) Install deps

```bash
pip install -r requirements.txt
```

### 2) Ensure env vars are set

- TokenFactory LLM:
	- `TOKENFACTORY_API_KEY`
- Supabase Postgres DSN (used by the MCP server):
	- `SUPABASE_DB_URL` (or `DATABASE_URL` / `POSTGRES_DSN`)

### 3) Run Decision Agent using MCP tools

```bash
python decision_agent.py --event-index 0
```

Notes:
- The Decision Agent calls tools over stdio (MCP) and does not import/use the DB-backed tool classes directly.
- You can also start the server manually with `python mcp_cert_server.py` and connect with any MCP host/client.

Tip (Windows): if `python` resolves to the wrong interpreter, pass the full venv python path in `--mcp-server`.

Options:
- `--event-index N` to test a different event
- `--parallel N` to run multiple `--event-index` values concurrently

---

## Caching (SQLite)

The Decision Agent uses a persistent SQLite TTL cache (`decision_agent_cache.db`) to speed up:

- All MCP tool results (keyed by tool name + arguments)
- LLM analyses (keyed by a stable hash of event + derived context)

Cache commands:

```bash
python decision_agent.py --cache-stats
python decision_agent.py --cleanup-cache
python decision_agent.py --clear-cache
```

---

## Notes

- `local_data/` contains the only local JSON inputs expected by the repo.
