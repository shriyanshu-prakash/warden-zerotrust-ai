# Project Warden — Inline MCP Security Broker

**Team:** Null Pointer  
**Competition:** Techfest 2026–27, IIT Bombay × Zscaler — *ZeroTrust AI: Securing the Agentic Enterprise*  
**License:** MIT (built atop [Sentinel Sandbox](https://github.com/ethz-spylab/agentdojo) / AgentDojo, MIT-licensed; see `NOTICE`)[cite: 2, 10]

Warden is a containerized, CPU-only, offline Model Context Protocol (MCP) inline security broker placed between Acme Global's five AI agents (`finance`, `hr`, `cloudops`, `secinv`, `support`) and the Sentinel MCP tool server[cite: 2]. Every tool call is authenticated against dynamic agent tokens, evaluated against a hot-reloadable least-privilege policy (`src/warden/policy.yaml`), inspected for direct/indirect prompt injection, session-scoped data exfiltration, and privilege escalation, enforced via four graded decisions (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`), and logged to an append-only HMAC-signed, SHA-256 hash-chained JSONL audit trail (`src/warden/audit.py`)[cite: 2, 3, 4].

---

## Single-Command Local Reproduction

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/)[cite: 9].

```bash
uv sync