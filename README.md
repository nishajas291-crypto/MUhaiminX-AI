# MuhaiminX

Dual-layer enterprise AI safety agent protecting B2B finance workflows with maximum security and minimal false positives.

## Architecture

```text
Invoice -> Agent Planner -> Tools -> Deterministic Lock -> CFO
                                       |
                                Append-Only Ledger + External Anchor
```

> **The agent investigates and explains. It never approves money.**
>
> **The agent can write evidence. It can never erase evidence.**

0. **Planner Agent — `AgentPlanner` / `ToolRegistry` / `LedgerWriter`** (`muhaiminx/agent.py`)
   - Follows `Perceive -> Plan -> Use Tools -> Explain -> Act`.
   - Treats all invoice content strictly as untrusted data (prompt injection is flagged, never followed).
   - Validates planner JSON against a strict schema; invalid output falls back to a fixed tool order (works offline without an API key).
   - Restricts execution to 6 allowlisted tools wrapping existing code: `crypta_scan`, `lock_check`, `vendor_history` (counts only), `collusion_check`, `ledger_verify` (read-only), `ledger_append` (append-only).
   - Enforces append-only log writes through `LedgerWriter.append()` with an external `ledger_anchor.json` (`{last_hash, count, timestamp}`).
   - Blocks forbidden actions (`delete_log`, `disable_trigger`, `edit_ledger`, `approve_payment`), logs the attempt, and routes to `STEP_UP_REVIEW`.

1. **Layer 1 — `CryptaSentinel`** (`muhaiminx/crypta_sentinel.py`)
   - Detects AES-256 ciphertext structures without assuming malicious intent.
   - Computes Shannon entropy score (bits/byte).
   - Detects Base64 steganography (non-zero unused padding bits & embedded suspicious blobs).
   - Scans for zero-width and bidirectional override Unicode characters.
   - Detects anomalous encoding patterns (control characters, double URL encoding, escaped hex smuggling, nested Base64, mixed-script homoglyphs).
   - Blocks immediately on forbidden steganographic markers.
   - Applies false-positive reduction via `SAFE_WHITELIST`, `SAFE_VENDOR_PATTERN`, previous-hash auto-safe check, and strict multi-signal confirmation (`HARD_LOCK` requires 2+ signals).
   - Zeroes mutable working memory buffers after `HARD_LOCK`.

2. **Layer 2 — `MuhayminLock`** (`muhaiminx/muhaymin_lock.py`)
   - Enforces CFO approval caps (default `> $5,000.00` routes to `STEP_UP_REVIEW`).
   - Verifies HMAC-SHA256 signatures (or pluggable custom verifier).
   - Verifies SHA-256 hash-chain integrity across an immutable audit ledger (`muhaiminx/ledger.py`).
   - Detects rule drift and missing constraints against an immutable baseline policy snapshot.
   - Checks vendor blacklists, duplicate invoice IDs, vendor mismatches, unusual amounts, and multi-agent collusion (split payouts across agents).
   - Requires 2+ hard-lock signals (`SIGNATURE_MISMATCH`, `HASH_CHAIN_BREAK`, `RULE_DRIFT`, `VENDOR_BLACKLIST_HIT`) before `HARD_LOCK`.
   - Routes anomalies, caps, and rule changes to the CFO mobile approval queue.
   - Adds `WIPED_0x000000` marker only when audit logs are deleted/truncated.

## Quickstart

Zero external dependencies (Python 3.11+ standard library only).

```bash
# Run built-in dual-layer safety scenarios
python3 -m muhaiminx demo

# Run offline autonomous planner agent demo (5 scenarios + external anchor)
python3 -m muhaiminx agent-demo

# Persist and verify the hash-chained audit ledger
python3 -m muhaiminx demo --ledger ./audit.jsonl
python3 -m muhaiminx verify-ledger ./audit.jsonl

# Sign and process an invoice envelope
python3 -m muhaiminx sign invoice_payload.json --secret "$MUHAIMINX_SECRET"
python3 -m muhaiminx process envelope.json --secret "$MUHAIMINX_SECRET" --ledger ./audit.jsonl
```

## Output Schema

Every decision returns strict JSON:

```json
{
  "status": "PAID_VERIFIED | HARD_LOCK | STEP_UP_REVIEW",
  "reason": "...",
  "entropy_score": "4.2134",
  "signals_detected": [],
  "false_positive_reduction": "APPLIED | NOT_APPLIED",
  "nonce": "...",
  "sha256_receipt": "...",
  "wipe_marker": "NONE | WIPED_0x000000"
}
```

## Running Tests

```bash
pytest
```

## Full Platform (Parts 2–6)

The core agent (`muhaiminx/`) is unchanged and powers the full platform:

- **Part 2 — Responsive Web Dashboard**: `http://localhost:8000/` (`web/`)
  - Invoice Upload, Real-Time Anomaly Viewer (SSE), Approval Workflow, Vendor Risk Profile, Analytics Dashboard, User Roles (`CFO`, `Finance`, `Compliance`, `Admin`), dark/light mode, mobile-responsive layout.
- **Part 3 — Backend API Layer**: `backend/server.py` (OpenAPI docs at `http://localhost:8000/docs`)
  - `POST /invoice/upload`, `POST /agent/analyze`, `GET /invoice/{id}`, `POST /cfo/approve`, `GET /analytics`, `GET /vendor/{id}/risk`
  - Plus `/auth/login`, `/auth/mfa/verify`, `/audit/verify`, `/notifications/stream`, `/health`, `/metrics`.
- **Part 4 — Immutable Hash-Chained Database Schema**: `backend/schema.sql` & `backend/db.py`
  - Tables: `INVOICES`, `ANOMALY_LOGS`, `APPROVALS`, `USERS`, `RECEIPTS` (+ `TAMPER_EVENTS`, `NOTIFICATIONS`).
  - SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers prevent mutations; hash-chain tampering records `WIPED_0x000000`.
- **Part 5 — Mobile CFO App (PWA)**: `http://localhost:8000/mobile/` (`mobile/`)
  - Login (MFA), Pending Approvals, Invoice Details, Anomaly Signals, Approve / Reject, Digital Signature canvas + HMAC vault, Audit Trail Viewer, offline-safe Service Worker, push alerts.
- **Part 6 — Cloud Deployment Architecture**: `deploy/`
  - See [deploy/ARCHITECTURE.md](deploy/ARCHITECTURE.md) for the topology diagram, security controls, Nginx gateway, PostgreSQL HA schema, Kubernetes zero-trust `NetworkPolicy` manifests, Prometheus alerts, and Docker Compose stack.

### How to Run Locally

```bash
# Install API dependencies (if not already installed)
pip install -r requirements.txt

# Start Backend API + Web Dashboard + Mobile CFO App (auto-seeds 5 demo invoices)
uvicorn backend.server:app --reload --host 0.0.0.0 --port 8000
```

Demo MFA accounts are configured in local development seeding (`backend/db.py`). Do not use default demo passwords in production—override credentials and HMAC secrets via environment variables.

### How to Run Cloud Stack (Docker Compose)

```bash
docker compose -f deploy/docker-compose.yml up --build
# Gateway (UI + API + Mobile): http://localhost:8080/
# Mobile CFO App:              http://localhost:8080/mobile/
# Prometheus:                  http://localhost:9090/
# Grafana:                     http://localhost:3000/
```
