# METIS (Investigation System v2) — Copilot Instructions

## Project shape
- For source entry points, the investigation lifecycle trace, and verification notes, see [METIS_PROJECT_REFERENCE.md](../METIS_PROJECT_REFERENCE.md).
- Before acting on a request, read "Working with the project owner" in that file. After each request, update its request log when the request shows a new preference, correction, or change of direction.
- Project name is **METIS** (repo/workspace: `investigation_system_v2`). Security investigation platform with IPAM, topology, MITRE ATT&CK, AI assistance, and collaboration features.
- Python **FastAPI** backend (`backend/`), React 18.3.1 + Vite 6.0 + TailwindCSS 3.4 frontend (`frontend/`) served over HTTPS at `localhost:3000`.
- Postgres 15.8. Deployed via Docker Compose (`docker-compose.yml`); source is **baked into images** (COPY, not bind-mounted).
- Key backend files are large: `main.py` (~17k lines, 100+ endpoints), `database.py` (~11k lines, 30+ tables, connection pooling). Use `grep_search` for an overview before reading.
- Deploy tooling: `deploy.sh` (bash, run via `wsl`), Kubernetes manifests under `bridge/`, Docker files under `docker/`.

## Delegation and coordination
- The main Copilot session owns the request, integration, and final verification. Handle small changes, simple lookups, and a single continuous trace directly.
- When a substantial, bounded FastAPI or PostgreSQL implementation can be assigned independently, delegate it to [`metis-backend-data`](agents/metis-backend-data.agent.md). For an independent Docker, image freshness, or runtime reproduction task, use [`metis-container-debugger`](agents/metis-container-debugger.agent.md). If a specialist is unavailable, handle the work directly.
- For nontrivial changes to permissions, persistence, or UI/API contracts, use the built-in read-only code reviewer for an independent diff check when available. Delegate only independent work in parallel, and never assign overlapping edits to multiple writers.
- Give each specialist the expected outcome, files or subsystem in scope, validation target, and what it must not touch. Integrate and verify the result in the main session. Delegation does not authorize changes to running services or real data; use an isolated stack for mutating checks, and leave any authorized deployment to the main session.

## Features & intent (what each area is for)
Navigation lives in `App.jsx` (React Router 7). Each feature area, its route, primary components, and the goal it serves:

- **Dashboard** (`/`, `analytics/Dashboard.jsx`) — landing overview: metric cards (open/critical investigations, coverage), quick actions, and AI entry points (Executive Summary, global AI Chat, Campaign Clusters, Beaconing panels). *Intent: give an analyst an at-a-glance operational picture and one-click access to cross-cutting AI insight without opening a specific case.*
- **Investigations** (`/investigations`, `investigations/`) — the core case-management record: create/edit/view cases with IOCs, findings, actions taken, recommendations, attachments (stored as BYTEA), status history, timeline, and MITRE technique mapping. *Intent: the single source of truth for a security incident — capture, enrich, and track it from detection through resolution.*
- **Hunt Ops** (`/hunt-ops`, `huntops/`) — structured threat-hunting workspace: hunts broken into phases with hypotheses, evidence, data sources, and reusable `HuntTemplateLibrary`. AI can auto-generate hypotheses, suggest data sources, and recommend detection rules. *Intent: turn ad-hoc hunting into a repeatable, hypothesis-driven, evidence-backed methodology.*
- **IPAM** (`/ipam`, `ipam/`) — IP Address Management inventory (`ipam_entries`) with locations, subnets, VLANs, device types, endpoint-security flags, Excel import/export, subnet calculator, active-scan discovery, and the **Topology** 3D visualization. *Intent: maintain an authoritative asset inventory and network map so investigations and hunts have accurate context on what a given IP/host actually is.*
- **Resources** (`/resources`, `collaboration/ResourceDirectory.jsx`) — shared directory of tools, links, and reference material. *Intent: centralize the team's reference knowledge so analysts don't rediscover the same resources.*
- **Message Board** (`/message-board`, `collaboration/MessageBoard.jsx`) — channels/threads real-time discussion with SSE notifications. *Intent: real-time collaboration and knowledge-sharing that keeps the team informed with relevant, timely information that may assist an active investigation.*
- **Intel Requests** (`/intel-requests`, `intel/`) — RFI (request-for-information) workflow: submit, track, and fulfill intelligence requests between analysts/teams. *Intent: formalize how analysts ask for and receive intel, so requests are tracked to closure rather than lost in chat.*
- **Analytics** (`/analytics`, `analytics/`) — dashboards and drill-down tabs (Overview, Investigations, Detection, IPAM, KillChain, Correlations) plus export. *Intent: surface trends, coverage gaps, and campaign-level patterns across all cases for reporting and prioritization.*
- **Knowledge Graph** (`/knowledge-graph`, `security/KnowledgeGraph.jsx`) — graph of relationships between investigations, IOCs, threat actors, TTPs, and assets. *Intent: reveal non-obvious connections (shared IOCs/infrastructure/actors) that link seemingly separate incidents into campaigns.*
- **MITRE ATT&CK** (`/mitre`, `mitre/MitreAttack.jsx`) — ATT&CK matrix, coverage view, threat actors, intel reports; AI can suggest detection rules for uncovered techniques. *Intent: map detections and investigations to a common adversary framework and expose where coverage is missing.*
- **Detection Engineering** (`/rules`, `security/DetectionEngineering.jsx` + `RuleAIAssistant.jsx`) — detection-rule repository (Sigma/Suricata/YARA/Elastic/Splunk) with AI explain/generate/validate/auto-MITRE, rule simulation (deterministic + AI), false-positive tracking (`rule_feedback_events`), AI tuning from feedback, bulk audit, and version diff. *Intent: author, test, tune, and quality-audit detections with a measurable, feedback-driven false-positive rate.*
- **Correlation Hub** (`/correlations`, `security/CorrelationHub.jsx`) — cross-investigation correlation and campaign clustering (union-find by shared IOCs/tags/systems within a 90-day window). *Intent: automatically group related activity into campaigns so analysts see the bigger picture.*
- **Export Reports** (`/export`, `analytics/ExportReports.jsx`) — report generation/export (PDF via jsPDF, Excel). *Intent: produce shareable, leadership-ready artifacts from platform data.*
- **Admin Settings** (`/admin`, admin-only, `admin/`) — user management, sessions, audit log, AI/chat settings, data sources, Elasticsearch, rule repositories, IPAM discovery permissions, webhooks, theme, system info. *Intent: platform administration, access control, and integration configuration.*
- **AI assistant (cross-cutting)** (`ai/`, `ai_service.py`) — a tool-calling ReAct agent (28 tools, 6-iteration loop, streaming SSE) available globally and per-investigation, plus briefing, field-draft, IOC extraction, image analysis, and executive summaries. Write tools (`add_comment`, `update_investigation_status`, `add_tag`, `create_investigation`) require an HMAC-signed confirmation gate and are gated to active accounts; per-user rate limit is 20 req / 300s. *Intent: automate data gathering and drafting across the platform so analysts get relevant, real-time information to inform their investigation — never taking write actions without explicit confirmation.*

## Database
- Database name is **`investigations`** (not `postgres`).
- psql access:
  ```
  docker exec investigation-db psql -U postgres -d investigations -c "SELECT ..."
  ```
- Inside the backend container: `from database import DatabaseHandler; db = DatabaseHandler()`.
- Service construction mirrors `main.py`: `db = DatabaseHandler()`, then `ipam_advanced_service = IPAMAdvancedService(db)`.

## Rebuild / deploy workflow (source is baked in)
Any backend code change requires a rebuild + recreate:
```
docker-compose build backend
docker-compose up -d --force-recreate backend
```
- Success markers: `naming to ... done` (build) and `Container investigation-backend Started` (up).
- A build/up command may report **exit code 1 even on success** — this is a PowerShell/stderr quirk. Rely on the success markers, not the exit code.

## Windows PowerShell environment
- No `grep`/`tail`. Use `Select-String` and `Select-Object -Last N`.
- `curl` aliases to `Invoke-WebRequest`; use `curl.exe` for Unix-style flags (`-sS`, `-o`, `-w`).
- Activate the venv with `& .\.venv\Scripts\Activate.ps1` (the bare `python` on PATH is the Windows Store build and lacks project deps like `pytest`).
- `pytest` is **not** installed in the backend container — run tests from the local venv (or `python -m unittest backend/tests/...` from the host).
- `deploy.sh` is bash; validate/run it via `wsl` (e.g. `wsl bash -n deploy.sh`).

## Verification
- The frontend (HTTPS `localhost:3000`) is **not navigable by automated browser tools** — verify changes via the DB or by exercising backend services/endpoints directly.
- To exercise a device pull without HTTPS auth, invoke the service inside the container, e.g.:
  ```
  docker exec investigation-backend python -c "from database import DatabaseHandler; from ipam_advanced_service import IPAMAdvancedService; db=DatabaseHandler(); IPAMAdvancedService(db).pull_managed_device(1, captured_by='verify')"
  ```
- The `backend` service has **no host port published** (commented out in `docker-compose.yml`) — reach it only via `docker exec investigation-backend ...` or `docker cp` a script in.
- `/api/auth/login` takes **Form fields** (`email`, `password` via `Form(...)`), NOT JSON — sending JSON returns `422`.
- Session/CSRF cookies are `Secure`; clients (and browsers) withhold them over plain `http://`. When scripting login, read `client.cookies.get(...)` right after login and pass them explicitly (`cookies={}` + `X-CSRF-Token` header) on the next request.
- `login_rate_limiter` = 5/min per IP (failed/422 attempts count too); space out retries or you'll hit 429.
- The backend image ships `httpx` (NOT `requests`). Reliable E2E pattern: write an `httpx` script, `docker cp` it in, `docker exec ... python3 /path/script.py`, then delete it.

## Auth & API conventions
- Session/CSRF: double-submit cookies with `SameSite=Lax`, `Secure` flag set; bcrypt rounds = 12. `/api/auth/logout` is NOT CSRF-exempt and clears both `session_token` and `csrf_token` cookies.
- `require_auth_middleware` 403s with `code: password_change_required` when `session.must_change_password`; allowlist `PASSWORD_CHANGE_ALLOWED_PATHS` = `/api/auth/change-password`, `/api/auth/logout`, `/api/auth/me`.
- Rate limiters (per-IP): login 5/min (sliding 60s, counts failures/422s), register 3/min.
- Admin email constant: `SYSTEM_ADMIN_EMAIL = (os.getenv('ADMIN_EMAIL') or 'admin@metis.local').strip().lower()` — defined in `main.py` and `database.py`; keep it aligned with `db_management.py`.
- Datetimes in `auth.py` are UTC-aware (`datetime.now(timezone.utc)`, `_utcnow()`/`_as_utc()` helpers); naive DB datetimes are interpreted as UTC.
- `user_sessions` has `ip_address` + `user_agent_hash` (sha256 first 32 hex). `Session.delete_user_sessions(analyst_id, except_token)` backs `POST /api/auth/logout-all-devices`.
- SQL injection guard: `data_sources_service._safe_ident()` validates identifiers BEFORE f-string interpolation; values use `%s` params. `decrypt_token()` returns `None` (not plaintext) on failure.

## IPAM & topology conventions
- **Tables**: `ipam_entries` (devices), `ipam_physical_links` (edges), `ipam_device_interfaces_enriched` (interfaces), `ipam_credentials` + `ipam_entry_credentials` (join), `ipam_managed_devices`, `ipam_scan_results`, `ipam_device_candidates`.
- `upsert_physical_link(src_ipam_entry_id, src_interface, dst_ipam_entry_id, dst_interface, evidence_type, confidence=0.5, active=True, metadata=None)` — ON CONFLICT on `(src, src_iface, dst, dst_iface, evidence_type)`.
- **Evidence types & confidence**: `lldp`/`cdp` (0.95), `config` (0.95), `arp` (0.75), `routing` (0.70), `fdb_inferred` (0.60–0.70), `traffic` (0.40).
- The L2 builder (`ipam_topology_layers.py`) recognizes L2 evidence types via `L2_INFERRED_EVIDENCE_TYPES = {"arp","arp_inferred","fdb","fdb_inferred","l2_inferred"}` plus `lldp`/`cdp`/`config`. L2 links are tagged `evidence_type="l2_physical_adjacency"`, `inferred: True`, confidence capped at 0.8, `evidence_status="inferred"`.
- `build_layered_topology(...)` response keys are `["layer","nodes","links","meta"]` (NOT `"metadata"`).
- **FDB-derived L2 links** (`_persist_fdb_links` in `ipam_advanced_service.py`): stored with `evidence_type='fdb_inferred'`, `confidence=0.7`, honestly labeled **inferred** (FDB = presence-on-port, not confirmed point-to-point). Populated from both SSH `mac_table` parse and SNMP Bridge-MIB FDB walk (`DOT1D_TP_FDB_PORT = 1.3.6.1.2.1.17.4.3.1.2`).
- **Neighbor resolution** (`_persist_neighbor_link` + `_build_entry_resolver`): resolver has `by_name` (system_name lowercased + FQDN first part), `by_ip` (network field, plain IP only), `by_mac` (UPPERCASE). Resolution order: IP → hostname → MAC/chassis. `device_connectors._normalize_mac()` yields `AA:BB:CC:DD:EE:FF` matching `by_mac`.
- **CDP caveat**: CDP `device_id` is often a serial number (e.g. `SN3000-K30-1`), not a hostname; matching it by name alone can silently cross-link the wrong device. Prefer IP-verified matches for CDP; unresolved neighbors → `ipam_device_candidates` (confidence 0.7, `source="topology_neighbor"`), never fabricated confirmed links.
- Confidence ≥ 0.75 → scan result `auto_applied`; < 0.75 → `pending_review`. Identity priority: SNMP > DNS > TLS > NetBIOS > HTTP > mDNS/SSDP > banner > port heuristic.

## Known issues / audit backlog (do not regress)
Tracked in memory (`/memories/repo/BUG_FINDINGS.md`, `SECURITY_AUDIT_FINDINGS.md`, `PROD_READINESS_AUDIT_2026-04.md`); highlights:
- **Security**: session tokens stored plaintext; `encrypt_token()` plaintext fallback on failure (B1); login-lockout / `_kg_cache` / `notification_clients` race conditions (B2/B11/B12); weak PBKDF2 (100k) for Fernet key derivation (B4); no CSRF token validation (B5); missing security headers (CSP/HSTS/X-Frame-Options); SSRF in webhooks.
- **Correctness**: N+1 queries in `/api/analytics/summary` and `/api/knowledge-graph` (B13/B14); IOC double-encoding on update (B15); IPAM import reads whole file before size check (B6); no schema migration system (CREATE TABLE IF NOT EXISTS only).
- **Repo `.md` reports** with more detail: `IPAM_TOPOLOGY_REMEDIATION_BACKLOG.md`, `UX_CORRELATION_REMEDIATION_BACKLOG.md`, `IPAM_SMOKE_TEST_REPORT.md`, `IPAM_IMPORT_FINDINGS_REPORT.md`, `PROJECT_AUDIT_REVIEW_2026-08-14.md`, `DEPLOYMENT_TEST_REPORT.md`.

## Working principles for this repo
- Fix bugs and make components production-ready; **do not add new features** unless explicitly approved.
- Never fabricate topology edges — skip unresolved data (store as candidates) rather than guess.
- After any code change, verify: `ast.parse`/syntax OK, then rebuild + recreate the affected container, then exercise via `docker exec` (DB or service), since the frontend can't be driven by browser tools.
- Consult `/memories/repo/` and `/memories/session/` for prior findings before re-investigating; record new durable findings there.
