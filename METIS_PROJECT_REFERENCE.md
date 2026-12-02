# METIS project reference

Start here to find the code behind a workflow. For installation, see
[README.md](README.md) and [INSTALL.md](INSTALL.md); for contributor conventions,
see [.github/copilot-instructions.md](.github/copilot-instructions.md). This
reference distinguishes the investigation lifecycle, which was traced in depth,
from the other feature areas, which were mapped from source. It is not a
file-by-file audit or a claim that every integration works in a live deployment.

## Application structure

- **Browser:** [App.jsx](frontend/src/App.jsx#L425) owns routes, the React Query
  provider, and the admin navigation gate. [AuthContext](frontend/src/contexts/AuthContext.jsx)
  supplies session state; [client.js](frontend/src/api/client.js#L1) wraps the
  same-origin `/api` with axios, cookies, and the CSRF header. Start with the
  page component and its query keys when debugging stale UI data.
- **API:** [main.py](backend/main.py) owns FastAPI middleware and route handlers;
  [models.py](backend/models.py) defines request/response shapes.
  `require_auth_middleware` checks the session and the forced-password-change
  gate; `csrf_middleware` checks the cookie/header pair on protected writes.
  Endpoint-level checks still matter: `require_admin`, `require_hunt_member`,
  assignment checks, and resource-specific rules are not interchangeable. The
  frontend admin gate is not an API permission check.
- **Database:** [DatabaseHandler](backend/database.py#L178) manages pooled
  PostgreSQL connections and domain queries. `init_database` creates and adjusts
  schema on startup, with packaged rule and MITRE seeds for empty catalogs.
  `schema_migrations` records the expected version; it is not an ordered
  migration runner. For a table or column change, also inspect
  [db_management.py](backend/db_management.py) and its export/import schema and
  `validate_export_config` checks. `docker/init-db.sql` prepares extensions,
  notably `pg_trgm` for the backend's trigram indexes.

## Investigation lifecycle

1. **Sign in and list.** Login takes form data; a newly bootstrapped admin must
   change the password before using protected case APIs. [auth.py](backend/auth.py#L137)
   looks up sessions, and the API's logout removes them.
   [InvestigationList](frontend/src/components/investigations/InvestigationList.jsx)
   passes filters to `getInvestigations` in the API client; the API delegates to
   `DatabaseHandler.get_all_investigations`. The list endpoint supports both a
   legacy list and `{items, total, limit, offset}` for paginated calls.
2. **Create and attach evidence.** `/create` renders
   [InvestigationForm](frontend/src/components/investigations/InvestigationForm.jsx#L462),
   which assembles timestamps and parses IOCs. `POST /api/investigations`
   validates `InvestigationCreate` and calls `db.add_investigation`; it can extract
   MITRE techniques if none were supplied, broadcast creation, dispatch a webhook,
   and schedule AI triage if enabled. The form clears its draft and invalidates
   the list on success. File uploads and links back to a source hunt/hypothesis
   are separate requests after the case is saved, so their failure does not undo
   case creation.
3. **Edit or assign.** The edit form and
   [InvestigationView](frontend/src/components/investigations/InvestigationView.jsx#L294)
   use `PUT /api/investigations/{id}`. The handler checks the edit lock, normalizes
   IOCs, resolves the analyst label when needed, and calls
   [DatabaseHandler.update_investigation](backend/database.py#L4424). Reassignment
   to an analyst sets a pending assignment and writes an assignment record and
   timeline entry after the main update. The API sends a targeted notification
   to the assignee. Only that analyst can use `POST .../assignment-response` to
   accept or decline; the response updates assignment state, writes a timeline
   comment, and notifies the assigner if known.
4. **Capture evidence and history.** `POST .../comments` takes a `comment_type`;
   `POST .../attachments` is multipart. Attachments are stored in PostgreSQL,
   and list calls return metadata rather than file bytes. `Timeline.jsx` reads
   `GET .../timeline`, which assembles case events, comments, attachments, and
   status history. `StatusHistory.jsx` reads `GET .../status-history`.
5. **Close or delete.** A terminal status through the normal update handler
   sets `resolved_at` on entry from a nonterminal status and dispatches a status
   webhook. The case update and `investigation_status_history` insert share a
   transaction; generated timeline comments, assignment records, notifications,
   and webhooks are separate effects. Delete checks `locked_for_deletion` before
   calling the DB delete. Close, delete, bulk status, merge/clone, and AI changes
   have distinct entry points: do not assume they trigger the same side effects.

API anchors: [list and create](backend/main.py#L2000),
[update and assignment](backend/main.py#L2320), [delete](backend/main.py#L2535),
[bulk status](backend/main.py#L2831), [comments](backend/main.py#L3022),
[attachments](backend/main.py#L3183), [timeline and history](backend/main.py#L3722).
For attribution changes, inspect `updated_by` / `updated_by_id` separately from
`analyst` / `analyst_id`: generated update comments and status history currently
take attribution from different fields.

## Where to start for other feature changes

Paths under `components/` below are relative to `frontend/src`. API anchors
point to the first relevant route, not every route in the family.

| Workflow | UI and API entry points | Persistence and behavior to follow |
| --- | --- | --- |
| Hunt Ops | `huntops/HuntOps.jsx`, `HuntCreationWizard.jsx`, `HuntTemplateLibrary.jsx`; [/api/hunt-operations](backend/main.py#L28115) | `hunt_operations`, phases, hypotheses, evidence, and join tables back the workspace. Check `require_hunt_member`, `ensure_huntops_reference_template`, phase recomputation, and hypothesis-to-investigation links when changing a hunt flow. |
| IP inventory and topology | `ipam/IPAM.jsx`, `IPAMDiscovery.jsx`, `IPAMTopology.jsx`; [/api/ipam](backend/main.py#L6898) and [topology](backend/main.py#L9191) | Inventory and scan review are distinct from managed-device collection. `IPAMAdvancedService` persists interface/link evidence and unresolved candidates; `ipam_discovery_permissions.py` handles discovery authorization. `build_layered_topology` projects nodes and links from evidence and returns `layer`, `nodes`, `links`, and `meta`. Keep inferred links distinct from confirmed adjacency. |
| Detection rules | `security/DetectionEngineering.jsx`, `RuleAIAssistant.jsx`; [/api/rules](backend/main.py#L17759), [simulation](backend/main.py#L27233), [/repo](backend/main.py#L22508) | Management, simulation/feedback, external repository sync, and rule distribution are separate paths. Start at `security_rules`, `rule_feedback_events`, `rule_version_history`, or `repo_config` depending on which path changes. |
| MITRE and intelligence | `mitre/MitreAttack.jsx`; [MITRE](backend/main.py#L31377), [actors](backend/main.py#L27577), [intel reports](backend/main.py#L27925) | `mitre_attack.py` parses STIX for sync/import; `mitre_seed.py` installs the packaged Enterprise data on a fresh catalog. Threat actor and intel report links are separate from MITRE catalog records and from requests for intelligence. |
| Correlation and analytics | `security/CorrelationHub.jsx`, `KnowledgeGraph.jsx`, `analytics/Analytics.jsx`, `Dashboard.jsx`; [analytics summary](backend/main.py#L4171), [graph](backend/main.py#L4285), [correlations](backend/main.py#L21992) | Analytics aggregates case/rule data, the graph serves nodes/edges and stores saved views/manual links, and correlation endpoints call DB helpers such as `get_ioc_correlation_data` and `get_campaign_clusters`. Check filters, scope, and aggregation separately. |
| Collaboration and requests | `collaboration/MessageBoard.jsx`, `ResourceDirectory.jsx`, `common/ChatPanel.jsx`, `intel/IntelRequestHub.jsx`; [board](backend/main.py#L11624), [resources](backend/main.py#L21686), [intel requests](backend/main.py#L23657) | Board channels/threads/replies, chat conversations/messages, resources, and intel requests each have separate storage and permissions. Request comments and attachments are not investigation comments and attachments. |
| Exports and administration | `analytics/ExportReports.jsx`, `admin/AdminSettings.jsx`; [report previews](backend/main.py#L12919), [audit log](backend/main.py#L21892), [data sources](backend/main.py#L23335) | Case-report exports, full database import/export, and rule distribution are different contracts. Admin integrations persist settings in PostgreSQL; data source adapters and target policy live in `data_sources_service.py`, with Elasticsearch support in `elasticsearch_service.py`. |
| AI assistance | `ai/AIChat.jsx`, `analytics/GlobalAIChat.jsx`, `ai/IntelligencePanel.jsx`; [global chat](backend/main.py#L24566), [case streaming](backend/main.py#L25432) | Route-level feature/provider checks precede model use. `llm_providers.py` handles provider config; `ai_service.py` implements the agent and tool executor. Write tool names are centralized in `ToolExecutor.WRITE_TOOLS`; confirmation is signed for the user, case, tool, and arguments. Read and write modes are not interchangeable. |

## Startup, notifications, and deployment

- [FastAPI lifespan](backend/main.py#L240) initializes schema, ensures the
  reference hunt template, checks export/schema compatibility, restores data
  source and AI provider configuration, and starts session cleanup and the
  [scheduler](backend/scheduler.py#L197). The scheduler registers MITRE refresh,
  data-source probes, AI digest checks, and IPAM jobs. Shutdown stops the scheduler
  and drains notification clients before closing DB connections.
- [Notification helpers](backend/main.py#L12489) persist inbox records and send
  events to connected clients through process-local queues.
  [NotificationToast](frontend/src/components/common/NotificationToast.jsx#L260)
  subscribes to `/api/notifications/stream` with `EventSource`. A durable inbox
  entry and an event delivered live are different verification targets. Webhook
  dispatch is separate.
- [Compose](docker-compose.yml) runs Postgres 15.8, FastAPI on an internal port,
  and Nginx serving the built React app and proxying API/SSE requests. The usual
  host endpoint is HTTPS on port 3000. Source is copied into images; rebuilding
  without recreating a service does not update the running container.
  [Kubernetes](bridge/base/kustomization.yaml) declares the same service roles
  with Kubernetes secrets, PVCs, and network policy; the
  [desktop overlay](bridge/overlays/desktop/kustomization.yaml) changes resources
  including frontend exposure. Compose defaults are not evidence of a cluster's
  live settings.

## Verification notes

- To run the backend suite from the Windows repo root:
  `$env:PYTHONPATH = (Resolve-Path .\backend).Path; & .\.venv\Scripts\python.exe -m pytest -q backend\tests`.
  Some tests import backend modules by top-level name. The review run reported
  **306 passed, 2 skipped, 14 failed**; failures were in scheduled AI digest,
  credential vault, and DHCP ingest tests. A passing feature test alone does not
  verify the deployed integration.
- The frontend production build passed in a scratch copy after a dependency
  restore. On the review's Windows npm version, `npm ci` rejected missing
  platform-specific optional dependencies in the lockfile. `npm install` in
  scratch let Vite build without changing the repo lockfile. The production
  Dockerfile has its own pinned Node image and still uses `npm ci`.
- For an isolated API smoke test, initialize a new PostgreSQL instance with
  `docker/init-db.sql`, use a separate internal Docker network and synthetic
  accounts, and run `httpx` inside the API container. For internal HTTP, pass the
  cookies issued by login explicitly and echo the CSRF cookie in `X-CSRF-Token`.
  Do not point the smoke test at an existing app or database. A blank standalone
  Postgres without that init script failed during index creation.
- The isolated API smoke passed on current working-tree backend source: forced
  password change, analyst registration and admin approval, unauthenticated and
  invalid-CSRF rejections, case creation and readback, reassignment and
  assignee-only acceptance, comment and attachment persistence, edit lock,
  closure (`resolved_at`, status history, and timeline), persisted assignment
  notification, delete lock, deletion, and logout. The test did not use the
  running METIS deployment or its data.
- Browser interactions, live SSE delivery, outbound webhooks, provider/collector
  integrations, and Kubernetes runtime behavior were not exercised in this pass.
