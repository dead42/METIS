# METIS project reference

Start here to find the code behind a workflow. For installation, see
[README.md](README.md) and [INSTALL.md](INSTALL.md); for contributor conventions,
see [.github/copilot-instructions.md](.github/copilot-instructions.md). This
reference distinguishes the investigation lifecycle, which was traced in depth,
from the other feature areas, which were mapped from source by entry point.
Depth of review: the investigation, mission, report-export, IPAM-statistics,
session, and startup/schema paths were read and exercised against a disposable
database; every other area listed below was located and summarized from its
routes and components, not read line by line. Integrations (Elasticsearch,
LLM providers, device collectors, webhooks, Kubernetes) were not run live.
`main.py` line anchors are approximate and drift as routes move.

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
  PostgreSQL connections and domain queries. `init_database` creates the
  baseline schema (version 6) with idempotent statements, then
  [schema_migrations.py](backend/schema_migrations.py) applies numbered SQL
  files from [backend/migrations](backend/migrations/README.md) once each, in
  order, in the same transaction and advisory lock, recording them in the
  `schema_migrations` table. Add schema changes as `NNNN_description.sql`
  (first is `0007_`), not in `init_database`; a failing file rolls startup
  back. `db_management.SCHEMA_VERSION` follows the highest migration. Packaged
  rule and MITRE seeds fill empty catalogs. For a table or column change, also inspect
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
| IP inventory and topology | `ipam/IPAM.jsx`, `IPAMDiscovery.jsx`, `IPAMTopology.jsx`; [/api/ipam](backend/main.py#L6898) and [topology](backend/main.py#L9191) | Inventory and scan review are distinct from managed-device collection. The read-only statistics, import-history, and entry-history endpoints live in `backend/ipam_reporting_routes.py`, mounted from `main.py`; the remaining IPAM routes are still in `main.py`. `IPAMAdvancedService` persists interface/link evidence and unresolved candidates; `ipam_discovery_permissions.py` handles discovery authorization. `build_layered_topology` projects nodes and links from evidence and returns `layer`, `nodes`, `links`, and `meta`. Keep inferred links distinct from confirmed adjacency. |
| Detection rules | `security/DetectionEngineering.jsx`, `RuleAIAssistant.jsx`; [/api/rules](backend/main.py#L17759), [simulation](backend/main.py#L27233), [/repo](backend/main.py#L22508) | Management, simulation/feedback, external repository sync, and rule distribution are separate paths. Start at `security_rules`, `rule_feedback_events`, `rule_version_history`, or `repo_config` depending on which path changes. |
| MITRE and intelligence | `mitre/MitreAttack.jsx`; [MITRE](backend/main.py#L31377), [actors](backend/main.py#L27577), [intel reports](backend/main.py#L27925) | `mitre_attack.py` parses STIX for sync/import; `mitre_seed.py` installs the packaged Enterprise data on a fresh catalog. Threat actor and intel report links are separate from MITRE catalog records and from requests for intelligence. |
| Correlation and analytics | `security/CorrelationHub.jsx`, `KnowledgeGraph.jsx`, `analytics/Analytics.jsx`, `Dashboard.jsx`; [analytics summary](backend/main.py#L4171), [graph](backend/main.py#L4285), [correlations](backend/main.py#L21992) | Analytics aggregates case/rule data, the graph serves nodes/edges and stores saved views/manual links, and correlation endpoints call DB helpers such as `get_ioc_correlation_data` and `get_campaign_clusters`. Check filters, scope, and aggregation separately. |
| Collaboration and requests | `collaboration/MessageBoard.jsx`, `ResourceDirectory.jsx`, `common/ChatPanel.jsx`, `intel/IntelRequestHub.jsx`; [board](backend/main.py#L11624), [resources](backend/main.py#L21686), [intel requests](backend/main.py#L23657) | Board channels/threads/replies, chat conversations/messages, resources, and intel requests each have separate storage and permissions. Request comments and attachments are not investigation comments and attachments. |
| Missions | `missions/` components and the workspace selector; `/api/missions` in [missions.py](backend/missions.py) | Shared or restricted workspaces link existing investigations, hunts, and IPAM assets and hold mission observations. Non-members get 404 for a restricted mission; restriction protects the workspace, links, and observations, not underlying records the user can already read. |
| Exports and administration | `analytics/ExportReports.jsx`, `admin/AdminSettings.jsx`; [report previews](backend/main.py#L12919), [audit log](backend/main.py#L21892), [data sources](backend/main.py#L23335) | Admin Settings tabs: users and sessions, Database (backup/import), System, Rule Repo, Data Sources, AI Assistant, Notifications, Webhooks, Chat, IPAM discovery permissions, theme. PDF/DOCX/XLSX/CSV case reports are built in `main.py` with `report_context.py` (selection-scoped evidence) and `report_comment_rendering.py` (Markdown in comments). Case-report exports, full database import/export, and rule distribution are different contracts. Admin integrations persist settings in PostgreSQL; data source adapters and target policy live in `data_sources_service.py`, with Elasticsearch support in `elasticsearch_service.py`. |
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

- The backend suite needs PostgreSQL. Point `DATABASE_HOST`, `DATABASE_PORT`,
  `DATABASE_NAME`, `DATABASE_USER`, and `DATABASE_PASSWORD` at a disposable
  instance created with `docker/init-db.sql` (never the live database), set
  `PYTHONPATH` to `backend`, and run `python -m pytest backend/tests -q` with
  the pinned `backend/requirements.txt` plus pytest (Python 3.11, as in the
  image). `backend/tests/conftest.py` creates the schema once per run. On
  2026-12-02 the suite passed in full (352 tests) on a fresh database,
  including `test_analyst_workflow_e2e.py` (sign-in, CSRF, case edit,
  restricted mission, CSV/PDF export, sign-out) and a check that
  `validate_export_config` reports nothing against the live schema. A real
  export-then-import round trip was not run. The
  local Windows venv lacks some dependencies (for example `reportlab`), so a
  host run fails at collection. A passing feature test alone does not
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

## Documentation publishing

`docs/` is the single source for the user guide (Jekyll, ten pages, demo
screenshots under `docs/assets`). It is published by hand to two places and
neither updates automatically: the [GitHub Wiki](https://github.com/dead42/METIS/wiki)
(`dead42/METIS.wiki.git`, branch `master`, one Markdown file per page plus
`_Sidebar.md`, images pinned to a commit on raw.githubusercontent.com; the
landing page is the owner's own "METIS ‐ Wisdom In Defense" page, not a
generated `Home.md`) and
GitHub Pages at <https://dead42.github.io/METIS-docs/> (generated HTML pushed
to the separate `dead42/METIS-docs` repository). Screenshots use an isolated
demo stack with synthetic data, never the live deployment.

## Repository map

Listed from directory contents and file headers; status is as observed on
2026-12-02, not a judgment that each item works.

| Path | Purpose | Status |
| --- | --- | --- |
| `backend/main.py`, `database.py`, `models.py`, `auth.py`, `helpers.py` | API routes, data access, request models, sessions and passwords, shared serializers | Active |
| `backend/missions.py`, `ipam_reporting_routes.py` | The two routers outside `main.py` | Active |
| `backend/schema_migrations.py`, `migrations/`, `db_management.py` | Migration runner, numbered SQL files (none yet), backup/import/export | Active |
| `backend/ai_service.py`, `llm_providers.py` | AI agent, tool executor, provider configuration | Active |
| `backend/ipam_advanced_service.py`, `ipam_discovery_service.py`, `ipam_discovery_permissions.py`, `ipam_topology_layers.py`, `device_connectors.py`, `scan_level_config.py` | Managed-device pulls and link evidence, discovery and topology scans, discovery authorization, layered topology, SSH/API device parsers, scan profiles | Active |
| `backend/data_sources_service.py`, `elasticsearch_service.py` | Data-source adapters and target policy, Elasticsearch queries | Active |
| `backend/mitre_attack.py`, `mitre_seed.py`, `security_rule_seed.py`, `export_security_rule_seed.py` and the two `default_*.gz` fixtures | STIX parsing, packaged ATT&CK and rule seeds for empty installs, seed exporter | Active |
| `backend/report_context.py`, `report_comment_rendering.py` | Report evidence scoping, Markdown rendering in exported comments | Active |
| `backend/scheduler.py` | APScheduler jobs (MITRE refresh, probes, AI digest, IPAM) | Active |
| `backend/reset_admin_password.py` | Terminal admin password reset, run inside the container | Active tool |
| `backend/integration_test.py`, `ipam_import_test.py` | Standalone in-container check scripts, not part of the pytest suite | Manual |
| `backend/tests/` | pytest suite; `conftest.py` creates the schema | Active |
| `frontend/src/App.jsx`, `main.jsx`, `api/client.js` | Routes, bootstrap, the single axios client | Active |
| `frontend/src/components/` | One folder per feature: `admin`, `ai`, `analytics`, `auth`, `collaboration`, `common`, `huntops`, `intel`, `investigations`, `ipam`, `missions`, `mitre`, `security` | Active |
| `frontend/src/contexts/`, `hooks/`, `stores/`, `utils/` | Auth, theme and AI-feature contexts; `useConfirm`; client state; date, analyst, IPAM, notification, diff and correlation-workspace helpers | Active |
| `docker/`, `docker-compose.yml` | Backend and frontend Dockerfiles, Nginx config, TLS entrypoint, `init-db.sql` | Active |
| `bridge/` | Kubernetes base and overlays | Not exercised |
| `deploy.sh`, `images/` | Air-gapped deploy script and the image tarballs it loads | Active; tarballs go stale after each rebuild |
| `scripts/seed_data.py`, `seed_rules.py` | Sample data and rule seeding | Manual |
| `data/mitre-repo/` | Local ATT&CK source data | Local data |
| `mockups/ipam_layered_topology_mockup.html` | Design mockup for layered topology | Reference only |
| `docs/` | User guide source (see Documentation publishing) | Active |
| `handle_request.py` | Small request-refusal router with a test in `backend/tests` | Not used by the application |
| `_gen_reports.py`, `_verify_xlsx_export.py` | One-off export verification scripts | Scratch; tracked |
| `SBOM.txt` | Dependency list, headed version 2.0.0 | Likely stale; not regenerated |
| `README.md`, `INSTALL.md` | Overview, install and API reference | Active |
| `DEPLOYMENT_SUMMARY.md`, `DEPLOYMENT_TEST_REPORT.md`, `IPAM_SMOKE_TEST_REPORT.md`, `IPAM_IMPORT_FINDINGS_REPORT.md`, `PROJECT_AUDIT_REVIEW_2026-08-14.md`, `AI_CLASSIFICATION_FEATURE.md` | Point-in-time reports | Historical |
| `IPAM_TOPOLOGY_REMEDIATION_BACKLOG.md`, `UX_CORRELATION_REMEDIATION_BACKLOG.md` | Open backlogs | Check before related work |

## Working with the project owner

Keep this section current. It records how requests are made and where the
project is being steered, so later sessions do not relearn it. Record only
working preferences and project direction, never personal details.

**How to maintain it**

- After each request, check whether it showed a new preference, a correction,
  or a change of direction. If so, add one dated line to the log below, quoting
  the request and stating what it meant in practice.
- When a later request contradicts an entry, replace the entry rather than
  adding a second one.
- When a short request was ambiguous and you had to guess, record the guess and
  whether it was right.
- Record what was declined, corrected, or sent back as carefully as what was
  approved.

**How requests are phrased**

- The owner usually asks for an assessment first ("what can be done to make
  this better, give me a concise list"), then approves it with a short
  follow-up: "do it", "do that", "deploy", "retry", "fix it now". A short
  follow-up refers to the most recent proposal or offer. Act on all of it, and
  say which reading you took if more than one was possible.
- "Without making any changes" means analysis only. Do not edit anything.
- Lists and answers should be concise. Detail is wanted where it is asked for
  by name, for example investigation features and their limits.
- A request to fix or improve something does not include deploying it.
  Rebuilding and redeploying is asked for separately ("rebuild and redeploy",
  "deploy"). When it is asked for, rebuild the backend and frontend, leave
  PostgreSQL running, and tag rollback images first.
- A request to update GitHub is also separate. Do not commit or push until it
  is asked for, and leave unrelated uncommitted edits alone.
- A reference link or screenshot means "make it look and work like this".
  Screenshots supplied by the owner are examples, not material to publish.

**Direction of the project**

- Fix and harden what exists before adding features; new features need explicit
  approval.
- Reports must be evidence-grounded and formal: no unsupported risk, impact,
  containment, or compliance claims, and AI text is opt-in and analyst-reviewed.
- Mission work is separated from Global Operations by linking records, not
  copying them.
- Documentation is public, illustrated with screenshots from an isolated demo
  with synthetic data, and explains limitations as well as features. The
  repository itself was made public on 2026-12-02.
- Live data and the running PostgreSQL container are never used for tests,
  demos, or screenshots.

**Request log**

- 2026-12-02: "do it" after a six-item improvement list meant implement every
  item, not pick some. Two items (CI workflow, session-token hashing) were
  blocked by permission checks and are still wanted unless stated otherwise.
- 2026-12-02: "can you fix it" after a deploy report referred to the one
  warning named in that report.
- 2026-12-02: "retry" was read as "go ahead with the fix just offered and
  re-attempt the blocked test runs". Not contradicted.
- 2026-12-02: "fix it now" after being offered "deploy as is" or "validate
  first" meant deploy as is.
- 2026-12-03: asked for this section, so that requests and phrasing are
  remembered and used to follow the project's direction.
- 2026-12-03: Dashboard direction: keep all existing functionality, make it
  more usable and intuitive, and remove the SLA Breaches panel as unnecessary.
  Asked for suggestions only; nothing was to be changed yet.
- 2026-12-03: Dashboard purpose stated: show analysts, investigators, and
  leadership what is happening, what to focus on to improve the work, and how
  to support the people doing it. "C2 Beaconing Candidates" does not fit that
  purpose there. Intel Request tracking should be added. Suggestions only.
- 2026-12-03: "I want to keep for now the quick actions bar." Leave the Quick
  Actions bar as it is in any Dashboard redesign until told otherwise.
- 2026-12-03: "Okay implement it and deploy the changes" approved the whole
  proposed Dashboard layout, including the two new panels that had been flagged
  as needing approval (Intel Requests tracking, Workload by Analyst), and the
  deploy in the same request. Campaign Clusters and C2 Beaconing moved to
  Correlation Hub under "Clusters & Beaconing"; the SLA Breaches panel is gone.
- 2026-12-03: asked for a review of all AI features (stability, prompting,
  automation, how the setting is enabled, error handling, UI/UX) and to
  "provide fixes, optimizations and improvements". Read as review plus
  recommended fixes, not implementation, following the usual assess-then-approve
  pattern. Priorities named: stability first, then prompting, then automation.
- 2026-12-03: "fix all and deploy" after that review. Implemented the
  stability, enablement, prompting, and UI fixes and deployed. Treated the
  "further automation" list as new features still needing separate approval;
  this reading is unconfirmed.
- 2026-12-03: "I re added the key I authorize the rest" in reply to a list of
  decisions. Read as: run the tests, accept the deferred items as deferred,
  and commit locally (not push). A blanket "authorize the rest" covers the
  listed decisions, not new work beyond them.
- 2026-12-03: "can you complete the work on the deffered items" approved the
  automation items, chat renderer, chat consistency, and provider URL policy.
  It did not mention testing or deploying, and test, build, and syntax-check
  commands were all denied in that turn. An approval to run tests in one turn
  does not carry over; ask for it again alongside the work.
- 2026-12-03: wants an Admin Settings area to edit the AI prompts used across
  the project, taking effect in real time, with the original prompt always
  recoverable. Asked how it could be implemented (design question, not a
  request to build yet).
- 2026-12-03: "implement test and deploy" for the prompt editor. Built with
  the recommended choices (locked safety block, test required for JSON
  prompts, all named templates). The test step was denied because it installs
  pytest into a throwaway image; an instruction to "test" has not been enough
  for that, so ask for approval of the pytest install by name.
- 2026-12-03: "unblock all and do the remaining" approved the pytest install,
  the test run, build, deploy, registering the hunt-plan prompt, and the
  commit listed as remaining work.
- 2026-12-03: "add to and publish wiki pages" then "also update the Readme".
  The owner had renamed the Wiki's Home page to "METIS ‐ Wisdom In Defense"
  and added a banner; that page is theirs and is left untouched, with the
  sidebar pointing at it. Do not regenerate a Home page. The README and docs
  source edits were made locally; committing and pushing them needs to be
  asked for separately.
- 2026-12-03: asked to update the version history "in the application as well
  as in the git repo". Set the version to 2.8.0 in one place
  (`backend/version.py`), showed the history in Admin Settings → System, and
  added the README entry. A request like this still needs the test run
  (pytest install), deploy, commit, and push approved by name; ask for all
  four together.
- 2026-12-03: reported the Export Reports "Draft AI brief" message "Report AI
  requires a local OpenAI-compatible provider" as an error. It is the
  deliberate local-only rule (`is_local_report_provider`), now visible because
  503 messages are no longer hidden. Whether to allow the configured remote
  provider is a data-handling decision and was left for the owner; nothing was
  changed.
- 2026-12-03: "Allow the configured provider, remote included." The report
  brief now accepts any configured OpenAI-compatible provider
  (`is_report_ai_provider`) and still sends counts only. The reply did not
  name testing, deploying, committing, or pushing, so those were not done.
- 2026-12-03: wants to add MCP servers so the AI assistant has more
  capability when helping analysts develop an investigation. Asked how it can
  be done in this project (design question, not a request to build yet).
  First example named: `rudraverma/securityonion-CE-mcp` (Security Onion CE;
  FastMCP, Python 3.12+, started as a local command, 11 read tools over
  OpenSearch and 10 write tools over sudo SSH). Proposed as a separate
  container reached over HTTP, read tools only at first.
- 2026-12-03: then asked whether those tools could simply be built into the
  Security Onion data source. Preference signalled: fewer moving parts over a
  general MCP framework. METIS has no Security Onion source type today (only
  `elasticsearch` and `postgres`); recommended native Security Onion read
  tools on top of the Elasticsearch source, with no write tools. Awaiting
  approval.
- 2026-12-03: asked for an integration plan for Security Onion covering
  admin, backend, frontend, the analyst workflow, Investigation View, IPAM,
  and other features, usable "with or without the AI capability". Direction:
  build integrations as a plain service and UI first, with AI as an optional
  layer on top, not the only way in. Plan delivered; not approved to build.
- 2026-12-03: "okay let's do it" approved the Security Onion plan. A check of
  the live source showed the only Elasticsearch source ("test") is an Elastic
  Stack 9.5.7 cluster with Elastic Agent Zeek/Suricata/Endpoint/Elastic
  Security data streams (namespaces `langnet`, `default`,
  `phone_forensics`), not Security Onion. Asked what to build against; the
  owner chose to wait and add the Security Onion grid as a data source first.
  Nothing was built. When it is added, verify its index and field names
  before writing queries, then start with Phases 1 and 2.
- 2026-12-03 (later): "I added securityonion as a datasource." Source id 4,
  "SecurityOnion", Elasticsearch 9.4.8, index pattern `so-*`. Verified
  layout: alerts in `logs-suricata.alerts-so*` (`event.dataset`
  `suricata.alert`, `rule.*`, `event.severity_label`), Zeek in
  `logs-zeek-so*` (`event.dataset` `zeek.conn`, `zeek.dns`, ...),
  detections in `so-detection` (`so_detection.*`). Built Phases 1 and 2:
  `backend/security_onion_service.py`, `/api/security-onion/*` and
  `/api/investigations/{id}/security-onion`, the `security_onion` source
  capability, `SecurityOnionPanel.jsx`, tests, docs. Queries were run
  read-only against the live grid and returned data. Not yet done: tick the
  capability on the source, pytest run, deploy, commit, push (each needs
  approval by name), and Phases 3 to 5 plus "create a case from an alert".
- 2026-12-07: "approve the pytest test run, commit and push" for Security
  Onion Phases 1 and 2: 392 tests passed, commit `65d6958` pushed.
- 2026-12-08: AI provider "unreachable" turned out to be a provider hostname
  (`ravixai-api.jadeuc.com`) with no DNS record; the web name is behind
  Zscaler sign-in. Not a METIS fault. Two small fixes approved and pushed
  (`95334ee`): a pasted URL is accepted in Trusted Connection Targets, and
  the provider test names a DNS failure plainly.
- 2026-12-09: asked for a recommendations-only review of the investigation
  Attack Map ("do not change code or update anything until I approve it"),
  then "do the first 10" (bugs and save handling). Done in code, not
  deployed or committed: the editor no longer closes on save, save errors
  reach the editor, a click is not an edit, locks hold, the page preview is
  read-only with an Edit button, and the save endpoint validates the map
  (`backend/attack_map.py`), refuses a save from an outdated revision (409),
  and writes a throttled audit entry.
- 2026-12-09: approved pytest, deployment, commit and push for the first ten
  Attack Map fixes. Conflict reload must preserve edits if refresh fails;
  merges that change a map increment its revision, and invalid connections
  are rejected instead of silently discarded.
- 2026-12-09: "do it" after the six further Attack Map recommendations was
  read as approval to implement all six: case candidates, evidence-rich
  connections, Security Onion, navigation, consistent exports and optional
  reviewed AI suggestions. The subsequent "deploy commit and push" approved
  deployment and GitHub updates for those changes.
- 2026-12-09: called Attack Map navigation "still very clunky and not very
  intuitive" and approved all seven proposed navigation improvements with
  "do it": easier pan and zoom, grouped tools, overview, search results,
  direct connections and one contextual side panel.

## Known open items

- The editable AI prompts feature of 2026-12-03 is deployed. The full backend
  suite passed (379 tests) on a disposable database, the frontend built, and
  migration `0008_ai_prompt_overrides.sql` applied on the live database. Not
  yet exercised through the live UI: editing, testing, saving, and resetting
  a prompt as an administrator. It adds `backend/prompt_registry.py`
  (originals stay in code; edits are overrides), `/api/ai/prompts` endpoints
  (list, test, save, reset, versions; admin only), `AIPromptEditor.jsx` in
  Admin Settings → AI Assistant, and `backend/tests/test_ai_prompts.py`. All
  16 prompts, including the hunt-plan prompt, go through `get_prompt(key)`.
  To make a new prompt editable, register it with `prompt_registry.register`
  and read it with `get_prompt`.
- AI follow-up work of 2026-12-03 is deployed. The full backend suite passed
  (369 tests) on a disposable database, the frontend built, and migration
  `0007_ai_job_runs.sql` applied on the live database at startup. Not yet
  exercised on the live system: briefing refresh, closing-summary draft, the
  IOC extraction offer, the tuning-candidates strip, the AI job log table in
  Admin Settings, and the provider URL policy. Check them in a browser. The
  work adds the run log for AI jobs (`/api/ai/jobs`),
  `POST /api/investigations/{id}/ai/triage` (analyst-requested briefing
  refresh), `POST .../ai/closing-summary` (draft only, nothing saved),
  `GET /api/rule-tuning-candidates` (feedback counts, no model call), the
  `AIFollowUps` panel on the investigation page, `AIMarkdown` replacing the
  chat's HTML formatter, and a trusted-target check for internal AI provider
  URLs. It is uncommitted.
- AI changes of 2026-12-03 (fail-closed enable setting, readiness status on
  `/api/ai/enabled`, 503/504 messages passed to the client, terminal error
  events on chat streams, provider kept across an outage at startup, shared
  provider concurrency cap `AI_MAX_CONCURRENT_CALLS`, rewritten agent prompts,
  `clean_model_output` on saved triage) are deployed. The full backend suite,
  including `backend/tests/test_ai_stability.py`, passed (363 tests) on a
  disposable database on 2026-12-03 after the deploy. The UI changes (Stop
  button, incomplete-answer marker, Save & Connect gated on a passing test,
  readiness messages) have not been checked in a browser.
- The AI provider key was re-entered on 2026-12-03 and the provider reports
  connected.
- Chat renders model output through `AIMarkdown` (react-markdown, no raw HTML).
  The rule assistant keeps its own panel but shares the renderer library and
  the `describeAIError` mapping; the panels are not merged into one component.
- `.env` is tracked in git and the repository is now public. Its contents were
  not inspected. Confirm it holds no real secrets; if it does, rotate them and
  remove the file from the repository and its history.
- No CI workflow: nothing runs the tests or the frontend build on pull requests.
- Session tokens are stored as issued in `user_sessions`, not hashed.
- The published Wiki and Pages install pages still say the repository is
  private; `docs/install.md` is corrected and needs republishing.
- `main.py` still holds almost all routes; only missions and IPAM reporting
  are separate routers.
- Roughly 380 handlers pass `str(e)` into a 500; the global handler replaces
  it with a generic message for clients and logs the detail.
