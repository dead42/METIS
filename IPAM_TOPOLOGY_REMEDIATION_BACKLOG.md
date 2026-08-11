# IPAM and Topology Remediation Backlog

Date: 2026-08-10
Scope: IPAM, discovery, and topology improvements for analyst-first workflow, with a strategic path from passive visibility to active profiling.

## Priority Legend
- P0: Immediate reliability, correctness, and analyst trust
- P1: High-value workflow acceleration and analysis depth
- P2: Scalability, polish, and strategic capabilities

## Backlog Summary

| ID | Priority | Workstream | Finding | Remediation | Owner | Effort | Dependencies |
|---|---|---|---|---|---|---|---|
| IPAM-01 | P0 | Discovery Time Windows | Discovery time range parsing and validation can diverge, risking incorrect analysis windows | Unify range parsing, validation, and response metadata for requested versus effective time window | Backend Lead | S (1-2d) | API contract update |
| IPAM-02 | P0 | API Error Semantics | IPAM list endpoint can return 500 instead of 401 on auth failures due to broad exception handling | Preserve HTTPException propagation for auth and validation errors | Backend Engineer | S (0.5-1d) | None |
| IPAM-03 | P0 | Data Security | Browser-side MAC vendor lookup leaks network metadata to third-party service | Move MAC vendor lookup server-side with cache and optional offline OUI database | Security Engineer + Backend Engineer | M (2-3d) | Config management |
| IPAM-04 | P0 | Dashboard Readability | Dashboard strings include malformed separator characters | Replace malformed glyphs with safe separators and add lint guard | Frontend Engineer | S (0.5-1d) | None |
| IPAM-05 | P0 | Evidence Integrity | Topology shows observed and inferred links without explicit confidence/provenance in analyst path | Add evidence type, confidence, and source list per edge and expose in UI and exports | Frontend + Backend Engineer | M (3-4d) | Topology payload extension |
| IPAM-06 | P1 | Operational RBAC | Discovery operations are admin-only and block analyst throughput | Introduce granular role permissions for scan/accept/dismiss/re-enrich/bulk actions | Backend Lead + Security Engineer | M (3-5d) | Role model updates |
| IPAM-07 | P1 | Pivot Continuity | Dashboard, location, subnet, and topology pivots can lose context | Persist and restore unified IPAM context in URL and shared state | Frontend Lead | M (3-4d) | URL/state schema |
| IPAM-08 | P1 | Path Analysis | Analysts lack route-level reasoning from internal hosts to external peers and crown-jewel assets | Add path-analysis mode with observed versus inferred hops and risk markers | Frontend + Backend Engineer | L (5-8d) | Graph/path API |
| IPAM-09 | P1 | Device Profiling | Discovery quality is uneven and hard to prioritize quickly | Add profiling completeness score, score rationale, and gap indicators | Frontend + Backend Engineer | M (3-5d) | Enrichment scoring contract |
| IPAM-10 | P2 | Light Mode and Accessibility | Topology panel style is heavily dark-biased, reducing consistency in light mode workflows | Tokenize topology theme values and pass WCAG contrast checks in both themes | Frontend Engineer + UX | M (2-4d) | Theme token map |
| IPAM-11 | P2 | Data Normalization | Network field allows malformed legacy data and weakens downstream reliability | Add normalization migration and strict write-path validation with reconciliation report | Backend Lead + DBA | L (5-8d) | Migration rollout plan |
| IPAM-12 | P2 | Analyst Workspace | Analysts cannot save and share reusable topology work contexts | Add saved topology workspaces with filters, selections, overlays, and time windows | Frontend + Backend Engineer | M (3-5d) | Workspace persistence API |

## Detailed Work Items

### IPAM-01: Time Window Consistency and Transparency
- Target files:
  - backend/ipam_discovery_service.py
  - backend/main.py
  - frontend/src/components/ipam/IPAMTopology.jsx
- API updates:
  - Ensure topology and discovery responses include:
    - requested_time_range
    - effective_time_range
    - normalized_gte
- Acceptance criteria:
  - Requests such as 30m, 24h, 7d, and custom windows produce expected effective windows.
  - Frontend displays effective window details in topology metadata panel.
  - No silent truncation without explicit response metadata.
- Test cases:
  - Submit scan request with 30m and verify effective_time_range is 30m.
  - Submit custom start/end and verify effective window matches exact request.
  - Invalid range formats return 400 with clear message.

### IPAM-02: Correct Auth Error Propagation for IPAM Endpoints
- Target files:
  - backend/main.py
- API updates:
  - None required.
- Acceptance criteria:
  - Invalid session returns 401 consistently for IPAM list endpoint.
  - Validation errors remain 4xx and are not converted to 500.
- Test cases:
  - Call /api/ipam with expired session and verify 401.
  - Call /api/ipam with malformed parameters and verify 400/422 behavior.

### IPAM-03: Server-side MAC Vendor Lookup
- Target files:
  - frontend/src/components/ipam/IPAMDetailPanel.jsx
  - backend/main.py
  - backend/helpers.py (or equivalent service utility)
- API updates:
  - Add endpoint: GET /api/ipam/mac-vendor?mac=AA:BB:CC:DD:EE:FF
  - Response shape:
    - mac
    - vendor
    - source
    - cached
    - timestamp
- Acceptance criteria:
  - Frontend no longer makes direct browser calls to external OUI services.
  - MAC vendor lookup supports cached and offline behavior.
  - Optional config flag controls external lookups.
- Test cases:
  - Lookup known MAC in connected mode and verify vendor response.
  - Disable external lookup and verify graceful fallback.
  - Confirm no direct third-party OUI calls from browser network panel.

### IPAM-04: Dashboard Encoding and Readability Cleanup
- Target files:
  - frontend/src/components/ipam/IPAMDashboard.jsx
- API updates:
  - None.
- Acceptance criteria:
  - All malformed separator glyphs removed.
  - Readability is consistent in both themes.
- Test cases:
  - Verify location summary lines render with valid separators only.
  - Snapshot UI before and after to ensure no layout regressions.

### IPAM-05: Edge Evidence Confidence and Provenance
- Target files:
  - backend/ipam_discovery_service.py
  - backend/main.py
  - frontend/src/components/ipam/IPAMTopology.jsx
- API updates:
  - Extend link payload with:
    - evidence_type: observed | inferred | aggregated
    - confidence: number from 0 to 1
    - evidence_sources: array of source identifiers
- Acceptance criteria:
  - Link detail panel displays evidence type and confidence.
  - Exports include evidence fields for offline review.
  - Analysts can filter by evidence type.
- Test cases:
  - Select observed edge and verify type and confidence display.
  - Select inferred edge and verify clear visual distinction.
  - Export JSON and confirm evidence attributes included.

### IPAM-06: Granular Discovery RBAC
- Target files:
  - backend/main.py
  - backend/models.py
  - frontend/src/components/ipam/IPAMDiscovery.jsx
- API updates:
  - Add operation-level permissions:
    - ipam_discovery_scan
    - ipam_discovery_accept
    - ipam_discovery_dismiss
    - ipam_discovery_reenrich
    - ipam_discovery_bulk
- Acceptance criteria:
  - Non-admin analysts can perform permitted actions.
  - Unauthorized actions return 403 with clear reason.
  - All actions continue to write audit events.
- Test cases:
  - Analyst role with accept-only permission can accept but cannot scan.
  - Admin role can execute all operations.
  - Audit logs include actor and action details.

### IPAM-07: Context Continuity Across IPAM Views
- Target files:
  - frontend/src/components/ipam/IPAM.jsx
  - frontend/src/components/ipam/IPAMDashboard.jsx
  - frontend/src/components/ipam/IPAMLocationView.jsx
  - frontend/src/components/ipam/IPAMSubnetView.jsx
  - frontend/src/components/ipam/IPAMTopology.jsx
- API updates:
  - None required.
- Acceptance criteria:
  - URL contains view state for location, subnet, filters, search, and time range.
  - Back and forward preserve user state without resets.
  - Pivots from dashboard to topology preserve scope.
- Test cases:
  - Navigate dashboard to subnet topology and verify preserved filters.
  - Reload page and verify same context restores.
  - Browser back returns prior scope and selection.

### IPAM-08: Analyst Path Analysis Mode
- Target files:
  - backend/ipam_discovery_service.py
  - backend/main.py
  - frontend/src/components/ipam/IPAMTopology.jsx
- API updates:
  - Add endpoint: POST /api/ipam/topology/path
  - Request:
    - src_ip
    - dst_ip
    - time_range
    - include_inferred
  - Response:
    - path_nodes
    - path_links
    - risk_markers
    - confidence
- Acceptance criteria:
  - Analyst can select source and destination and view path.
  - Hops are labeled observed versus inferred.
  - Risk markers identify choke points and weak controls.
- Test cases:
  - Internal to external path returns graphable result.
  - No-path scenario returns explicit no route response.
  - Mixed observed and inferred path displays correct edge legend.

### IPAM-09: Profiling Completeness Score
- Target files:
  - backend/ipam_discovery_service.py
  - frontend/src/components/ipam/IPAMDiscovery.jsx
  - frontend/src/components/ipam/IPAMTopology.jsx
- API updates:
  - Add to discovery/topology node payload:
    - profile_score
    - profile_gaps
    - score_factors
- Acceptance criteria:
  - Discovery and topology panels can sort and filter by score.
  - Analyst can inspect why score is low.
- Test cases:
  - Device missing identity and coverage shows lower score.
  - Device with strong telemetry and identity shows high score.
  - Score tooltips list factor breakdown.

### IPAM-10: Topology Theme and Accessibility Alignment
- Target files:
  - frontend/src/components/ipam/IPAMTopology.jsx
  - frontend/src/index.css
- API updates:
  - None.
- Acceptance criteria:
  - Topology controls and overlays use tokenized color variables.
  - Light mode and dark mode both meet contrast requirements.
- Test cases:
  - Verify accessibility contrast in both themes.
  - Verify visual semantics remain stable after tokenization.

### IPAM-11: Network Field Normalization and Validation Migration
- Target files:
  - backend/main.py
  - backend/database.py
  - backend/db_management.py
- API updates:
  - Add import and write validation response details for malformed values.
  - Optionally add migration report endpoint.
- Acceptance criteria:
  - New writes reject malformed network values clearly.
  - Legacy malformed rows are migrated or quarantined with report.
- Test cases:
  - Attempt malformed write and verify deterministic validation error.
  - Run migration and verify normalized values are query-safe.

### IPAM-12: Saved Topology Workspaces
- Target files:
  - frontend/src/components/ipam/IPAMTopology.jsx
  - backend/main.py
  - backend/database.py
- API updates:
  - Add:
    - GET and POST /api/ipam/topology/workspaces
    - GET, PUT, DELETE /api/ipam/topology/workspaces/{id}
- Acceptance criteria:
  - Analysts can save named workspace states.
  - Shared links restore equivalent context.
- Test cases:
  - Save workspace with filters and selected nodes.
  - Reload workspace and verify full state restoration.

## Delivery Plan

### Sprint A (P0 correctness and trust)
- IPAM-01
- IPAM-02
- IPAM-04

### Sprint B (P0 security and evidence)
- IPAM-03
- IPAM-05
- Begin IPAM-07 foundation

### Sprint C (P1 workflow)
- IPAM-06
- IPAM-07 completion
- IPAM-09

### Sprint D (advanced analysis and platform hardening)
- IPAM-08
- IPAM-10
- IPAM-11
- IPAM-12

## Docker-native Validation Checklist

Run from project root after each sprint increment.

1. Rebuild and recreate affected services:
- docker compose up -d --build --force-recreate

2. Verify container health:
- docker compose ps
- docker inspect --format "backend={{.State.Health.Status}}" investigation-backend
- docker inspect --format "frontend={{.State.Health.Status}}" investigation-frontend
- docker inspect --format "postgres={{.State.Health.Status}}" investigation-db

3. Verify backend and database readiness:
- docker compose exec backend curl -fsS http://localhost:8000/api/health
- docker compose exec postgres pg_isready -U postgres

4. Verify frontend health endpoint:
- http://localhost:3080/health returns 200

5. Verify topology payload contract in running container:
- confirm link evidence fields exist in /api/ipam/topology response
- confirm time window metadata fields exist in discovery and topology responses

## Definition of Done
- Analysts can pivot dashboard to topology to subnet context without losing scope.
- Topology edges clearly communicate confidence and evidence type.
- Discovery and topology windows are exact and transparent.
- Discovery workflows are permission-granular and auditable.
- No browser-side third-party MAC metadata leaks.
- Full stack passes Docker health and endpoint checks after each release increment.
