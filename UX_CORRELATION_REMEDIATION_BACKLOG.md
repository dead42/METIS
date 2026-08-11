# METIS UX Correlation Remediation Backlog

Date: 2026-08-10
Scope: Analyst workflow improvements for correlation, pivoting, and cross-entity investigation speed.

## Priority Legend
- P0: Immediate high impact for analyst throughput and decision quality
- P1: Important workflow optimization
- P2: Quality and consistency improvements

## Backlog Items

| ID | Priority | Workstream | Finding | Remediation | Owner | Effort | Dependencies |
|---|---|---|---|---|---|---|---|
| UX-01 | P0 | Cross-Module State | Correlation context is lost when moving between pages | Implement persistent Correlation Workspace rail that stores pinned entities (IOC, IPAM asset, investigation, rule, actor, hunt, intel report) across modules | Frontend Lead | L (5-8d) | App shell integration, shared store contract |
| UX-02 | P0 | Navigation | Pivots from search/results sometimes land on broad pages instead of focused context | Enforce deep-link routing per entity type with context preservation (source entity, token, filter) | Frontend Engineer | M (2-4d) | UX-01 data model optional |
| UX-03 | P0 | Decision Support | No unified correlation confidence ranking | Add Correlation Score model in UI and display evidence stack (recency, cross-source count, severity weighting, source confidence) consistently | Frontend + Backend Engineer | L (5-8d) | API score payload extension |
| UX-04 | P1 | Filter Synchronization | Correlation Hub and Knowledge Graph filters are not synchronized | Add two-way synchronized filter state using URL + shared store; include open-in-graph/open-in-hub actions preserving active filters | Frontend Engineer | M (3-5d) | UX-01 shared store |
| UX-05 | P1 | Investigation Command Center | Investigation view lacks top-level correlation action strip | Add correlation strip with actionable metrics: related investigations, shared IOC clusters, risky assets, coverage gaps, hunt overlap | Frontend Engineer | M (3-5d) | API aggregate endpoints or composition |
| UX-06 | P1 | Visual Semantics | Severity/source/confidence semantics are inconsistent between pages | Standardize badge and color semantics via shared primitives and token mapping | Frontend + UX Designer | M (2-4d) | Design token audit |
| UX-07 | P1 | Analyst Acceleration | Correlated sets cannot be acted on in bulk | Add bulk actions from correlated result sets (create hunt, link rules, add to attack map, add to watchlist/pin set) | Frontend + Backend Engineer | L (5-8d) | UX-01, authorization checks |
| UX-08 | P2 | High-Volume Readability | Dense result tables are harder to scan under pressure | Add density toggle, sticky headers, pinned key columns, and top-signal row emphasis | Frontend Engineer | M (2-4d) | None |
| UX-09 | P2 | Global Search Confidence | Search result quality signals are weak | Add result confidence chips, recency chips, and source provenance indicators in global search results | Frontend Engineer | S (1-2d) | UX-06 badge system |
| UX-10 | P2 | Workflow Continuity | Weak return-path context after pivots | Add breadcrumb context chips (for example, from IOC X via investigation Y) and one-click back-to-workspace actions | Frontend Engineer | S (1-2d) | UX-01 |

## Implementation Detail by Item

### UX-01: Persistent Correlation Workspace Rail (P0)
- Target files:
  - frontend/src/App.jsx
  - frontend/src/stores/appStore.js
  - frontend/src/components/common (new component recommended: CorrelationWorkspaceRail.jsx)
  - frontend/src/components/investigations/InvestigationView.jsx
  - frontend/src/components/security/CorrelationHub.jsx
  - frontend/src/components/security/KnowledgeGraph.jsx
  - frontend/src/components/huntops/HuntOps.jsx
- Acceptance criteria:
  - Pinned entities persist while navigating across modules
  - Analyst can pin/unpin from any correlation result row or graph node
  - Workspace can be collapsed/expanded and filtered by entity type
  - Workspace survives refresh via local persistence
- Test cases:
  - Pin IOC in investigation view, navigate to graph, verify IOC appears and is actionable
  - Pin 5 mixed entities, refresh browser, verify all retained and deduplicated
  - Remove pinned entity from one module and verify sync in all open modules

### UX-02: Deep-Link Routing and Context Preservation (P0)
- Target files:
  - frontend/src/components/common/GlobalSearch.jsx
  - frontend/src/components/security/CorrelationHub.jsx
  - frontend/src/components/security/KnowledgeGraph.jsx
- Acceptance criteria:
  - Each entity type resolves to a specific, focused target route
  - Query parameters preserve source token/context
  - Back navigation returns user to prior context without losing filter state
- Test cases:
  - Search for IOC and click related rule result, verify destination opens the exact rule context
  - Pivot from graph node to investigation and confirm context chip states source and token
  - Browser back returns to prior tab/filter with no reset

### UX-03: Unified Correlation Score and Evidence Stack (P0)
- Target files:
  - frontend/src/components/investigations/ContextualSuggestions.jsx
  - frontend/src/components/security/CorrelationHub.jsx
  - frontend/src/components/security/KnowledgeGraph.jsx
  - backend/main.py (if score payload needs backend support)
- Acceptance criteria:
  - Correlation score appears in all major correlation result cards/rows
  - Evidence stack explains score contributors consistently
  - Analysts can sort by score and apply threshold filters
- Test cases:
  - Results sorted by score produce deterministic ordering for same data set
  - Lower-confidence source-only match ranks below multi-source corroborated match
  - Score tooltip explains all contributing factors for 10 random items

### UX-04: Hub-Graph Filter Sync (P1)
- Target files:
  - frontend/src/components/security/CorrelationHub.jsx
  - frontend/src/components/security/KnowledgeGraph.jsx
- Acceptance criteria:
  - Open in graph carries filters and selected entities
  - Return to hub restores previous state
  - URL query reflects filter state for shareable links
- Test cases:
  - Apply 4 filters in hub, open graph, verify exact state transfer
  - Modify graph filters, return to hub, verify synchronized delta
  - Copy URL and open new tab, verify same state loads

### UX-05: Investigation Correlation Strip (P1)
- Target files:
  - frontend/src/components/investigations/InvestigationView.jsx
  - frontend/src/api/client.js
  - backend/main.py (optional aggregate endpoint)
- Acceptance criteria:
  - Strip displays five actionable correlation metrics
  - Each metric click leads to a scoped view with relevant pre-filtered data
  - Strip renders in under 300ms after investigation payload load (excluding network)
- Test cases:
  - For seeded investigation with known links, counts match backend values
  - Clicking each metric opens destination with correct filter context
  - Strip handles zero-value states gracefully with clear empty-state actions

### UX-06: Semantic Visual Standardization (P1)
- Target files:
  - frontend/src/index.css
  - frontend/src/components/common/statusColors.js
  - impacted modules across analytics/security/investigations
- Acceptance criteria:
  - Severity, confidence, source, and workflow states have non-overlapping visual semantics
  - Same severity renders identically in dashboard, correlation, and investigation modules
  - Accessibility contrast meets AA for badges and labels
- Test cases:
  - Snapshot compare badge classes across 8 modules for identical severity values
  - Run manual contrast validation for dark and light themes
  - Verify no module uses legacy one-off badge colors for standardized states

### UX-07: Bulk Action Toolkit (P1)
- Target files:
  - frontend/src/components/security/CorrelationHub.jsx
  - frontend/src/components/investigations/AttackMapEditor.jsx
  - frontend/src/components/huntops/HuntOps.jsx
  - backend/main.py (bulk link/create endpoints if needed)
- Acceptance criteria:
  - Multi-select correlations supports create hunt, link rules, add to attack map
  - Bulk actions have permission-aware behavior and clear partial-failure reporting
  - Undo or confirmation flow prevents destructive mistakes
- Test cases:
  - Select 20 entities and create hunt; verify all linked objects persisted
  - Non-admin user sees only permitted bulk actions
  - Partial backend failure surfaces per-item error details without losing successful actions

### UX-08: Scanability Improvements (P2)
- Target files:
  - frontend/src/components/security/CorrelationHub.jsx
  - frontend/src/components/common/ResponsiveTable.jsx
- Acceptance criteria:
  - Analyst can toggle compact density mode
  - Key columns remain visible during horizontal scroll
  - High-signal rows have visual emphasis without harming readability
- Test cases:
  - Density toggle updates row heights and spacing consistently across result tables
  - Horizontal scroll retains sticky key column visibility
  - Top 10 high-score rows remain visually distinct in both themes

### UX-09: Search Confidence and Provenance (P2)
- Target files:
  - frontend/src/components/common/GlobalSearch.jsx
- Acceptance criteria:
  - Results include confidence and provenance chips where available
  - Keyboard navigation and Enter behavior remains unchanged
- Test cases:
  - Result cards show confidence and source chips for all supported entity types
  - Keyboard-only navigation still selects intended result with no focus regressions

### UX-10: Workflow Continuity Chips (P2)
- Target files:
  - frontend/src/components/investigations/InvestigationView.jsx
  - frontend/src/components/security/KnowledgeGraph.jsx
  - frontend/src/components/security/CorrelationHub.jsx
- Acceptance criteria:
  - Context chips appear after pivots and are removable
  - Analyst can return to prior workspace context in one click
- Test cases:
  - Pivot chain graph -> investigation -> rule retains context chips throughout
  - Removing a chip updates filter state and result set immediately

## Suggested Ownership Map
- Frontend Lead: UX-01, UX-03 coordination, UX-04
- Frontend Engineers: UX-02, UX-05, UX-08, UX-09, UX-10
- Backend Engineer: UX-03 score payload, UX-05 aggregates, UX-07 bulk endpoints
- UX Designer: UX-06 semantics and interaction consistency
- QA Analyst: scenario-based validation across cross-module pivots

## Execution Sequence (Recommended)
1. UX-01 and UX-02 (foundation for continuity and pivots)
2. UX-03 (decision quality ordering)
3. UX-04 and UX-05 (cross-module coherence)
4. UX-06 and UX-07 (consistency + acceleration)
5. UX-08 through UX-10 (polish and durability)

## Done Definition (Program Level)
- Analyst can start from one IOC and build a linked investigation narrative without re-searching context manually
- Pivots are deterministic, deep-linked, and reversible
- Correlation ranking and evidence provenance are visible and understandable in all primary analysis surfaces
- Cross-module state continuity demonstrably reduces time-to-triage in user testing
