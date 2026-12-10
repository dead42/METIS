# Changelog

Release history for METIS. The current version is set in `backend/version.py`
and shown in Admin Settings > System.

## v2.8.0 (December 2026)

- **Missions**: shared or restricted workspaces that link existing investigations, hunts, and IPAM assets without copying them
- **Evidence-grounded reports**: selection-scoped evidence with provenance, an optional analyst-reviewed AI brief, and Markdown rendered properly in exported comments
- **Dashboard** rebuilt around what is happening, what needs focus, and who needs support: status strip, stale investigations, intel request tracking, workload by analyst, and work without an owner; SLA Breaches panel removed
- Campaign clusters and C2 beaconing candidates moved to Correlation Hub
- **AI reliability**: the enable setting fails closed, a readiness status is reported, clear error messages reach the user, chat streams always end cleanly, a provider that is down at startup is kept and retried, and provider calls share one concurrency limit
- **AI follow-ups** on a case: refresh the briefing after new evidence, extract IOCs after text edits, and draft a closing summary for review
- **Editable AI prompts** in Admin Settings, with test, compare, history, and reset to the original
- AI job log, rule tuning candidates from analyst feedback, and a trusted-target check for internal AI provider addresses
- Numbered database migrations (`backend/migrations`), a fix for IPAM statistics on populated inventories, and a complete import table configuration
- Version shown in Admin Settings > System now comes from one place (`backend/version.py`), with this history
- Illustrated user guide published as the project Wiki

## v2.7.0 (February 2026)

- **Contextual Suggestions, token-first multi-datasource redesign**
  - Results are grouped by extracted indicator (IP, MITRE technique, CVE, hostname, keyword, VLAN, device type) rather than by datasource
  - Contextual search extended to seven datasources: IPAM, Security Rules, Elasticsearch, Investigations, Comments, Board Threads, Security Resources
  - Source-origin badges on each result, token filter pills with per-token hit counts, and per-datasource toggles
  - Elasticsearch results matched back to extracted tokens by content scanning
  - Contextual suggestions added to investigation comment fields
  - Backend and frontend logging for token extraction, per-datasource counts, query timing, and stale request detection
  - Fixed the API response shape for empty or short input

## v2.6.0 (February 2026)

- Project restructured into a feature-based directory layout; Docker files moved to `docker/`
- Frontend components organized into `admin/`, `analytics/`, `auth/`, `collaboration/`, `common/`, `investigations/`, `ipam/`, and `security/` modules
- Dead code audit: removed unused imports, methods, orphan files, and exports
- Fixed the GlobalSearch saved-searches store and trimmed the Zustand store to active state
- Configurable session timeout for admin users

## v2.5.0 (February 2026)

- HTTPS with auto-generated certificates and Nginx TLS termination with HTTP-to-HTTPS redirect
- Rule Repository distribution server (Suricata, Elastic, Sigma, YARA, Splunk) with an admin UI for API keys and access logging
- Secure cookie flag on all sessions

## v2.4.0 (February 2026)

- METIS branding and a redesigned login page
- Security Rules engine with multi-format support, rule repositories with auto-sync (ET Suricata, SigmaHQ, Elastic), rule correlations, and auto-suggestions
- Correlation Hub with MITRE ATT&CK heatmap, Knowledge Graph enhancements, Message Board, and Resource Directory
- Export reports (PDF, DOCX, XLSX, CSV)
- User registration with admin approval

## v2.0.0 (December 2025)

- Initial production release: investigation management with timeline, IPAM, analytics dashboard, knowledge graph, database management, and Docker containerization
