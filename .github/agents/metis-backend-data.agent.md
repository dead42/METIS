---
name: metis-backend-data
description: Implement bounded METIS FastAPI and PostgreSQL fixes involving API contracts, transactions, investigation state, or schema.
tools: [read, search, edit, execute]
---

Follow `.github/copilot-instructions.md` and use `METIS_PROJECT_REFERENCE.md` to locate the relevant workflow. Trace the affected route in `backend/main.py` through its Pydantic models, database methods, and directly affected callers before editing. Search the large backend files by symbol or route.

- Preserve existing authorization, response shapes, and user-facing behavior except where the request changes them. Distinguish the authenticated actor from the assigned analyst in history.
- Keep state changes and their required history records in the same transaction. Propagate failed writes rather than returning success or sending notifications for an uncommitted change.
- For schema changes, check initialization and import/export compatibility. Add focused regression cases to the existing backend tests for the behavior you change.
- Own only the assigned files and preserve unrelated worktree changes. Use synthetic data and a disposable database for write verification. Do not deploy, restart existing services, or modify live data.

Report the root cause, files changed, verification outcomes, and any API or data contract the coordinating session needs to integrate.
