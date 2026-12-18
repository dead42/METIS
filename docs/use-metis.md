---
layout: guide
title: Use METIS
section: Workflows
summary: Organize investigations and hunts by mission without duplicating historical records.
outline:
  - { title: Dashboard and search, id: dashboard-and-search }
  - { title: Missions and Global Operations, id: missions-and-global-operations }
  - { title: Chat and notification settings, id: chat-and-notification-settings }
---

## Dashboard and search

Start at **Dashboard** to see what is happening, what needs focus, and who needs support. The status strip shows case counts, active hunts, open Intel Requests, ATT&CK coverage, and endpoint visibility; each card opens the matching page. **Stale Investigations** lists open cases with no update in seven days, most severe first. **Intel Requests** shows requests by status and the oldest open ones. **Workload by Analyst** and **Work Without an Owner** show each analyst's open cases, stale cases, and assigned requests, and what nobody owns yet. Use **Quick Actions** to open common workflows. **Executive Summary** and **AI Chat** depend on AI availability; check any generated claims against their sources.

Use the search bar or **Ctrl+K** to find records and pivot to their source. Pay attention to the workspace banner: a page labeled **This page shows global data** is not filtered to the selected mission. Counts and coverage indicators reflect available METIS records, not an independent measure of incident activity.

![METIS Dashboard with quick actions and operational summary cards](assets/features/dashboard.png)

## Missions and Global Operations

**Global view** is the default and shows accessible investigations, hunts,
resources, Intel Requests, and Message Board channels across workspaces.
Records created without a workspace originate in Global Operations. Select a
hunt in the workspace selector or open a hunt in Hunt Ops to work in its
workspace; select Global view to return. Existing missions are still available
through the selector.

Workspace context travels in the page URL: internal links and navigation retain
it, copied links reopen it, and separate browser tabs can use different
workspaces. Selecting **Global view** explicitly clears the context; from a hunt
dossier or mission overview it opens the global Hunt Ops list. Opening a
non-template hunt resolves that hunt's own workspace, even if a link carried
another workspace. Changing a dossier's query parameters does not restart this
resolution or reset its editor.

The workspace selector asks before leaving tracked unsaved hunt Overview or
Scoping edits. This is not a universal draft-saving system: other navigation,
browser Back/Forward, dossier tab changes, and untracked forms can still discard
edits. Save before leaving. Full-page navigation through raw HTML links or
`window.location` does not automatically add workspace context.

![METIS mission workspace with a demo incident operation and linked records](assets/mission-workspace.png)

- Use a **Shared** mission when creating investigations and hunts directly in a workspace. Use **Find and link an existing record** to reuse older records without copying them. The investigation and hunt lists can also widen their search across workspaces.
- A **Restricted** mission protects the workspace and its links and observations. It does **not** make an already accessible investigation, hunt, or IPAM record private. Do not rely on a restricted link to protect the underlying record.
- Use mission IPAM to link existing inventory entries and add mission-specific observations. Archive a mission when it is done to retain its history.
- Resources created in a shared workspace belong to that workspace; the Global
  view also shows them. Resource creation remains restricted to administrators.
- Intel Requests created in an active shared workspace belong to that workspace
  and still require an investigation. Message Board channels and threads can
  belong to a hunt workspace. Their origins are shown in Global view.
- With the workspace migrations applied, a hunt workspace has its own IPAM
  inventory. Global view still includes entries from all origins. Workspace
  inventory supports explicit collection, interface management, export, and
  an administrator-only insert-only import with a required preview. Import does
  not update existing records or restore ownership, comments, or observation
  history; read the import panel for identity requirements and other limits.
  Active-scan results are port observations, not confirmed device identities.
  Passive results can be partial and do not create inventory or topology.
- The overview of an active shared dedicated hunt workspace includes a data
  source selection for mission editors. Disabled or unselected sources are
  unavailable to workspace-aware external queries; global settings do not
  change. Unsaved selections survive in-app workspace switches in the same tab,
  but not a reload. If the saved selection changed elsewhere, reload the latest
  selection and review your retained draft before saving, or discard the draft.
  Remove selected IDs missing from the source catalog before saving; the
  backend rejects nonexistent sources. Workspace-aware queries require the
  workspace migrations; previously collected passive observations remain
  readable after a source is unassigned or disabled.
- Not every feature is workspace-filtered. The banner identifies pages showing
  global data. In a workspace, header search checks workspace investigations and
  assigned sources only, not every Global search category; it reports when the
  investigation scan is limited or external sources were not checked.

### Knowledge Graph workspace subset

With a hunt/mission selected in the URL, Knowledge Graph opens a **Limited
subset** built only from the existing mission-scoped investigation list and
those investigations’ recorded IOCs. That API excludes **Merged** investigations;
the subset counts and empty state refer only to non-Merged investigations.
Links mean “recorded IOC,” not a confirmed
relationship between investigations or hunts. Exact IOC category/value matches
may share a node within this subset; no cross-hunt edges are inferred.

The read-only display is capped at 1,500 nodes and 3,000 links and explicitly
warns when records are omitted. Other entities, neighbor expansion, path finding,
manual links, and saved views are not part of this subset. Loading, empty, and
failed requests are shown explicitly; failures never substitute Global data.
Use **Refresh workspace subset** to retry or reload.

**Show Global graph (outside workspace)** deliberately opens the existing full
graph and its tools, labeled **Global** even while a workspace remains selected.
Use **Return to workspace subset** to narrow it again. Changing workspace resets
this opt-in. Without a selected workspace, **Global** remains the default.
Knowledge Graph’s own mode-specific scope heading describes the actual graph.
The shared workspace selector does not show its generic “This page shows global
data” banner on this page, avoiding a contradiction while the subset is active.

## Chat and notification settings

The **top-right chat bubble** opens team chat when the feature is enabled. Choose a channel or start a direct message. Use chat for quick coordination; record decisions and evidence in the [investigation](investigations.md) or [Intel Request](operations.md#intel-requests).

![Team chat panel opened from the upper-right chat bubble](assets/features/chat.png)

The **floating gear** opens **Notification Settings**. Use it to review notifications and adjust your preferences. These are personal controls, not the [administrator's system announcements](admin-settings.md#notifications). The adjacent correlation workspace rail is for notes, pivot history, and pinned entities during analysis; it is not the case record.

![Notification Settings opened from the floating gear](assets/features/notifications.png)
