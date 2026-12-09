---
layout: guide
title: Investigations
section: Workflows
summary: Document a security incident from initial observation to disposition, with evidence, ownership, and an explicit record of uncertainty.
outline:
  - { title: Create and assign, id: create-and-assign }
  - { title: Evidence and analysis, id: evidence-and-analysis }
  - { title: Timeline and case actions, id: timeline-and-case-actions }
  - { title: Limits of an investigation, id: limits-of-an-investigation }
---

## Create and assign

1. Select **Global Operations** or a shared mission, then open **Investigations → New Investigation**. Search first: link an existing case to a mission rather than copying it to reuse history.
2. Record a meaningful title, incident type, severity, assigned analyst, and description. Keep the detection time, investigation time, and time a record was entered distinct. Record the known affected systems, IOCs, and initial findings; leave unknowns explicit.
3. Use the list to filter by status, severity, ownership, and assignment state. When an assignment is pending, the assigned analyst can accept or decline it. Acceptance establishes ownership, not that the incident was confirmed or handled.

![Investigation list with case cards, filters and workspace controls](assets/features/investigations.png)

## Evidence and analysis

Use **Edit Details** to maintain findings, actions taken, recommendations, tags, and indicators. Put observations in findings, completed work in actions taken, and proposed work in recommendations. Use **Comments** for dated updates and **Attachments** for supporting files. Identify the source, collection time, and whether an artifact is an original or a working copy.

Link relevant detection rules, hunt findings, or Intel Requests; map evidence-supported activity to ATT&CK techniques. Use IPAM matches, similar cases, and the graph as leads to validate. An attack map documents an analyst's view; it does not prove a network path. If AI is enabled, review generated triage and suggestions against primary evidence.

In **Create Attack Map**, use **Add → From case / AI → Review case candidates** to review IOCs and affected systems, optionally linking a specific IPAM match. Select the candidates to add; nothing is added automatically. The **Add** menu also offers manual nodes and IPAM search. Select a node and choose **Connect to another node**, then choose the destination; alternatively use the **Connect** tool. Select an arrow to record its step, timestamp, ATT&CK technique, finding and evidence status in the details panel. Existing connections without a status are shown as unverified. Use **Layout → Arrange** or **Align** to reposition unlocked nodes, and the legend to distinguish observed, analyst-assessed and unverified connections.

Drag empty canvas to pan and use **Ctrl + scroll** to zoom in both edit and preview modes. **Fit map** shows the map contents; use the overview in the lower-left corner to navigate larger maps. **Find** lists matching nodes: select a result to center it. These navigation changes do not modify map evidence.

With a configured Security Onion source, **Security Onion activity** searches the selected mapped IP addresses for Zeek connections in a chosen time range. Review each result before adding it; the map records the observed direction, source and time range. An observation shows network activity, not whether that activity was malicious or part of an attack.

When AI is ready, **From case / AI → AI draft and gaps** sends case fields and recent findings to the configured provider and offers cited candidate nodes and review questions. It does not create connections or change the map without your selection. Evidence can be truncated; review primary sources before adding anything.

When AI is enabled, **Suggested AI follow-ups** appears on the case when there is something to offer. Nothing in it runs on its own:

- **Refresh briefing** appears when comments or attachments were added after the last AI briefing. The new briefing is posted as a separate AI comment; earlier ones are kept.
- **Extract IOCs** appears after you edit case text. It opens the usual preview, where you choose which indicators to apply.
- **Draft closing summary** appears on a closed case with no closing summary. The draft is written from the case record and analyst comments only; edit it, then post it under your name.

When you save edited text, METIS adds any ATT&CK technique IDs it finds in it and tells you which, so you can remove any that do not apply.

If an administrator has enabled a Security Onion data source, a **Security Onion** panel appears on the case. It works without AI. When multiple grids are available, select one; the panel and its indicator pivots query only that source, not an aggregate of all grids. A single available grid is selected automatically. It looks up the IP addresses and domains in the case's IOCs, plus any IP addresses in affected systems, and shows matching Suricata alerts with the top rules and Zeek activity for each indicator. Select an indicator to see who it contacted, on which ports, and what it resolved. **Attach as finding** opens a draft for analyst review before adding a comment with source, collection ID and window. The panel is a read-only view of what the selected sensors recorded in the chosen time range; no matching data is not proof of no activity.

![Investigation detail showing case actions, activity and links to related information](assets/features/investigation-detail.png)

## Timeline and case actions

- **View Timeline** brings together recorded updates, status changes, assignments, and attachments. Use filters to isolate an event type. If you edit or reorder entries, preserve the original evidence and explain any material correction.
- **Edit and deletion locks** are separate controls. Check the lock and your permissions before modifying or deleting a record. A lock is not a privacy control or a substitute for backups.
- **Merge Selected** takes two cases: verify which is the **Target (keep)** and which is the **Source (absorbed)**. Review validation warnings first; the source is marked merged and hidden from the default list. **Duplicate**, where available, creates another case; use a mission link instead when both workspaces should reference the same record.
- Record the verified outcome and remaining risks before closing. Use **Generate Report** for a single-case view, or [Export Reports](export-reports.md) to choose one or more investigations and preview the scope.

![Incident Response Timeline with event filters and recorded case events](assets/features/timeline.png)

## Limits of an investigation

| What METIS records | What it does not establish |
| --- | --- |
| Case severity, status, ownership, and timestamps | Actual business impact, containment, eradication, or recovery. **Closed** is a workflow status. |
| Comments, attachments, and timeline events | A complete sensor log, immutable chain of custody, or proof that an unrecorded event did not occur. Follow your evidence-preservation policy. |
| IOC matches, ATT&CK mappings, IPAM records, and linked rules | Attribution, device compromise, live telemetry, or whether a rule is deployed and effective. No match is not proof of absence. |
| Mission membership, record links, and locks | A restricted mission does not make an already accessible case private; locks control changes, not readership. |
| AI briefs, suggestions, closing-summary drafts, and generated reports | Independent verification or new evidence. Check claims against source records and respect the report's selected scope. |
