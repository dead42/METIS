---
layout: guide
title: Use METIS
section: Workflows
summary: Organize investigations and hunts by mission without duplicating historical records.
outline:
  - { title: Missions and Global Operations, id: missions-and-global-operations }
  - { title: Investigations and Hunt Ops, id: investigations-and-hunt-ops }
  - { title: IP inventory and intelligence, id: ip-inventory-and-intelligence }
---

## Missions and Global Operations

Use **Global Operations** for day-to-day records that do not belong to a mission. Open **Missions** to create a threat hunt or incident operation, then use the workspace selector to switch context.

![METIS mission workspace with a demo incident operation and linked records](assets/mission-workspace.png)

- Use a **Shared** mission when creating investigations and hunts directly in a workspace. Use **Find and link an existing record** to reuse older records without copying them. The investigation and hunt lists can also widen their search across workspaces.
- A **Restricted** mission protects the workspace and its links and observations. It does **not** make an already accessible investigation, hunt, or IPAM record private. Do not rely on a restricted link to protect the underlying record.
- Use mission IPAM to link inventory entries and add mission-specific observations. Keep the primary asset data in the shared inventory. Archive a mission when it is done to retain its history.

## Investigations and Hunt Ops

1. Open **Investigations** and select **New Investigation**. Record the title, severity, status, analyst, and findings. Add indicators, affected systems, and evidence when available.
2. Use comments and the timeline to record updates. Link relevant detection rules and map supported behaviors to MITRE ATT&CK techniques. Keep observed facts separate from hypotheses and recommendations.
3. For proactive work, open **Hunt Ops**, start a hunt or use a template, and record hypotheses, sources, evidence, and verdicts. Link an investigation when a hunt finding needs case management.

![METIS investigation detail with a fictional DNS investigation and case metadata](assets/investigation.png)

## IP inventory and intelligence

Use **IPAM** to look up devices and subnets, maintain inventory, and review topology evidence. An inferred link is not a confirmed physical connection. Use **Intel Requests** to ask for information and follow its status. Use **Detection Engineering** and **MITRE ATT&CK** to manage rules and review technique mappings; a mapped rule alone does not establish that it is deployed or effective.
