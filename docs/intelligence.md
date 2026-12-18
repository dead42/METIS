---
layout: guide
title: Intelligence and detection
section: Workflows
summary: Move from aggregate trends to individual relationships, detection logic, and corroborating evidence.
outline:
  - { title: Analytics, id: analytics }
  - { title: Knowledge Graph, id: knowledge-graph }
  - { title: MITRE ATT&CK, id: mitre-attck }
  - { title: Detection Engineering, id: detection-engineering }
  - { title: Correlation Hub, id: correlation-hub }
---

## Analytics

Choose a date range and a view: **Overview**, **Investigations**, **Kill Chain**, **Detection Engineering**, **IPAM**, or **Correlations**. Compare like-for-like periods and check definitions before sharing a chart. Use the relevant source record to explain a change; dashboard totals may be global even when a mission is selected.

![Analytics dashboard showing date and analysis views](assets/features/analytics.png)

## Knowledge Graph

Filter the graph by entity type and focus on a case, indicator, or asset. Expand neighbors; use **Path** to inspect a chain of connections or **Link** to record a manual relationship with context. Use **Views** to revisit a configuration, or export the view as PNG or JSON. Open the source record before treating any edge or graph path as real-world causation or attribution.

![Knowledge Graph with connected demo case entities and graph controls](assets/features/knowledge-graph.png)

## MITRE ATT&CK
{: #mitre-attck }

Look up a technique in **Techniques** or **Matrix View**, then pivot into mapped rules, investigations, and hunts. Compare **Coverage** with the team's detection priorities and use the watchlist for items that need follow-up. Export a Navigator layer when you need to share the mapped view. A mapped technique represents recorded coverage, not verified sensor reach or detection effectiveness.

![MITRE ATT&CK matrix view for browsing tactics and techniques](assets/features/mitre.png)

## Detection Engineering

Filter the repository by rule format, status, severity, or technique. Inspect rule content, notes, linked cases, and version history before changing it. Validate syntax and use representative authorized data for simulation; record true- and false-positive feedback from confirmed outcomes. Bulk audit and duplicate scanning help review the catalog, but a valid or simulated rule is not automatically deployed. **Tuning candidates** lists rules with three or more false positives in the last 90 days where false positives are at least half of the recorded feedback; open one to review an AI-proposed change, which is never applied automatically. For distribution, use [Admin Settings → Rule Repo](admin-settings.md#rule-repo).

![Detection Engineering repository with rule filters and audit controls](assets/features/detection-engineering.png)

## Correlation Hub

Start with **IOC Pivot** to inspect where an indicator was observed. Use **Campaigns**, **MITRE Heatmap**, **Asset Risk**, or **Rule Effectiveness** to prioritize follow-up. When AI features are enabled, **Clusters & Beaconing** holds the campaign-cluster and C2 beaconing candidate panels; treat both as leads to verify. Review the underlying cases and time window before attributing related activity to a campaign. Shared infrastructure and sparse feedback can produce misleading correlations.

With a workspace selected, Correlation Hub shows paginated exact, case-sensitive IOC type and value matches between its investigations and investigations outside it. Origins marked **Global or unavailable** are not inferred. Editors of an active workspace can explicitly link an outside investigation; matches never create links automatically. Choose **Show Global correlations** for the existing global views.

![Correlation Hub with IOC Pivot, Campaigns, and other correlation views](assets/features/correlation-hub.png)
