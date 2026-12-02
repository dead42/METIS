---
layout: guide
title: Operations and collaboration
section: Workflows
summary: Plan threat hunts, maintain asset inventory, share operational references, and track requests for intelligence.
outline:
  - { title: Hunt Ops, id: hunt-ops }
  - { title: IPAM, id: ipam }
  - { title: Resources, id: resources }
  - { title: Message Board, id: message-board }
  - { title: Intel Requests, id: intel-requests }
---

## Hunt Ops

Start with **New Hunt** or the template library. Define the scope and success criteria, split the hunt into phases, and write hypotheses that evidence could support or refute. Record the data sources and time window, link evidence to the relevant hypothesis, and capture verdicts and unresolved gaps. Link an existing investigation or open a case when a finding requires incident tracking. A completed phase or inconclusive verdict does not prove the environment was clean.

![Hunt Ops showing the new hunt and template controls](assets/features/hunt-ops.png)

## IPAM

Add a host or subnet manually, paste addresses, or import a CSV/Excel inventory. Verify location, VLAN, and device identity before saving. Use the subnet calculator for ranges and overlaps, and **Topology** to inspect observed or inferred connections. **Topology Lab** is marked in development. Discovery and managed-device collection require appropriate authorization and configuration. Review candidate matches before relying on them: an inventory flag is not live telemetry, and inferred adjacency is not a confirmed physical link. In a mission, link inventory assets and add observations rather than duplicating inventory.

![IPAM with inventory views and import, subnet calculator, and topology controls](assets/features/ipam.png)

## Resources

Open **Resources** to find or add approved tools, service links, and reference material. Use a clear name, category, environment, and brief description. Use grid or list view to locate the entry before opening it. Keep credentials and recovery codes in an approved secret manager; a directory entry is not a connectivity check or access grant.

![Security Resources directory showing reference categories and view controls](assets/features/resources.png)

## Message Board

Choose a channel and start a discussion with a descriptive title. Reply in-thread to keep context, and pin a useful reference when permissions allow. Use the board for durable team discussion, [chat](use-metis.md#chat-and-notification-settings) for quick coordination, and the case record for evidence and official decisions.

![Message Board showing channels and threaded discussions](assets/features/message-board.png)

## Intel Requests

Open **Intel Requests** to submit a specific question. Include the deadline, priority, relevant case or indicators, and what a useful response should contain. Track the request as it moves through assignment and completion, and use comments or attachments for supporting material. Link or summarize verified results in the investigation. A completed request is a workflow state, not independent validation of its response.

![Intel Support Requests showing request status and creation controls](assets/features/intel-requests.png)
