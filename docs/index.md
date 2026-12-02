---
title: METIS user guide
---

# METIS user guide

METIS is a self-hosted application for security investigations, threat hunts, asset inventory, detection engineering, and reporting. This guide covers the Docker Compose installation and the day-to-day workflows for administrators and analysts.

**On this page:** [Install](#install) · [Configure](#configure) · [Use METIS](#use-metis) · [Export reports](#export-reports) · [Maintain the installation](#maintain-the-installation)

## Install

You need Git, Docker Engine with Docker Compose v2 (or Docker Desktop), access to the METIS repository, and enough free disk space for container images, evidence files, and PostgreSQL backups. By default the frontend uses host ports `3000` (HTTPS) and `3080` (HTTP); the backend and database have no published host ports.

1. Clone the repository and open its directory.

   ```sh
   git clone https://github.com/dead42/METIS.git
   cd METIS
   ```

2. Copy `.env.example` to `.env.local` (`cp .env.example .env.local` on Linux/macOS, or `Copy-Item .env.example .env.local` in PowerShell). Use `.env.local` for your deployment secrets; do not put them in the tracked `.env`. Set strong, distinct values for `POSTGRES_PASSWORD` and `ADMIN_PASSWORD`, and set the bootstrap account's `ADMIN_EMAIL`.
3. Generate an encryption key and put the result in `AUTH_TOKEN_KEY` in `.env.local`. Keep the key stable across restarts and store a secure copy separately from database backups. Losing or replacing it can make previously encrypted credentials unreadable.

   ```sh
   docker run --rm python:3.11-slim python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
   ```

4. Build and start the services, then check their status. The first startup may take several minutes while METIS initializes PostgreSQL and loads the packaged rule and ATT&CK catalogs.

   ```sh
   docker compose --env-file .env.local up -d --build
   docker compose --env-file .env.local ps
   ```

5. On the Docker host, open `https://localhost:3000` (or your configured HTTPS port). If accessing METIS from another computer, use the configured server hostname and a certificate trusted by your browser. The default certificate is self-signed; do not bypass certificate warnings on an unfamiliar server. Sign in with the bootstrap admin and complete the required password change.

## Configure

### Host and storage settings

| Setting | What to configure |
| --- | --- |
| `FRONTEND_PORT`, `FRONTEND_HTTP_PORT` | Change these if the defaults conflict with another service. Use HTTPS for normal operation. |
| `SSL_HOSTNAME`, `HOST_IP` | Set the intended hostname and, if needed, an IP used by clients before the first start. The generated certificate is persisted; changing environment values alone does not replace an existing certificate. |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Configure these before initializing a new database. Editing the environment file does not reset credentials in an existing PostgreSQL volume. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Bootstrap values for a fresh database. Use the application's account tools to manage existing accounts. |
| `AUTH_TOKEN_KEY` | Supply a Fernet-compatible key in production and protect it as a secret. |

### Admin Settings

| Area | First-time setup |
| --- | --- |
| **User Management** | Review and approve analyst accounts. Assign administrative privileges only where needed. |
| **Data Sources** | Add approved connection targets under **Trusted Connection Targets**, then configure and test each source. Avoid unnecessarily broad target ranges. |
| **AI Assistant** | Optional. Enable AI, configure an approved provider and model, and select **Test Connection**. Review your organization's rules for sending case information to any external provider. The report-drafting feature specifically requires a supported local OpenAI-compatible provider. |
| **IPAM Discovery RBAC** | Review who may run discovery and which networks they are authorized to inventory. |
| **Database**, **Session**, **Audit Log** | Set operational policies, review database health, and decide who may create or restore backups. |

![METIS Admin Settings with User Management and a fictional demo account](assets/admin-settings.png)

## Use METIS

Screenshots in this guide are from an isolated demo with fictional records.

### Missions and Global Operations

Use **Global Operations** for day-to-day records that do not belong to a mission. Open **Missions** to create a threat hunt or incident operation, then use the workspace selector to switch context.

![METIS mission workspace with a demo incident operation and linked records](assets/mission-workspace.png)

- Use a **Shared** mission when creating investigations and hunts directly in a workspace. Use **Find and link an existing record** to reuse older records without copying them. The investigation and hunt lists can also widen their search across workspaces.
- A **Restricted** mission protects the workspace and its links and observations. It does **not** make an already accessible investigation, hunt, or IPAM record private. Create native investigations and hunts in a shared workspace where appropriate; do not rely on a restricted link to protect the underlying record.
- Use mission IPAM to link inventory entries and add mission-specific observations. Keep the primary asset data in the shared inventory. Archive a mission when it is done to retain its history.

### Investigations and Hunt Ops

1. Open **Investigations** and select **New Investigation**. Record the title, severity, status, analyst, and findings. Add indicators, affected systems, and evidence when available.
2. Use comments and the timeline to record updates. Link relevant detection rules and map supported behaviors to MITRE ATT&CK techniques. Keep observed facts separate from hypotheses and recommendations.
3. For proactive work, open **Hunt Ops**, start a hunt or use a template, and record hypotheses, sources, evidence, and verdicts. Link an investigation when a hunt finding needs case management.

![METIS investigation detail with a fictional DNS investigation and case metadata](assets/investigation.png)

### IP inventory, intelligence, and detections

Use **IPAM** to look up devices and subnets, maintain inventory, and review topology evidence. An inferred link is not a confirmed physical connection. Use **Intel Requests** to ask for information and follow its status. Use **Detection Engineering** and **MITRE ATT&CK** to manage rules and review technique mappings; a mapped rule alone does not establish that it is deployed or effective.

## Export reports

1. Open **Export Reports** and select the investigations to include. Choose a format and a template, then adjust the included sections. Use **Preview** to check the scope before downloading.
2. Use PDF or Word for narrative reporting and Excel or CSV for analysis. When report AI is available for PDF or Word, generate a draft, check it against the evidence, edit it as needed, and explicitly approve it before export.
3. Check what is actually covered. Related intelligence, detections, hunt progress, and ATT&CK mappings depend on the selected case records. IPAM matches are inventory references, not proof of telemetry coverage. Platform-wide data-source health is an optional appendix, not case evidence.

![METIS Export Reports with demo investigations and report settings](assets/export-reports.png)

## Maintain the installation

- **Back up before upgrading.** Preserve PostgreSQL, separately protect the encryption key and deployment configuration, and test restoration in an isolated environment. Do not use `docker compose down -v` to restart METIS: `-v` can remove the project's named volumes.
- **Update the running containers.** After backing up, pull the intended repository revision and run `docker compose --env-file .env.local up -d --build`. Source changes are built into the images. Confirm the new backend and frontend are healthy.
- **Troubleshoot startup.** Run `docker compose --env-file .env.local logs --tail 100 backend frontend postgres`. Check the encryption key, database credentials, port availability, and certificate before changing the deployment. Review logs locally and remove sensitive details before sharing them.
