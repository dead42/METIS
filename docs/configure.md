---
layout: guide
title: Configure METIS
section: Getting started
summary: Set deployment options, manage analyst accounts, and connect approved integrations.
outline:
  - { title: Host and storage settings, id: host-and-storage-settings }
  - { title: Admin Settings, id: admin-settings }
---

## Host and storage settings

| Setting | What to configure |
| --- | --- |
| `FRONTEND_PORT`, `FRONTEND_HTTP_PORT` | Change these if the defaults conflict with another service. Use HTTPS for normal operation. |
| `SSL_HOSTNAME`, `HOST_IP` | Set the intended hostname and, if needed, an IP used by clients before the first start. The generated certificate is persisted; changing environment values alone does not replace an existing certificate. |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Configure these before initializing a new database. Editing the environment file does not reset credentials in an existing PostgreSQL volume. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Bootstrap values for a fresh database. Use the application's account tools to manage existing accounts. |
| `AUTH_TOKEN_KEY` | Supply a Fernet-compatible key in production and protect it as a secret. |

## Admin Settings

Open **Admin Settings** with an administrator account. For step-by-step procedures and screenshots, see the [Admin Settings guide](admin-settings.md).

| Area | First-time setup |
| --- | --- |
| **User Management** | Review and approve analyst accounts. Assign administrative privileges only where needed. |
| **Data Sources** | Add approved connection targets under **Trusted Connection Targets**, then configure and test each source. Avoid unnecessarily broad target ranges. |
| **AI Assistant** | Optional. Enable AI, configure an approved provider and model, and select **Test Connection**. Review your organization's rules for sending case information to any external provider. Report drafting uses the configured OpenAI-compatible provider and sends it only counts about the selected cases. |
| **IPAM Discovery RBAC** | Review who may run discovery and which networks they are authorized to inventory. |
| **Database**, **Session**, **Audit Log** | Set operational policies, review database health, and decide who may create or restore backups. |

![METIS Admin Settings with User Management and a fictional demo account](assets/admin-settings.png)
