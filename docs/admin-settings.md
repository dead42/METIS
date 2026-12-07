---
layout: guide
title: Admin Settings
section: Operations
summary: Back up data, check system health, connect integrations, and manage how METIS communicates.
outline:
  - { title: Database, id: database }
  - { title: System, id: system }
  - { title: Rule Repo, id: rule-repo }
  - { title: Data Sources, id: data-sources }
  - { title: AI Assistant, id: ai-assistant }
  - { title: Notifications, id: notifications }
  - { title: Webhooks, id: webhooks }
  - { title: Chat, id: chat }
---

Sign in as an administrator and open **Admin Settings**. If a tab is not visible, scroll the tab bar horizontally. The screenshots below show an isolated demonstration instance, not a production deployment.

## Database

1. Check **Health Status**, database size, and record counts before an upgrade, backup, or import. Investigate connection or disk-space issues before starting a large operation.
2. Select **Export Data Backup** to download an application-level, data-only backup. Store it in approved encrypted storage. Keep your PostgreSQL backup, deployment configuration, and encryption key separately; the application export does not replace them.
3. Use **Import Data** to upload an application backup and review the import before confirming. **Merge** adds data and remaps IDs; **Replace** overwrites supported local data. Make a fresh backup and rehearse a replace operation in a disposable instance first.
4. For a transfer from another METIS instance, open **Remote Import**. Enter the approved source URL and account, keep TLS verification enabled, and run **Test Connection**. Review the categories and run **Dry Run** before **Start Import**. Review results and **Import History** afterward.

**Clear Database** is destructive. It is not a way to restart METIS or fix a failed connection.

![Database tab showing health, record counts, and backup and import options](assets/admin/database.png)

## System

1. Open **System** to check the application and runtime versions, database engine, active sessions, and database health.
2. After an upgrade, verify the expected application version and that the database is healthy. If the screen does not explain an issue, use the Compose status and logs in [Maintenance](maintenance.md).
3. When reporting an issue, include the version, approximate time, and affected workflow. Remove hostnames and other internal details before sharing outside your team.

![System tab showing application version and database health in the demo](assets/admin/system.png)

## Rule Repo

Use **Rule Repo** to distribute rules to consumers. Author and maintain rules in **Detection Engineering**.

1. Enable the repository only if you intend to distribute rules. Under **Authentication**, prefer API-key mode for controlled access. Select **Generate Key**, name the key for its consumer, and copy it when shown. Keep it in a secret store and remove unused keys.
2. Under **Published Formats**, enable only the formats your consumers need. Review **Publish Filters**, including the minimum severity, before sharing any feed URL.
3. Copy the HTTPS feed URL and configure the consumer to send its key in the `X-API-Key` header when required. Test that the feed includes the expected rules and review **Recent Access** to confirm the client retrieved it.

![Rule Repository tab showing publication status, authentication, and format controls](assets/admin/rule-repo.png)

## Data Sources

1. In **Trusted Connection Targets**, approve the intended Elasticsearch hostname, IP address, or CIDR. Prefer an exact hostname or IP instead of a broad range. A trusted hostname follows DNS changes for that name.
2. Add or edit the source. Enter its HTTPS **Connection URL** and supply credentials in the **Authentication** fields, not in the URL. Keep certificate verification enabled and use an account with only the permissions needed.
3. Choose a matching data preset or configure query fields for your schema. Enable only the capabilities you need: **Search**, **Contextual Suggestions**, or **AI Tools**. Review the priority if several sources are enabled.
4. Run **Test Connection**, then **Save** and enable the source as appropriate. Use **Test Enabled Sources** to check the enabled integrations again. If a connection fails, check the target approval, TLS trust, credentials, and network access from the backend.
5. For a Security Onion grid, add it as an Elasticsearch source pointing at the manager on port 9200 and tick the **Security Onion** capability. That enables the read-only Security Onion panel on investigations. A read-only account is enough; METIS never writes to the grid. Mark only one source this way.

![Data Sources tab showing the Trusted Connection Targets form](assets/admin/data-sources.png)

## AI Assistant

1. Under **AI Features**, enable AI only after approving the provider and reviewing what data your organization permits it to process.
2. In **LLM Provider Configuration**, choose **OpenAI / Compatible** or **Anthropic Claude**. Enter the applicable base URL, key, and default model. Use **Test Connection**; **Save & Connect** is available only after the test passes for the settings shown, and changing any field requires a new test. Then check the connection and **Available Models**. If METIS restarts while the provider is down, the saved provider is kept and retried on use. A provider on a private or loopback address must first be approved under **Data Sources → Trusted Connection Targets**.
3. Use **AI prompts** to adjust the instructions behind each AI feature. Choose a prompt, edit it, and select **Test on sample data** to see the model's reply before saving. A saved edit applies to the next AI request. **Compare with original** shows your changes, **History** lists earlier versions, and **Reset to original** restores the shipped text, which is never overwritten. Keep the listed placeholders; prompts marked as returning JSON can be saved only after a passing test. The fixed safety text shown above the editor is always sent and cannot be edited.
4. **AI job runs** lists each automatic triage, briefing refresh, and scheduled digest with its outcome, so a skipped or failed run is visible.
5. If you want a recurring **Executive Summary Digest**, configure the schedule separately and select **Save Schedule**. Review the schedule before enabling it.
6. Report drafting uses the configured OpenAI-compatible provider, local or remote, and sends it only counts about the selected cases. See [Export reports](export-reports.md) for analyst review and approval.

![AI Assistant tab showing provider settings and connection status](assets/admin/ai-assistant.png)

## Notifications

1. Open **Notifications** and enter a title, message, and optional link. Use a short title, include dates and time zones when relevant, and omit sensitive case details.
2. Select **Send to All Users** only when ready to broadcast. The notification goes to all active users' inboxes and appears as a real-time alert for users who are online.
3. Check **Recent Notifications** for the send record. It does not confirm that everyone read the message.

![Notifications tab showing the system announcement form and recent history](assets/admin/notifications.png)

## Webhooks

1. Open **Webhooks** and select **Add Webhook**. Give the integration a clear name and enter an approved HTTPS receiver URL. METIS sends an HTTP POST when a subscribed event occurs.
2. Select only the events the receiver needs: **Investigation Created**, **Status Changed**, **Comment Added**, or **Analyst Assigned**. Review what the receiver is allowed to store from these events.
3. Set a shared secret if the receiver will verify delivery. METIS sends `X-Webhook-Signature` with an HMAC-SHA256 signature when a secret is configured. Keep the secret out of the URL and have the receiver verify the signature before processing the request.
4. Select **Create**, then verify delivery with a synthetic event in a non-production environment. Confirm the receiver observed the expected event and validated its signature before relying on it.

![Webhooks tab showing the integration form and available event subscriptions](assets/admin/webhooks.png)

## Chat

1. Open **Chat** and inspect the **Chat Feature** status. When enabled, the METIS chat panel, channels, and direct messages are available.
2. Use the toggle to enable chat or to disable it for all users. Disabling requires confirmation. Reload as a normal analyst to verify whether the chat panel is visible.
3. Treat this as a feature switch, not a way to delete message history.

![Chat and Messaging tab showing the global Chat Feature toggle and its status](assets/admin/chat.png)
