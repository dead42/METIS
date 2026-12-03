# METIS 
## **Wisdom in Defense**

A comprehensive, full-stack cybersecurity investigation management platform built with FastAPI, React, and PostgreSQL. Named after the Greek Titaness of wisdom, METIS provides security operations teams with an integrated environment for managing investigations, detection rules, asset tracking, threat correlation, and team collaboration.

Start with the [METIS Wiki](https://github.com/dead42/METIS/wiki) to install, configure, and use the application. The same illustrated guide is published at [dead42.github.io/METIS-docs](https://dead42.github.io/METIS-docs/); its source is in [`docs/`](docs/index.md).

## 📋 Table of Contents

- [Features](#features)
- [Tech Stack](#tech-stack)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [HTTPS / SSL](#https--ssl)
- [First Time Setup](#first-time-setup)
- [Usage](#usage)
- [Rule Repository](#rule-repository)
- [API Reference](#api-reference)
- [Container Architecture](#container-architecture)
- [Project Structure](#project-structure)
- [Backup & Recovery](#backup--recovery)
- [Troubleshooting](#troubleshooting)
- [Performance](#performance)
- [Security](#security)

## ✨ Features

### Investigation Management
- **Full Lifecycle Tracking**: Create, assign, track, and close security investigations with rich metadata (MITRE ATT&CK, IOCs, affected systems, severity, priority)
- **Interactive Timeline**: Drag-and-drop timeline visualization for investigation events with export capabilities
- **Status History**: Complete audit trail of investigation state changes
- **Contextual Suggestions**: Token-first, multi-datasource contextual lookup on all form fields and comments — automatically extracts IPs, MITRE techniques, CVEs, hostnames, VLANs, keywords, and device types from analyst input, then searches IPAM, Security Rules, Elasticsearch, Investigations, Comments, Board Threads, and Security Resources simultaneously. Results are grouped by extracted indicator with source-origin badges, token filtering pills, and per-datasource toggle controls
- **File Attachments**: Upload, preview, and comment on investigation files (up to 50MB)
- **Bulk Operations**: Multi-select and bulk lock/delete investigations
- **Assignment Workflow**: Assign investigations to analysts with accept/decline responses
- **Missions**: Group investigations, hunts, and IPAM assets into shared or restricted mission workspaces by linking existing records, without copying them

### AI Assistance (optional)
- **Off by default in effect**: AI runs only when an administrator has enabled it and a provider is configured and reachable; anything uncertain is treated as off
- **Grounded Chat and Briefings**: Case and global chat, automatic triage briefings, and field drafts built on a tool-calling agent that cites the data it retrieved
- **Suggested Follow-ups**: One-click offers to refresh a briefing after new evidence, extract IOCs after text edits, and draft a closing summary; nothing is applied without the analyst
- **Confirmed Writes**: Any AI-proposed change to a case requires an explicit, signed confirmation
- **Editable Prompts**: Administrators can edit, test, compare, and reset every AI prompt from Admin Settings; originals are always recoverable
- **AI Job Log**: Each automatic triage, briefing refresh, and scheduled digest is recorded with its outcome

### Security Rules Engine
- **Multi-Format Rules**: Manage Suricata, Sigma, YARA, Elastic, and Splunk detection rules
- **Rule Repositories**: Connect to external rule sources (ET Suricata, SigmaHQ, Elastic Detection Rules) with auto-sync
- **Rule Correlations**: Link related rules together and map to investigations
- **Import/Export**: Bulk import rules from files, export filtered rulesets
- **Rule Notes & Attachments**: Annotate rules with analyst notes and supporting documents
- **Auto-Suggestions**: Automatic rule suggestions based on investigation IOCs and MITRE mappings
- **Tuning Candidates**: Rules whose recent analyst feedback is mostly false positives are listed for review

### Rule Repository (Distribution Server)
- **Native Format HTTP Endpoints**: Serve rules as Suricata `.rules`, Elastic NDJSON, Sigma YAML ZIP, YARA `.yar`, Splunk `.conf`
- **Tool Integration**: Direct compatibility with Security Onion `suricata-update`, Elastic Security rule import, and other tools
- **API Key Authentication**: Optional API key–based access control with `tmr_` prefixed keys
- **Admin Dashboard**: Enable/disable formats, manage API keys, view access logs and statistics
- **Publish Filters**: Control which rules are published by status, severity, tags, and source

### Correlation & Intelligence
- **Knowledge Graph**: Interactive 3D/2D visualization of investigation relationships, IOC correlations, and rule mappings
- **Correlation Hub**: IOC correlation analysis, campaign tracking, asset overlap detection, campaign clusters, and C2 beaconing candidates
- **MITRE ATT&CK Heatmap**: Technique coverage visualization across investigations and rules
- **Rule Effectiveness Analytics**: Track which rules generate the most investigations
- **Correlation Reports**: Generate and export comprehensive correlation intelligence reports

### IPAM (IP Address Management)
- **Asset Inventory**: Complete IP address management organized by network location
- **Excel Import/Export**: Bulk import from spreadsheets with validation
- **Endpoint Security Tracking**: Track Elastic Agent and HX agent deployment status
- **IP Lookup**: Single and bulk IP lookup across the IPAM database
- **Interface Standardization**: Consistent network interface naming

### Collaboration
- **Message Board**: Team communication with channels, threads, and replies
- **Real-time Notifications**: Live Server-Sent Events (SSE) for investigation updates and assignments
- **Resource Directory**: Shared bookmarks, tools, and reference materials organized by category

### Export & Reporting
- **Multi-Format Export**: Generate investigation reports as PDF, DOCX, XLSX, or CSV
- **Customizable Reports**: Select sections, investigations, and detail level
- **Evidence-Grounded Reports**: Reports include only evidence tied to the selected cases, with provenance, and an optional analyst-reviewed AI brief

### Analytics
- **Dashboard**: What is happening, what needs focus, and who needs support: a status strip, stale investigations, intel request tracking, workload by analyst, and work without an owner
- **Trend Analysis**: Investigation trends over 7/14/30/90 day windows
- **Team Metrics**: Per-analyst workload and resolution statistics
- **Rule Analytics**: Rule counts by type, source, severity, and status

### Administration
- **User Management**: Create, edit, deactivate analysts; admin role assignment; password resets
- **User Registration**: Self-service registration with admin approval workflow
- **Audit Log**: Full audit trail of all administrative actions with filtering and stats
- **Database Management**: Health monitoring, SQL backup/restore, database clearing
- **System Info**: Runtime details, active sessions, database size
- **Theme Customization**: Dark/light mode with customizable accent colors
- **Rule Repository Management**: Configure and monitor the rule distribution server

### UI/UX
- **Dark & Light Themes**: Professional dark theme (default) with full light mode support
- **Responsive Design**: Works on desktop and tablet devices
- **Keyboard Shortcuts**: Global search (Ctrl+K), navigation shortcuts
- **Drag & Drop**: Timeline reordering, file uploads
- **Glassmorphism Login**: Branded login page with animated particle effects
- **Error Boundaries**: Graceful error handling with recovery options
- **Draggable Notifications**: Toast notifications with position persistence

## 🛠️ Tech Stack

### Backend
- **FastAPI** 0.115.6 — Modern async Python web framework
- **PostgreSQL** 15 — Relational database with JSONB and full-text search
- **Psycopg2** — PostgreSQL adapter for Python
- **Pydantic** — Data validation using Python type annotations
- **Uvicorn** — ASGI server
- **ReportLab / python-docx / openpyxl** — Report generation (PDF, DOCX, XLSX)
- **PyYAML / TOML** — Rule file parsing

### Frontend
- **React** 18.3.1 — UI library
- **Vite** 6.0 — Build tooling
- **TailwindCSS** 3.4 — Utility-first CSS
- **TanStack React Query** v5 — Server state management
- **React Router** 7.1 — Client-side routing
- **@dnd-kit** — Drag-and-drop toolkit
- **React Force Graph** — 3D/2D graph visualizations
- **Recharts** — Charting library
- **Axios** — HTTP client
- **React Hot Toast** — Toast notifications
- **date-fns** — Date utilities
- **React Icons** — Icon library (Feather, Heroicons)

### Infrastructure
- **Docker** & **Docker Compose** — Container orchestration
- **Nginx** — Reverse proxy with TLS termination
- **OpenSSL** — Auto-generated self-signed certificates

## 📦 Prerequisites

- **Docker Desktop** 20.10+ (Windows/Mac) or **Docker Engine** 20.10+ (Linux)
- **Docker Compose** 2.0+
- **RAM**: 4GB minimum (8GB recommended)
- **Disk Space**: 5GB free minimum

### Installing Docker

#### Windows
1. Download [Docker Desktop for Windows](https://www.docker.com/products/docker-desktop)
2. Run the installer and restart
3. Verify: `docker --version && docker-compose --version`

#### macOS
1. Download [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop)
2. Drag to Applications and launch
3. Verify: `docker --version && docker-compose --version`

#### Linux (Ubuntu/Debian)
```bash
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo apt-get install docker-compose-plugin
sudo usermod -aG docker $USER && newgrp docker
```

## 🚀 Installation

### Step 1: Download and Navigate

```powershell
cd "path\to\investigation_system_v2"
```

### Step 2: Configure Environment (Optional)

```powershell
# Copy template if available, or create .env
Copy-Item .env.example .env
```

**Default settings** (work out of the box):
```env
POSTGRES_DB=investigations
POSTGRES_USER=postgres
POSTGRES_PASSWORD=postgres
POSTGRES_PORT=5432
BACKEND_PORT=8000
FRONTEND_PORT=3000
FRONTEND_HTTP_PORT=3080
SSL_HOSTNAME=metis
```

### Step 3: Build and Start

```powershell
# Build all containers (first run takes 5-10 minutes)
docker-compose up -d --build

# Monitor startup
docker-compose logs -f
```

**Wait for these messages:**
- ✅ `investigation-db | database system is ready to accept connections`
- ✅ `investigation-backend | Application startup complete`
- ✅ `investigation-frontend | Self-signed certificate generated!`

### Step 4: Access the Application

| URL | Description |
|-----|-------------|
| `https://localhost:3000` | Application (HTTPS) |
| `http://localhost:3080` | HTTP redirect → HTTPS |
| `http://localhost:8000/docs` | API Documentation (Swagger) |
| `http://localhost:8000/redoc` | API Documentation (ReDoc) |
| `http://localhost:8000/api/health` | Health check |

> **Note**: Your browser will show a certificate warning for the self-signed cert. Click **Advanced** → **Proceed** to continue.

## ⚙️ Configuration

### Environment Variables

All configuration is in the `.env` file:

```env
# Database
POSTGRES_DB=investigations          # Database name
POSTGRES_USER=postgres              # Database user
POSTGRES_PASSWORD=postgres          # Database password (change in production!)
POSTGRES_PORT=5432                  # Database port

# Application Ports
BACKEND_PORT=8000                   # Backend API port
FRONTEND_PORT=3000                  # HTTPS port (maps to container 443)
FRONTEND_HTTP_PORT=3080             # HTTP redirect port (maps to container 80)

# SSL
SSL_HOSTNAME=metis          # Certificate Common Name / hostname

# External data source connection targets are managed by administrators in
# Admin Settings > External Data Sources > Trusted Connection Targets. Add and
# approve IPs, CIDRs, or hostnames there; changes take effect without restart.
```

### Port Changes

```env
# Example: Use different ports
FRONTEND_PORT=443
FRONTEND_HTTP_PORT=80
BACKEND_PORT=8001
```

Then rebuild: `docker-compose down && docker-compose up -d --build`

## 🔒 HTTPS / SSL

METIS runs on HTTPS by default with an auto-generated self-signed certificate.

### How It Works

1. On first startup, the frontend container checks for `/etc/nginx/ssl/nginx.crt`
2. If no certificate exists, OpenSSL generates a self-signed cert (valid 365 days)
3. The certificate persists in the `investigation-ssl-certs` Docker volume across restarts and rebuilds
4. HTTP requests on port 3080 automatically redirect to HTTPS on port 3000

### Replacing with a Real Certificate

To use a trusted certificate (e.g., from your org's CA or Let's Encrypt):

```powershell
# Copy your certificate and key into the running container
docker cp your-cert.crt investigation-frontend:/etc/nginx/ssl/nginx.crt
docker cp your-cert.key investigation-frontend:/etc/nginx/ssl/nginx.key

# Restart to apply
docker restart investigation-frontend
```

Or bind-mount a host directory in `docker-compose.yml`:
```yaml
frontend:
  volumes:
    - ./ssl:/etc/nginx/ssl   # Replace the named volume with a bind mount
```

### Viewing Certificate Info

```powershell
docker exec investigation-frontend openssl x509 -in /etc/nginx/ssl/nginx.crt -noout -subject -enddate
```

## 🔐 First Time Setup

### 1. Default Login

There is no built-in default password. The admin account is seeded on first
startup from your `.env`:

```
Email:    value of ADMIN_EMAIL   (default: admin@metis.local)
Password: value of ADMIN_PASSWORD
```

Retrieve the configured password with:

```powershell
Select-String -Path .env -Pattern '^ADMIN_PASSWORD='
```

If `ADMIN_PASSWORD` was unset at first startup, a random one was generated and
written to `/app/data/initial-admin-password.txt` (mode 0600) inside the
backend container. Read it, log in, change the password, then delete the file:

```powershell
docker exec investigation-backend cat /app/data/initial-admin-password.txt
docker exec investigation-backend rm /app/data/initial-admin-password.txt
```

⚠️ You will be **required** to change this password on first login.

### 1a. Lost the admin password?

Reset it from the terminal. You are prompted for the new password, so it never
lands in shell history:

```powershell
docker exec -it investigation-backend python reset_admin_password.py
```

To have one generated and printed once instead:

```powershell
docker exec -it investigation-backend python reset_admin_password.py --generate
```

This unlocks the account, clears failed-login lockout, signs out existing
sessions, and requires a password change at next login. Use `--email` to target
a different admin, and `--help` for all options.

Note that the seed runs **only once** — editing `ADMIN_PASSWORD` in `.env`
afterwards does not change an existing account. Use the command above.

### 2. Create Additional Users

**Option A: Admin creates users**
1. Go to **Admin Settings** → **User Management**
2. Click **Create User** with name, email, team, and optional password
3. New users log in and are prompted to change their password

**Option B: Self-registration**
1. New users click **Request Access** on the login page
2. Fill in registration details
3. An admin approves the request in **Admin Settings** → **User Management** → **Approvals**

## 📖 Usage

### Starting / Stopping

```powershell
# Start
docker-compose up -d

# Stop (data preserved)
docker-compose down

# Stop and delete all data
docker-compose down -v

# Restart
docker-compose restart

# View logs
docker-compose logs -f
docker-compose logs backend --tail 50
```

### Rebuilding After Changes

```powershell
docker-compose down
docker-compose up -d --build --no-cache
```

## 📡 Rule Repository

The Rule Repository serves detection rules over HTTP in native tool formats. External tools can fetch rules directly from METIS.

### Enabling

1. Go to **Admin Settings** → **Rule Repo** tab
2. Toggle **Enabled**
3. Choose authentication mode (Open or API Key)
4. Enable/disable specific formats

### Endpoints

| URL | Format | Consumer |
|-----|--------|----------|
| `/repo/manifest.json` | JSON | Index of all formats with rule counts |
| `/repo/suricata/all.rules` | Text | Suricata / Snort / Security Onion |
| `/repo/elastic/rules.ndjson` | NDJSON | Elastic Security |
| `/repo/sigma/rules.zip` | ZIP (YAML) | Sigma CLI / sigmac |
| `/repo/sigma/{name}.yml` | YAML | Individual Sigma rule |
| `/repo/yara/all.yar` | Text | YARA scanner |
| `/repo/splunk/savedsearches.conf` | INI | Splunk |

### Integration Examples

**Security Onion / suricata-update:**
```yaml
# In /etc/suricata-update/update.yaml
sources:
  metis:
    url: https://your-server:3000/repo/suricata/all.rules
```

**Elastic Security:**
```bash
curl -H "X-API-Key: YOUR_KEY" https://your-server:3000/repo/elastic/rules.ndjson | \
  curl -X POST "https://elastic:9200/_security/detection_engine/rules/_import" \
    -H "Content-Type: application/x-ndjson" --data-binary @-
```

**YARA:**
```bash
yara <(curl -s https://your-server:3000/repo/yara/all.yar) /path/to/scan
```

### API Key Authentication

When auth mode is set to **API Key**, consumers must provide the key via:
- Header: `X-API-Key: tmr_...`
- Query parameter: `?api_key=tmr_...`

Generate keys in **Admin Settings** → **Rule Repo** → **API Keys**.

## 📚 API Reference

### Authentication
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/auth/login` | Log in |
| `POST` | `/api/auth/logout` | Log out |
| `GET` | `/api/auth/me` | Current user info |
| `POST` | `/api/auth/register` | Self-register |
| `POST` | `/api/auth/change-password` | Change password |
| `GET` | `/api/auth/pending-registrations` | List pending registrations (admin) |
| `POST` | `/api/auth/approve-registration/{id}` | Approve registration (admin) |
| `POST` | `/api/auth/reject-registration/{id}` | Reject registration (admin) |

### Investigations
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/investigations` | List investigations (with filters) |
| `POST` | `/api/investigations` | Create investigation |
| `GET` | `/api/investigations/{id}` | Get investigation details |
| `PUT` | `/api/investigations/{id}` | Update investigation |
| `DELETE` | `/api/investigations/{id}` | Delete investigation |
| `POST` | `/api/investigations/bulk-lock` | Bulk lock/unlock |
| `POST` | `/api/investigations/{id}/assignment-response` | Accept/decline assignment |

### Comments & Attachments
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET/POST` | `/api/investigations/{id}/comments` | Investigation comments |
| `PUT/DELETE` | `/api/comments/{id}` | Edit/delete comment |
| `GET/POST` | `/api/investigations/{id}/attachments` | Investigation attachments |
| `GET` | `/api/attachments/{id}/download` | Download attachment |
| `GET/POST` | `/api/attachments/{id}/comments` | Attachment comments |

### Timeline
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/investigations/{id}/timeline` | Get timeline events |
| `POST` | `/api/investigations/{id}/timeline/reorder` | Reorder timeline |
| `GET` | `/api/investigations/{id}/timeline/export` | Export timeline |
| `GET` | `/api/investigations/{id}/status-history` | Status change history |

### Security Rules
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/rules` | List rules (with filters) |
| `POST` | `/api/rules` | Create rule |
| `GET/PUT/DELETE` | `/api/rules/{id}` | Get/update/delete rule |
| `POST` | `/api/rules/bulk-delete` | Bulk delete rules |
| `POST` | `/api/rules/import` | Import rules from file |
| `GET` | `/api/rules/export` | Export rules |
| `GET` | `/api/rules/analytics` | Rule analytics |
| `GET/POST` | `/api/rules/{id}/notes` | Rule notes |
| `GET/POST` | `/api/rules/{id}/correlations` | Rule correlations |
| `GET` | `/api/rules/{id}/suggestions` | Auto-suggested correlations |
| `GET` | `/api/rules/{id}/history` | Rule edit history |
| `GET/POST` | `/api/rules/{id}/attachments` | Rule attachments |
| `GET/POST/DELETE` | `/api/rules/{id}/investigations` | Rule-investigation links |

### Rule Repositories (External Sources)
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET/POST` | `/api/rule-repositories` | List/create repositories |
| `GET/PUT/DELETE` | `/api/rule-repositories/{id}` | Manage repository |
| `POST` | `/api/rule-repositories/{id}/sync` | Sync rules from source |
| `POST` | `/api/rule-repositories/preview` | Preview before sync |

### Correlations
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/correlations/iocs` | IOC correlation analysis |
| `GET` | `/api/correlations/campaigns` | Campaign detection |
| `GET` | `/api/correlations/assets` | Asset overlap analysis |
| `GET` | `/api/correlations/analytics` | Correlation analytics |
| `GET` | `/api/correlations/mitre-heatmap` | MITRE ATT&CK heatmap |
| `GET` | `/api/correlations/rule-effectiveness` | Rule effectiveness |
| `GET` | `/api/correlations/report` | Correlation report |
| `GET` | `/api/correlations/report/export` | Export report |

### IPAM
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET/POST` | `/api/ipam` | List/create entries |
| `PUT/DELETE` | `/api/ipam/{id}` | Update/delete entry |
| `GET` | `/api/ipam/locations` | Network locations |
| `GET` | `/api/ipam/lookup-ip` | Single IP lookup |
| `POST` | `/api/ipam/lookup-ips` | Bulk IP lookup |
| `POST` | `/api/ipam/import` | Import from Excel |
| `GET` | `/api/ipam/export` | Export to Excel |
| `PUT` | `/api/ipam/bulk-update` | Bulk update entries |

### Message Board
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET/POST` | `/api/board/channels` | List/create channels |
| `PUT/DELETE` | `/api/board/channels/{id}` | Update/delete channel |
| `GET` | `/api/board/channels/{id}/threads` | List threads |
| `GET/POST` | `/api/board/threads` | Get/create threads |
| `PUT/DELETE` | `/api/board/threads/{id}` | Update/delete thread |
| `POST` | `/api/board/replies` | Post reply |
| `GET` | `/api/board/stats` | Board statistics |

### Resources
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET/POST` | `/api/resources` | List/create resources |
| `GET/PUT/DELETE` | `/api/resources/{id}` | Manage resource |
| `GET` | `/api/resources/categories` | Resource categories |

### Export Reports
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/investigations/export/preview` | Preview export |
| `POST` | `/api/investigations/export/pdf` | Export as PDF |
| `POST` | `/api/investigations/export/docx` | Export as DOCX |
| `POST` | `/api/investigations/export/xlsx` | Export as XLSX |
| `POST` | `/api/investigations/export/csv` | Export as CSV |

### Analytics & Search
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/analytics/summary` | Analytics dashboard data |
| `GET` | `/api/knowledge-graph` | Knowledge graph data |
| `GET` | `/api/search/global?q={query}` | Global search (Ctrl+K) |
| `GET` | `/api/contextual-suggestions` | Contextual field suggestions |
| `POST` | `/api/investigations/similar` | Find similar investigations |

### Administration
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET/POST` | `/api/analysts` | List/create analysts |
| `PUT/DELETE` | `/api/analysts/{id}` | Update/delete analyst |
| `POST` | `/api/analysts/{id}/reset-password` | Reset analyst password |
| `GET` | `/api/admin/audit-log` | Audit log entries |
| `GET` | `/api/admin/audit-log/stats` | Audit log statistics |
| `GET` | `/api/admin/system-info` | System information |
| `GET/PUT` | `/api/admin/repo/config` | Rule repo configuration |
| `GET/POST/DELETE` | `/api/admin/repo/api-keys` | Repo API key management |
| `GET` | `/api/admin/repo/stats` | Repo access statistics |
| `GET` | `/api/admin/repo/access-log` | Repo access log |

### System
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Service health check |
| `GET` | `/api/database/health` | Database health metrics |
| `GET` | `/api/database/export` | Export database (SQL dump) |
| `POST` | `/api/database/import` | Import database |
| `POST` | `/api/database/clear` | Clear database |
| `GET` | `/api/notifications/stream` | SSE notification stream |

### Rule Repository (Public)
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/repo/manifest.json` | Repository manifest |
| `GET` | `/repo/suricata/{filename}` | Suricata rules |
| `GET` | `/repo/elastic/rules.ndjson` | Elastic NDJSON rules |
| `GET` | `/repo/sigma/rules.zip` | Sigma rules ZIP |
| `GET` | `/repo/sigma/{name}.yml` | Individual Sigma rule |
| `GET` | `/repo/yara/{filename}` | YARA rules |
| `GET` | `/repo/splunk/{filename}` | Splunk saved searches |

## 🏗️ Container Architecture

The application runs in three Docker containers plus persistent volumes:

```
┌─────────────────────────────────────────────────────┐
│                    Docker Host                       │
│                                                     │
│  ┌─────────────────────┐  ┌──────────────────────┐  │
│  │   investigation-    │  │  investigation-       │  │
│  │   frontend (Nginx)  │  │  backend (FastAPI)    │  │
│  │                     │  │                       │  │
│  │  :443 ← HTTPS       │  │  :8000 ← API         │  │
│  │  :80  → redirect    │──│                       │  │
│  │                     │  │                       │  │
│  │  SSL auto-gen certs │  │  Session auth         │  │
│  └─────────────────────┘  └───────────┬──────────┘  │
│                                       │              │
│                           ┌───────────▼──────────┐  │
│                           │  investigation-db     │  │
│                           │  (PostgreSQL 15)      │  │
│                           │                       │  │
│                           │  :5432                │  │
│                           └───────────────────────┘  │
│                                                     │
│  Volumes:                                           │
│  • investigation-postgres-data (database)           │
│  • investigation-ssl-certs (TLS certificates)       │
└─────────────────────────────────────────────────────┘
```

| Container | Image | Ports | Purpose |
|-----------|-------|-------|---------|
| `investigation-frontend` | Nginx + React | 443 (HTTPS), 80 (redirect) | Static files, reverse proxy, TLS |
| `investigation-backend` | Python + FastAPI | 8000 | REST API, business logic |
| `investigation-db` | PostgreSQL 15 | 5432 | Data persistence |

## 📁 Project Structure

```
investigation_system_v2/
├── docker-compose.yml              # Container orchestration
├── .env                            # Environment variables
├── README.md                       # Project documentation
├── INSTALL.md                      # Installation guide
│
├── docker/                         # Docker & infrastructure
│   ├── Dockerfile.backend          # Backend container image
│   ├── Dockerfile.frontend         # Frontend container image (with SSL)
│   ├── nginx.conf                  # Nginx reverse proxy config
│   ├── ssl-entrypoint.sh           # Auto SSL certificate generation
│   └── init-db.sql                 # Database schema initialization
│
├── backend/
│   ├── main.py                     # FastAPI routes & endpoints
│   ├── database.py                 # PostgreSQL operations
│   ├── models.py                   # Pydantic data models
│   ├── auth.py                     # Session & password management
│   ├── db_management.py            # Backup/restore utilities
│   ├── requirements.txt            # Python dependencies
│   └── tests/                      # Test suite
│       ├── conftest.py
│       ├── test_auth.py
│       ├── test_database.py
│       └── test_endpoints.py
│
├── frontend/
│   ├── index.html                  # Entry HTML
│   ├── package.json                # Node dependencies
│   ├── vite.config.js              # Vite build config
│   ├── tailwind.config.js          # Tailwind config
│   ├── postcss.config.js           # PostCSS config
│   ├── public/
│   │   └── assets/
│   │       └── metis-logo.svg      # Owl logo
│   └── src/
│       ├── App.jsx                 # Main app with routing
│       ├── main.jsx                # React entry point
│       ├── index.css               # Global styles & animations
│       ├── api/
│       │   └── client.js           # Axios HTTP client & API functions
│       ├── contexts/
│       │   ├── AuthContext.jsx      # Authentication state
│       │   └── ThemeContext.jsx     # Dark/light theme state
│       ├── stores/
│       │   └── appStore.js         # Zustand store (search state)
│       ├── utils/
│       │   └── ipam.js             # IPAM/subnet utilities
│       └── components/
│           ├── admin/              # Administration
│           │   ├── AdminSettings.jsx
│           │   ├── UserManagement.jsx
│           │   ├── DatabaseManagement.jsx
│           │   ├── AuditLog.jsx
│           │   ├── SystemInfo.jsx
│           │   ├── SessionSettings.jsx
│           │   ├── ThemeCustomization.jsx
│           │   └── RuleRepository.jsx
│           ├── analytics/          # Dashboards & reporting
│           │   ├── Dashboard.jsx
│           │   ├── Analytics.jsx
│           │   └── ExportReports.jsx
│           ├── auth/               # Authentication UI
│           │   ├── LoginPage.jsx
│           │   ├── LoginModal.jsx
│           │   └── RegistrationModal.jsx
│           ├── collaboration/      # Team tools
│           │   ├── MessageBoard.jsx
│           │   └── ResourceDirectory.jsx
│           ├── common/             # Shared components
│           │   ├── ErrorBoundary.jsx
│           │   ├── GlobalSearch.jsx
│           │   ├── NotificationToast.jsx
│           │   ├── ChangePasswordModal.jsx
│           │   └── SessionTimeoutWarning.jsx
│           ├── investigations/     # Investigation management
│           │   ├── InvestigationForm.jsx
│           │   ├── InvestigationList.jsx
│           │   ├── InvestigationView.jsx
│           │   ├── InvestigationGraphPreview.jsx
│           │   ├── SimilarInvestigationsAlert.jsx
│           │   ├── ContextualSuggestions.jsx
│           │   ├── StatusHistory.jsx
│           │   └── Timeline.jsx
│           ├── ipam/               # IP Address Management
│           │   ├── IPAM.jsx
│           │   ├── IPAMLookup.jsx
│           │   ├── IPAMTopology.jsx
│           │   └── SubnetCalculator.jsx
│           └── security/           # Detection & correlation
│               ├── SecurityRules.jsx
│               ├── CorrelationHub.jsx
│               └── KnowledgeGraph.jsx
│
└── scripts/
    ├── seed_investigations.py      # Sample data seeder
    └── test_data/                  # Sample import data
        ├── ACAS_Scans/
        └── IPAM/
```

## 💾 Backup & Recovery

### Manual Backup

**Via UI:**
1. Navigate to **Admin Settings** → **Database**
2. Click **Export Database** to download a SQL dump

**Via command line:**
```powershell
docker exec investigation-db pg_dump -U postgres investigations > backup_$(Get-Date -Format 'yyyyMMdd').sql
```

### Restore from Backup

**Via UI:**
1. Navigate to **Admin Settings** → **Database**
2. Click **Import Database**
3. Upload your `.sql` backup file

**Via command line:**
```powershell
docker cp backup.sql investigation-db:/tmp/backup.sql
docker exec -i investigation-db psql -U postgres investigations < backup.sql
```

### Automated Backup (Optional)

Add to Windows Task Scheduler or cron:
```powershell
docker exec investigation-db pg_dump -U postgres investigations > "C:\Backups\inv_$(Get-Date -Format 'yyyyMMdd_HHmmss').sql"
```

### Data Persistence

All data lives in Docker volumes:
- **`investigation-postgres-data`** — Database files
- **`investigation-ssl-certs`** — TLS certificates

These persist across container restarts and rebuilds. To completely reset:
```powershell
docker-compose down -v    # Deletes ALL data including database
docker-compose up -d --build
```

## 🔧 Troubleshooting

### Containers Won't Start

```powershell
docker-compose logs backend    # Check for Python errors
docker-compose logs frontend   # Check for Nginx/SSL errors
docker-compose logs postgres   # Check for database errors
docker-compose ps              # Check container health status
```

### Database Connection Errors

```powershell
docker-compose restart postgres
docker-compose ps              # Wait for "healthy" status
docker-compose restart backend
```

### Certificate Issues

```powershell
# Regenerate certificate
docker exec investigation-frontend rm /etc/nginx/ssl/nginx.crt /etc/nginx/ssl/nginx.key
docker restart investigation-frontend

# Check certificate info
docker exec investigation-frontend openssl x509 -in /etc/nginx/ssl/nginx.crt -noout -text
```

### Browser Shows "Not Secure"

This is expected with self-signed certificates. Options:
1. Click **Advanced** → **Proceed** in the browser
2. Import the certificate into your OS/browser trust store
3. Replace with a real certificate (see [HTTPS / SSL](#https--ssl))

### Port Already in Use

Edit `.env` to change ports:
```env
FRONTEND_PORT=8443
FRONTEND_HTTP_PORT=8080
BACKEND_PORT=8001
```

### Frontend Not Loading

```powershell
docker-compose build frontend --no-cache
docker-compose up -d frontend
```

### Login Not Working After HTTPS Upgrade

Clear browser cookies for the site. The `Secure` cookie flag requires HTTPS — cookies set over HTTP won't be sent.

## ⚡ Performance

### Backend
- PostgreSQL connection pooling
- Full-text search with materialized CTEs
- Indexed queries on all primary lookup fields
- Gzip compression via Nginx
- Response caching headers for static assets

### Frontend
- Vite production build with minification and tree-shaking
- React Query caching with configurable stale times
- Code splitting with lazy loading
- 1-year cache headers for static assets
- Gzip compression for JS/CSS/JSON

## 🛡️ Security

- **HTTPS by default** with auto-generated TLS certificates
- **HSTS header** (Strict-Transport-Security)
- **Secure cookies** (HttpOnly, Secure, SameSite=Lax)
- **Input sanitization** on all user inputs
- **SQL injection prevention** via parameterized queries
- **XSS protection** headers (X-Content-Type-Options, X-Frame-Options, X-XSS-Protection)
- **Session-based authentication** with 24-hour expiry
- **Password policy** enforcement (8+ chars, mixed case, digits, special chars)
- **Admin approval** required for new user registrations
- **Audit logging** of all administrative actions
- **API key authentication** for rule repository (SHA-256 hashed storage)
- **File upload validation** with size limits (50MB)
- **CORS configuration** for API security

## 📋 Version History

- **v2.8.0** (December 2026)
  - **Missions**: shared or restricted workspaces that link existing investigations, hunts, and IPAM assets without copying them
  - **Evidence-grounded reports**: selection-scoped evidence with provenance, an optional analyst-reviewed AI brief, and Markdown rendered properly in exported comments
  - **Dashboard** rebuilt around what is happening, what needs focus, and who needs support: status strip, stale investigations, intel request tracking, workload by analyst, and work without an owner; SLA Breaches panel removed
  - Campaign clusters and C2 beaconing candidates moved to Correlation Hub
  - **AI reliability**: the enable setting fails closed, a readiness status is reported, clear error messages reach the user, chat streams always end cleanly, a provider that is down at startup is kept and retried, and provider calls share one concurrency limit
  - **AI follow-ups** on a case: refresh the briefing after new evidence, extract IOCs after text edits, and draft a closing summary for review
  - **Editable AI prompts** in Admin Settings, with test, compare, history, and reset to the original
  - AI job log, rule tuning candidates from analyst feedback, and a trusted-target check for internal AI provider addresses
  - Numbered database migrations (`backend/migrations`), a fix for IPAM statistics on populated inventories, and a complete import table configuration
  - Version shown in Admin Settings → System now comes from one place (`backend/version.py`), with this history
  - Illustrated user guide published as the project Wiki

- **v2.7.0** (February 2026)
  - **Contextual Suggestions — Token-First Multi-Datasource Redesign**
    - Rewrote ContextualSuggestions component with token-first grouping: results organised by extracted indicator (IP, MITRE technique, CVE, hostname, keyword, VLAN, device type) rather than by datasource
    - Extended contextual search to 7 datasources: IPAM, Security Rules, Elasticsearch, Investigations, Comments, Board Threads, Security Resources
    - Added 4 new database search methods: `contextual_search_investigations`, `contextual_search_comments`, `contextual_search_board`, `contextual_search_resources`
    - Source-origin badges on each result card showing which datasource matched
    - Token filter pill bar for multi-indicator input with per-token hit counts
    - Per-datasource toggle icons for showing/hiding specific sources
    - Elasticsearch results matched back to extracted tokens via content scanning
    - Added contextual suggestions to investigation comment fields (InvestigationView)
    - Detailed backend logging: token extraction summary, per-datasource result counts, query timing
    - Detailed frontend logging: search lifecycle, stale request detection, result distribution
    - Fixed stale API response shape for empty/short input (now returns all 7 datasource keys + extracted tokens)
    - Removed unused icon imports; updated backend docstrings

- **v2.6.0** (February 2026)
  - Project restructured into feature-based directory layout
  - Docker/infrastructure files moved to `docker/` directory
  - Frontend components organized into `admin/`, `analytics/`, `auth/`, `collaboration/`, `common/`, `investigations/`, `ipam/`, `security/` feature modules
  - Dead code audit: removed unused imports, dead methods, orphan files, and unreferenced exports
  - Fixed GlobalSearch saved searches store bug
  - Cleaned Zustand store to only active state slices
  - Consolidated shared components into `components/common/`
  - Configurable session timeout for admin users

- **v2.5.0** (February 2026)
  - HTTPS/SSL with auto-generated certificates
  - Rule Repository distribution server (Suricata, Elastic, Sigma, YARA, Splunk)
  - Rule Repository admin UI with API key management and access logging
  - Nginx TLS termination with HTTP→HTTPS redirect
  - Secure cookie flag on all sessions

- **v2.4.0** (February 2026)
  - METIS branding with custom owl-of-wisdom logo
  - Redesigned login page with glassmorphism and particle effects
  - Security Rules engine with multi-format support
  - Rule Repositories with auto-sync (ET Suricata, SigmaHQ, Elastic)
  - Rule correlations and auto-suggestions
  - Correlation Hub with MITRE ATT&CK heatmap
  - Message Board for team collaboration
  - Resource Directory
  - Export reports (PDF, DOCX, XLSX, CSV)
  - Knowledge Graph enhancements
  - User registration with admin approval

- **v2.0.0** (December 2025)
  - Initial production release
  - Investigation management with timeline
  - IPAM system
  - Analytics dashboard
  - Knowledge graph visualization
  - Database management
  - Docker containerization

## 📞 Support

1. Check the [Troubleshooting](#troubleshooting) section
2. Review container logs: `docker-compose logs`
3. Browse API docs: `https://localhost:3000/api/docs` (proxied) or `http://localhost:8000/docs` (direct)

## 📄 License

Internal Use Only — Proprietary Software

---

**METIS** — *Wisdom in Defense*
