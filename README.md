# METIS

Security investigation platform for case management, threat hunting, IPAM and network topology, MITRE ATT&CK mapping, detection engineering, and AI-assisted analysis.

![METIS login](docs/assets/login.png)

## Features

- **Investigations**: case records with IOCs, findings, evidence, attachments, timeline, status history, and MITRE technique mapping
- **Missions**: shared or restricted workspaces linking investigations, hunts, and IPAM assets
- **Hunt Ops**: hypothesis-driven hunts with phases, evidence, data sources, and reusable templates
- **IPAM and Topology**: asset inventory, subnets, VLANs, discovery scans, Excel import/export, and a 3D topology view
- **Detection Engineering**: Sigma, Suricata, YARA, Elastic, and Splunk rules with simulation, feedback-driven tuning, and a rule distribution server
- **Correlation Hub and Knowledge Graph**: campaign clustering by shared IOCs, tags, and systems; relationship graph across cases, actors, and assets
- **MITRE ATT&CK**: matrix, coverage view, threat actors, and intel reports
- **AI assistant**: tool-calling agent with briefings, IOC extraction, report drafting, and confirmation-gated write actions
- **Collaboration**: message board, resource directory, and intel (RFI) requests
- **Analytics and Reports**: dashboards, drill-downs, and PDF, DOCX, XLSX, and CSV export
- **Administration**: users, sessions, audit log, integrations, AI settings, and webhooks

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React 18, Vite 6, TailwindCSS 3 |
| Database | PostgreSQL 15 |
| Deployment | Docker Compose, Nginx (TLS termination) |

## Quick Start

Requires Docker with Docker Compose.

```powershell
git clone https://github.com/dead42/METIS.git
cd METIS
Copy-Item .env.example .env      # Linux/macOS: cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD and ADMIN_PASSWORD (both required)
docker-compose up -d --build
```

Open <https://localhost:3000> and accept the self-signed certificate warning. HTTP on port 3080 redirects to HTTPS. The backend is not published to the host by default.

### First login

The administrator account is created once from `ADMIN_EMAIL` (default `admin@metis.local`) and `ADMIN_PASSWORD` in `.env`. A password change is required at first login. If `ADMIN_PASSWORD` was not set, a random password is written to `/app/data/initial-admin-password.txt` in the backend container.

To reset a lost administrator password:

```bash
docker exec -it investigation-backend python reset_admin_password.py --generate
```

## Configuration

All settings are environment variables in `.env`; see `.env.example` for the full list.

| Variable | Purpose |
|---|---|
| `POSTGRES_PASSWORD` | Database password (required) |
| `ADMIN_PASSWORD` | Initial administrator password (required) |
| `ADMIN_EMAIL` | Administrator login (default `admin@metis.local`) |

Source code is baked into the images. After changing backend or frontend code, rebuild and recreate:

```bash
docker-compose build backend frontend
docker-compose up -d --no-deps --force-recreate backend frontend
```

For production, replace the self-signed certificate with one issued by your CA.

## Architecture

| Container | Role |
|---|---|
| `investigation-frontend` | Nginx serving the React app and proxying `/api` to the backend over HTTPS |
| `investigation-backend` | FastAPI application |
| `investigation-db` | PostgreSQL database (`investigations`) |

```
backend/     FastAPI application, database layer, services, migrations, tests
frontend/    React application
docker/      Container build files and database initialization
docs/        Documentation source
```

## Backup and Recovery

```bash
docker exec investigation-db pg_dump -U postgres investigations > backup.sql
docker exec -i investigation-db psql -U postgres -d investigations < backup.sql
```

## Troubleshooting

- **Containers not starting**: run `docker-compose logs backend` and confirm the required `.env` values are set.
- **Certificate warning**: expected with the self-signed certificate.
- **Changes not visible**: source is baked into images; rebuild and recreate the affected container.

## Security

- Session authentication with Secure, HttpOnly, SameSite=Lax cookies, CSRF protection, and HSTS
- Parameterized SQL, bcrypt password hashing, and a password policy
- Admin approval for new registrations and a full audit log
- SHA-256 hashed API keys and validated file uploads (50 MB limit)

## Documentation

- [INSTALL.md](INSTALL.md): detailed installation steps
- [Wiki](https://github.com/dead42/METIS/wiki): illustrated user guide
- [Published guide](https://dead42.github.io/METIS-docs/)
- [CHANGELOG.md](CHANGELOG.md): release history

## License

Internal Use Only. Proprietary Software.
