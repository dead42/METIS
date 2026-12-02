---
layout: guide
title: Install METIS
section: Getting started
summary: Run METIS with Docker Compose and sign in with the bootstrap administrator account.
outline:
  - { title: Prerequisites, id: prerequisites }
  - { title: Prepare the configuration, id: prepare-the-configuration }
  - { title: Start and sign in, id: start-and-sign-in }
---

## Prerequisites

You need Git, Docker Engine with Docker Compose v2 (or Docker Desktop), access to the private METIS repository, and enough free disk space for container images, evidence files, and PostgreSQL backups. By default the frontend uses host ports `3000` (HTTPS) and `3080` (HTTP); the backend and database have no published host ports.

## Prepare the configuration

Clone the repository and open its directory.

```sh
git clone https://github.com/dead42/METIS.git
cd METIS
```

Copy `.env.example` to `.env.local` (`cp .env.example .env.local` on Linux/macOS, or `Copy-Item .env.example .env.local` in PowerShell). Use `.env.local` for deployment secrets, not the tracked `.env`. Set strong, distinct values for `POSTGRES_PASSWORD` and `ADMIN_PASSWORD`, and set the bootstrap account's `ADMIN_EMAIL`.

Generate a Fernet-compatible encryption key and set `AUTH_TOKEN_KEY` in `.env.local` to the result. Keep the key stable across restarts and store a secure copy separately from database backups. Losing or replacing it can make previously encrypted credentials unreadable.

```sh
docker run --rm python:3.11-slim python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

## Start and sign in

Build and start the services, then check their status. The first startup may take several minutes while METIS initializes PostgreSQL and loads the packaged rule and ATT&CK catalogs.

```sh
docker compose --env-file .env.local up -d --build
docker compose --env-file .env.local ps
```

On the Docker host, open `https://localhost:3000` (or your configured HTTPS port). If accessing METIS from another computer, use the configured server hostname and a certificate trusted by your browser. The default certificate is self-signed; do not bypass certificate warnings on an unfamiliar server. Sign in with the bootstrap admin and complete the required password change.

Next: [Configure METIS](configure.md).
