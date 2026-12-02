---
layout: guide
title: Maintain METIS
section: Operations
summary: Preserve your deployment data and keep the running containers current.
outline:
  - { title: Back up, id: back-up }
  - { title: Update, id: update }
  - { title: Troubleshoot, id: troubleshoot }
---

## Back up

Preserve PostgreSQL, separately protect the encryption key and deployment configuration, and test restoration in an isolated environment. Do not use `docker compose down -v` to restart METIS: `-v` can remove the project's named volumes.

## Update

After backing up, pull the intended repository revision and run:

```sh
docker compose --env-file .env.local up -d --build
docker compose --env-file .env.local ps
```

Source changes are built into the images. Confirm the new backend and frontend are healthy.

## Troubleshoot

```sh
docker compose --env-file .env.local logs --tail 100 backend frontend postgres
```

Check the encryption key, database credentials, port availability, and certificate before changing the deployment. Review logs locally and remove sensitive details before sharing them.
