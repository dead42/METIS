# Investigation System v2 - Installation & Deployment Guide

## Table of Contents
1. [System Requirements](#system-requirements)
2. [Quick Installation](#quick-installation)
3. [Detailed Installation](#detailed-installation)
4. [Production Deployment](#production-deployment)
5. [Configuration](#configuration)
6. [Backup & Recovery](#backup--recovery)
7. [Troubleshooting](#troubleshooting)

## System Requirements

### Minimum Requirements
- **CPU**: 2 cores
- **RAM**: 4GB
- **Disk Space**: 20GB free
- **OS**: Windows 10/11, macOS 10.15+, Ubuntu 20.04+, Debian 11+, RHEL 8+
- **Docker**: 20.10+ with Docker Compose 2.0+

### Recommended for Production
- **CPU**: 4+ cores
- **RAM**: 8GB+
- **Disk Space**: 50GB+ (SSD preferred)
- **Network**: Static IP address
- **Backup Storage**: Separate location for daily backups

## Quick Installation

### Prerequisites
Install Docker Desktop (includes Docker Compose):
- **Windows**: https://www.docker.com/products/docker-desktop
- **Mac**: https://www.docker.com/products/docker-desktop
- **Linux**: `curl -fsSL https://get.docker.com | sh`

### Installation Steps

```powershell
# 1. Navigate to project directory
cd "investigation system v2"

# 2. Create environment file
Copy-Item .env.example .env

# 3. Build and start
docker-compose up -d --build

# 4. Wait for startup (2-3 minutes)
docker-compose logs -f

# 5. Access application
# Frontend: http://localhost:3000
# API Docs: http://localhost:8000/docs
```

The bundled detection-rule catalog (60,038 rules) is loaded automatically on
first startup when the database has no security rules. Existing installations
with any rules are left unchanged; this seeding does not overwrite local edits.

Fresh databases also receive the packaged MITRE ATT&CK Enterprise catalog
(v20.0), including techniques, groups, software, mitigations, relationships,
and detection log-source mappings. The seed is included in the backend image,
so startup does not need network access. Existing ATT&CK catalogs are preserved;
ICS and Mobile are not included in the automatic seed because their identifiers
overlap Enterprise identifiers in the current database schema. MITRE's license
is included at `backend/MITRE_ATTACK_LICENSE.txt`.

### First Login
```
Email:    value of ADMIN_EMAIL    (default: admin@metis.local)
Password: value of ADMIN_PASSWORD (from your .env)
```
⚠️ You'll be required to change this password immediately.

Lost it? `docker exec -it investigation-backend python reset_admin_password.py`

## Detailed Installation

### Step 1: Install Docker

#### Windows
1. Download [Docker Desktop for Windows](https://www.docker.com/products/docker-desktop)
2. Run installer (`Docker Desktop Installer.exe`)
3. Enable WSL 2 integration when prompted
4. Restart computer
5. Verify installation:
   ```powershell
   docker --version
   docker-compose --version
   ```

#### macOS
1. Download [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop)
2. Drag `Docker.app` to Applications folder
3. Launch Docker Desktop from Applications
4. Wait for Docker icon in menu bar
5. Verify installation:
   ```bash
   docker --version
   docker-compose --version
   ```

#### Linux (Ubuntu/Debian)
```bash
# Update package index
sudo apt update

# Install prerequisites
sudo apt install -y ca-certificates curl gnupg lsb-release

# Add Docker's official GPG key
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg

# Set up repository
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# Install Docker
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

# Add user to docker group
sudo usermod -aG docker $USER
newgrp docker

# Verify
docker --version
docker compose version
```

### Step 2: Prepare Project

```powershell
# Navigate to project location
cd "C:\Path\To\investigation system v2"

# Verify files exist
dir

# Expected files:
# - docker-compose.yml
# - Dockerfile.backend
# - Dockerfile.frontend
# - .env.example
# - init-db.sql
# - nginx.conf
# - backend/ (folder)
# - frontend/ (folder)
```

### Step 3: Configure Environment

```powershell
# Copy template
Copy-Item .env.example .env

# Edit configuration (optional)
notepad .env
```

#### Environment Variables Explained

```env
# Database name (default: investigations)
POSTGRES_DB=investigations

# Database username (default: postgres)
POSTGRES_USER=postgres

# Database password (change for production!)
POSTGRES_PASSWORD=postgres

# Database port (internal, default: 5432)
POSTGRES_PORT=5432

# Web interface port (default: 3000)
FRONTEND_PORT=3000

# API port (default: 8000)
BACKEND_PORT=8000

# Environment mode
NODE_ENV=production
PYTHON_ENV=production
```

### Step 4: Build and Deploy

```powershell
# Build all containers (first time: 5-10 minutes)
docker-compose up -d --build

# Monitor startup logs
docker-compose logs -f

# Look for these success messages:
# postgres: "database system is ready to accept connections"
# backend: "Uvicorn running on http://0.0.0.0:8000"
# frontend: "start worker process"
```

### Step 5: Verify Installation

```powershell
# Check container status
docker-compose ps

# All containers should show "Up" and "healthy"

# Test frontend
Start-Process "http://localhost:3000"

# Test backend API
Start-Process "http://localhost:8000/docs"

# Check database
docker exec investigation-db psql -U postgres -c "\l"
```

### Step 6: Initial Setup

1. **Login**: Navigate to http://localhost:3000
2. **Credentials**: there is no built-in default password — the admin account is
   seeded from your `.env` on first startup:
  - Email: value of `ADMIN_EMAIL` (default: `admin@metis.local`)
   - Password: value of `ADMIN_PASSWORD`

   If `ADMIN_PASSWORD` was unset, a random password was generated and written to
   `/app/data/initial-admin-password.txt` (mode 0600) in the backend container:
   ```powershell
   docker exec investigation-backend cat /app/data/initial-admin-password.txt
   ```
   Delete that file after your first login.

   Lost it? Reset from the terminal (prompts for the new password):
   ```powershell
   docker exec -it investigation-backend python reset_admin_password.py
   ```
3. **Change Password**: Required on first login
4. **Create Users**: Go to Setup → Analyst Setup

## Production Deployment

### Production Server Setup

#### 1. Server Preparation

```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install Docker
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo usermod -aG docker $USER

# Install Docker Compose
sudo apt-get install docker-compose-plugin

# Create application directory
sudo mkdir -p /opt/investigation-system
sudo chown $USER:$USER /opt/investigation-system
```

#### 2. Transfer Files

**Option A: SCP from local machine**
```powershell
# Windows PowerShell
scp -r "investigation system v2\*" user@server:/opt/investigation-system/
```

**Option B: Direct on server**
```bash
cd /opt/investigation-system
# Upload via SFTP or copy files manually
```

#### 3. Production Configuration

```bash
cd /opt/investigation-system
cp .env.example .env
nano .env
```

**Production .env settings:**
```env
POSTGRES_DB=investigations
POSTGRES_USER=postgres
POSTGRES_PASSWORD=<USE_STRONG_PASSWORD_HERE>
POSTGRES_PORT=5432
BACKEND_PORT=8000
FRONTEND_PORT=80
NODE_ENV=production
PYTHON_ENV=production
```

Generate strong password:
```bash
openssl rand -base64 32
```

#### 4. Firewall Configuration

```bash
# Allow HTTP/HTTPS
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8000/tcp

# Enable firewall
sudo ufw enable
sudo ufw status
```

#### 5. Deploy

```bash
# Start application
docker-compose up -d --build

# Enable auto-start on reboot
docker update --restart unless-stopped investigation-db
docker update --restart unless-stopped investigation-backend
docker update --restart unless-stopped investigation-frontend

# Verify
docker-compose ps
```

#### 6. SSL/TLS Setup (Optional but Recommended)

```bash
# Install Certbot
sudo apt install certbot python3-certbot-nginx

# Get certificate
sudo certbot certonly --standalone -d investigation.yourdomain.com

# Certificates will be saved to:
# /etc/letsencrypt/live/investigation.yourdomain.com/

# Auto-renewal is configured automatically
```

## Configuration

### Changing Ports

If default ports conflict with existing services:

**Edit .env:**
```env
FRONTEND_PORT=8080  # Instead of 3000
BACKEND_PORT=8001   # Instead of 8000
```

**Then restart:**
```powershell
docker-compose down
docker-compose up -d
```

### Database Configuration

**View database metrics:**
```powershell
docker exec investigation-db psql -U postgres -c "\l+"
docker exec investigation-db psql -U postgres investigations -c "\dt+"
```

**Access database directly:**
```powershell
docker exec -it investigation-db psql -U postgres investigations
```

### Performance Tuning

**For larger deployments, edit docker-compose.yml:**

```yaml
services:
  postgres:
    environment:
      POSTGRES_SHARED_BUFFERS: 256MB
      POSTGRES_MAX_CONNECTIONS: 200
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
```

## Backup & Recovery

### Quick Backup (UI)

1. Login to application
2. Navigate to **Setup** → **Database Management**
3. Click **Export Database**
4. Save `.sql` file with date stamp

### Command Line Backup

```powershell
# Windows
$date = Get-Date -Format "yyyy-MM-dd_HHmm"
docker exec investigation-db pg_dump -U postgres investigations > "backup_$date.sql"
```

```bash
# Linux/Mac
docker exec investigation-db pg_dump -U postgres investigations > backup_$(date +%Y-%m-%d_%H%M).sql
```

### Automated Daily Backups

**Windows Task Scheduler:**

Create `backup.ps1`:
```powershell
$backupDir = "C:\Backups\Investigation"
$date = Get-Date -Format "yyyy-MM-dd_HHmm"
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
docker exec investigation-db pg_dump -U postgres investigations > "$backupDir\backup_$date.sql"

# Keep only last 30 days
Get-ChildItem $backupDir -Filter "backup_*.sql" | 
    Where-Object {$_.CreationTime -lt (Get-Date).AddDays(-30)} | 
    Remove-Item -Force

Write-Host "Backup completed: backup_$date.sql"
```

Schedule:
1. Open Task Scheduler
2. Create Basic Task
3. Trigger: Daily at 2:00 AM
4. Action: `powershell.exe -File "C:\path\to\backup.ps1"`

**Linux Cron:**
```bash
# Edit crontab
crontab -e

# Add daily backup at 2 AM
0 2 * * * docker exec investigation-db pg_dump -U postgres investigations > /backup/investigation_$(date +\%Y-\%m-\%d).sql

# Cleanup old backups (keep 30 days)
0 3 * * * find /backup -name "investigation_*.sql" -mtime +30 -delete
```

### Restore from Backup

**Using UI:**
1. Navigate to Setup → Database Management
2. Click **Import Database**
3. Select backup `.sql` file
4. Confirm restoration
5. Wait for completion

**Using Command Line:**
```powershell
# Stop application
docker-compose down

# Start database only
docker-compose up -d postgres
Start-Sleep -Seconds 10

# Restore
Get-Content backup_2024-12-04.sql | docker exec -i investigation-db psql -U postgres investigations

# Start all services
docker-compose up -d
```

### Disaster Recovery

**Complete system restore:**

1. Install Docker on new system
2. Copy project files
3. Copy `.env` file
4. Copy latest backup
5. Start containers: `docker-compose up -d`
6. Restore database from backup
7. Verify functionality

## Troubleshooting

### Containers Won't Start

```powershell
# View detailed logs
docker-compose logs backend
docker-compose logs frontend
docker-compose logs postgres

# Check for port conflicts
netstat -an | findstr "3000 8000 5432"

# Remove and rebuild
docker-compose down -v
docker-compose up -d --build
```

### Database Connection Errors

```powershell
# Check database health
docker-compose ps postgres

# Restart database
docker-compose restart postgres

# Check database logs
docker-compose logs postgres

# Verify database exists
docker exec investigation-db psql -U postgres -c "\l"
```

### Frontend Not Loading

```powershell
# Rebuild frontend
docker-compose build --no-cache frontend
docker-compose up -d frontend

# Check nginx logs
docker-compose logs frontend

# Verify nginx config
docker exec investigation-frontend nginx -t
```

### Permission Denied Errors

```bash
# Linux: Fix file permissions
sudo chown -R $USER:$USER .

# Add user to docker group
sudo usermod -aG docker $USER
newgrp docker
```

### Out of Disk Space

```powershell
# Check Docker disk usage
docker system df

# Clean up unused resources
docker system prune -a

# Remove old images
docker image prune -a

# Check volume size
docker volume ls
```

### Performance Issues

```powershell
# Check resource usage
docker stats

# View database connections
docker exec investigation-db psql -U postgres -c "SELECT count(*) FROM pg_stat_activity;"

# Optimize database
docker exec investigation-db psql -U postgres investigations -c "VACUUM ANALYZE;"
```

## Common Issues

### Issue: Port 3000 already in use
**Solution:** Change FRONTEND_PORT in `.env` to 8080 or another port

### Issue: Cannot access frontend
**Solution:** Check if containers are running: `docker-compose ps`

### Issue: Database won't initialize
**Solution:** 
```powershell
docker-compose down -v
docker volume rm investigation-postgres-data
docker-compose up -d
```

### Issue: Slow performance
**Solution:**
- Increase Docker memory allocation (Docker Desktop → Settings → Resources)
- Run `docker system prune -a` to clean up
- Check disk space: `docker system df`

### Issue: Login page not loading
**Solution:**
```powershell
# Clear browser cache
# Rebuild frontend
docker-compose build --no-cache frontend
docker-compose up -d frontend
```

## Maintenance Tasks

### Weekly
- Review application logs
- Check disk space
- Verify backups are running

### Monthly
- Test backup restoration
- Review user accounts
- Update Docker if needed
- Run database vacuum

### Quarterly
- Update base images
- Security audit
- Performance review

## Support Contacts

For issues or questions:
1. Check this guide
2. Review logs: `docker-compose logs`
3. Check API docs: http://localhost:8000/docs
4. Contact system administrator

## Version Information

- **Version**: 2.0.0
- **Release Date**: December 2025
- **Docker**: 20.10+
- **PostgreSQL**: 18 (data directory `pg18` inside the `investigation-postgres-data` volume; upgrading from an older release restores the pre-upgrade backup automatically via `./deploy.sh`, and the old cluster stays in the volume for rollback)
- **Python**: 3.11
- **Node**: 20

---

**Installation guide complete. For usage instructions, see README.md**
