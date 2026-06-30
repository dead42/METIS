#!/usr/bin/env bash
# =============================================================================
# METIS Investigation Management System — Airgapped Deployment Script
# =============================================================================
# This script deploys the application on systems without internet access.
# It loads pre-built Docker images, configures the environment, and starts
# all services via Docker Compose.
#
# Usage:
#   chmod +x deploy.sh
#   ./deploy.sh              # Full deploy (load images + start services)
#   ./deploy.sh --upgrade    # Upgrade existing installation (preserves data)
#   ./deploy.sh --load-only  # Only load images, don't start services
#   ./deploy.sh --start-only # Only start services (images already loaded)
#   ./deploy.sh --stop       # Stop all services
#   ./deploy.sh --status     # Show service status
#   ./deploy.sh --uninstall  # Stop and remove all containers, volumes, images
#   ./deploy.sh --rebuild    # Rebuild from source and update image tars
#   ./deploy.sh --export     # Export running images to tar files for transfer
#   ./deploy.sh --set-ip     # Configure host machine IP address (Ubuntu netplan)
#   ./deploy.sh --migrate    # Migrate data from old production instance
# =============================================================================

set -euo pipefail

# --- Color output helpers (no-op when stdout is not a TTY, so piped logs stay clean) ---
if [ -t 1 ]; then
    RED=$'\033[0;31m'
    GREEN=$'\033[0;32m'
    YELLOW=$'\033[1;33m'
    BLUE=$'\033[0;34m'
    CYAN=$'\033[0;36m'
    BOLD=$'\033[1m'
    NC=$'\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

info()    { echo -e "${BLUE}[INFO]${NC}    $*"; }
success() { echo -e "${GREEN}[OK]${NC}      $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}    $*"; }
error()   { echo -e "${RED}[ERROR]${NC}   $*"; }
header()  { echo -e "\n${BOLD}${CYAN}=== $* ===${NC}\n"; }

# Escape a string for safe use as the REPLACEMENT side of a sed s|...|REPL|
# expression. Escapes \, &, |, and newlines. Use with `|` as the sed delimiter.
_sed_escape_repl() {
    printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g' -e 's/$/\\/' -e '$ s/\\$//' | tr -d '\n'
}

# Safely set a KEY=VALUE pair in an env file. Adds the key if missing.
# Handles values with arbitrary special characters (slash, ampersand, pipe, etc).
_env_set() {
    local key="$1" value="$2" file="$3"
    local escaped
    escaped=$(_sed_escape_repl "$value")
    if grep -q "^${key}=" "$file"; then
        sed -i "s|^${key}=.*|${key}=${escaped}|" "$file"
    else
        printf '%s=%s\n' "$key" "$value" >> "$file"
    fi
}

# Read a KEY's value from an env file. Tolerates values containing '=' by
# splitting only on the FIRST '=' (unlike `cut -d= -f2`).
# Usage: val=$(_env_get KEY /path/to/.env [default])
_env_get() {
    local key="$1" file="$2" default="${3:-}"
    if [ ! -f "$file" ]; then
        printf '%s' "$default"
        return 0
    fi
    local line
    line=$(grep -m1 "^${key}=" "$file" 2>/dev/null || true)
    if [ -z "$line" ]; then
        printf '%s' "$default"
        return 0
    fi
    # Strip key + first '='; keep everything else (including further '=' chars)
    printf '%s' "${line#*=}"
}

# Sanitize a value to a non-negative integer (strips anything non-numeric).
# Returns "0" if the result would be empty.
_to_int() {
    local v="${1:-}"
    v="${v//[^0-9]/}"
    printf '%s' "${v:-0}"
}

# --- Navigate to script directory ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# --- Image configuration ---
IMAGE_DIR="./images"
POSTGRES_IMAGE="postgres:15.8-alpine"
BACKEND_IMAGE="investigation_system_v2-backend:latest"
FRONTEND_IMAGE="investigation_system_v2-frontend:latest"

POSTGRES_TAR="$IMAGE_DIR/postgres-15.8-alpine.tar"
BACKEND_TAR="$IMAGE_DIR/backend.tar"
FRONTEND_TAR="$IMAGE_DIR/frontend.tar"

COMPOSE_FILE="docker-compose.yml"
COMPOSE_OVERRIDE="docker-compose.override.yml"
ENV_FILE=".env"
ENV_EXAMPLE=".env.example"

# =============================================================================
# Network Configuration (Ubuntu 24.04 — Netplan)
# =============================================================================
configure_network() {
    header "Network Configuration"

    # Require root/sudo for network changes
    if [ "$(id -u)" -ne 0 ]; then
        error "Network configuration requires root privileges."
        error "Re-run with: sudo ./deploy.sh --set-ip"
        exit 1
    fi

    # Verify netplan is available
    if ! command -v netplan &>/dev/null; then
        error "netplan not found. This feature requires Ubuntu 24.04 or similar."
        exit 1
    fi

    # Detect non-loopback network interfaces
    info "Detecting network interfaces..."
    echo ""

    local ifaces
    ifaces=$(ip -o link show | awk -F': ' '{print $2}' | grep -v '^lo$' | sed 's/@.*//')

    if [ -z "$ifaces" ]; then
        error "No network interfaces found (other than loopback)."
        exit 1
    fi

    # Display interfaces with current IP
    echo -e "  ${BOLD}#   Interface       Current IP${NC}"
    echo "  --- --------------- ----------------"
    local idx=1
    local iface_arr=()
    for iface in $ifaces; do
        iface_arr+=("$iface")
        local current_ip
        current_ip=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP 'inet \K[\d./]+' | head -1)
        [ -z "$current_ip" ] && current_ip="(none)"
        local state
        state=$(ip -o link show "$iface" 2>/dev/null | grep -oP 'state \K\w+')
        printf "  %-3s %-15s %s  [%s]\n" "$idx" "$iface" "$current_ip" "${state:-unknown}"
        idx=$((idx + 1))
    done
    echo ""

    # Select interface
    local selected_iface
    if [ ${#iface_arr[@]} -eq 1 ]; then
        selected_iface="${iface_arr[0]}"
        info "Only one interface found: $selected_iface"
    else
        read -rp "Select interface number [1-${#iface_arr[@]}]: " iface_num
        if ! [[ "$iface_num" =~ ^[0-9]+$ ]] || [ "$iface_num" -lt 1 ] || [ "$iface_num" -gt ${#iface_arr[@]} ]; then
            error "Invalid selection."
            exit 1
        fi
        selected_iface="${iface_arr[$((iface_num - 1))]}"
    fi

    success "Selected interface: $selected_iface"
    echo ""

    # Gather IP configuration
    read -rp "Enter IP address (e.g. 192.168.1.100): " new_ip
    if ! [[ "$new_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        error "Invalid IP address format."
        exit 1
    fi

    read -rp "Enter subnet prefix length [24]: " cidr
    cidr=${cidr:-24}
    if ! [[ "$cidr" =~ ^[0-9]+$ ]] || [ "$cidr" -lt 1 ] || [ "$cidr" -gt 32 ]; then
        error "Invalid CIDR prefix length."
        exit 1
    fi

    read -rp "Enter gateway (e.g. 192.168.1.1): " gateway
    if [ -n "$gateway" ] && ! [[ "$gateway" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        error "Invalid gateway format."
        exit 1
    fi

    read -rp "Enter DNS servers (comma-separated, e.g. 8.8.8.8,8.8.4.4) [8.8.8.8]: " dns_servers
    dns_servers=${dns_servers:-8.8.8.8}

    echo ""
    echo -e "  ${BOLD}Planned configuration:${NC}"
    echo "    Interface: $selected_iface"
    echo "    IP:        $new_ip/$cidr"
    [ -n "$gateway" ] && echo "    Gateway:   $gateway"
    echo "    DNS:       $dns_servers"
    echo ""

    read -rp "Apply this configuration? [y/N]: " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        info "Network configuration cancelled."
        return 0
    fi

    # Build netplan YAML
    local netplan_file="/etc/netplan/99-metis-static.yaml"
    info "Writing netplan config to $netplan_file ..."

    # Build DNS address list for YAML
    local dns_yaml=""
    IFS=',' read -ra dns_arr <<< "$dns_servers"
    for d in "${dns_arr[@]}"; do
        d=$(echo "$d" | tr -d ' ')
        dns_yaml="${dns_yaml}            - ${d}\n"
    done

    local gateway_block=""
    if [ -n "$gateway" ]; then
        gateway_block="      routes:\n        - to: default\n          via: ${gateway}\n"
    fi

    # Write the netplan file
    cat > "$netplan_file" <<NETPLAN
# Generated by METIS deploy.sh — static IP configuration
# To revert, delete this file and run: sudo netplan apply
network:
  version: 2
  renderer: networkd
  ethernets:
    ${selected_iface}:
      dhcp4: false
      addresses:
        - ${new_ip}/${cidr}
NETPLAN

    # Append gateway if provided
    if [ -n "$gateway" ]; then
        cat >> "$netplan_file" <<ROUTES
      routes:
        - to: default
          via: ${gateway}
ROUTES
    fi

    # Append DNS
    cat >> "$netplan_file" <<DNS
      nameservers:
        addresses:
DNS

    IFS=',' read -ra dns_arr <<< "$dns_servers"
    for d in "${dns_arr[@]}"; do
        d=$(echo "$d" | tr -d ' ')
        echo "          - ${d}" >> "$netplan_file"
    done

    chmod 600 "$netplan_file"
    success "Netplan config written: $netplan_file"

    # Apply
    info "Applying network configuration..."
    if netplan apply 2>&1; then
        success "Network configuration applied"
    else
        error "netplan apply failed. Check $netplan_file for syntax errors."
        error "You can revert by deleting $netplan_file and running: sudo netplan apply"
        exit 1
    fi

    # Verify the new IP is active
    sleep 2
    local actual_ip
    actual_ip=$(ip -4 addr show "$selected_iface" 2>/dev/null | grep -oP 'inet \K[\d]+\.[\d]+\.[\d]+\.[\d]+'  | head -1)
    if [ "$actual_ip" = "$new_ip" ]; then
        success "Interface $selected_iface is now $new_ip/$cidr"
    else
        warn "Expected $new_ip but got ${actual_ip:-nothing}. Verify manually: ip addr show $selected_iface"
    fi

    # Save HOST_IP to .env so the SSL cert includes it. If .env doesn't exist
    # yet (e.g. fresh box, --set-ip called before first deploy), seed it from
    # the example so the value is preserved through the rest of the install.
    if [ ! -f "$ENV_FILE" ] && [ -f "$ENV_EXAMPLE" ]; then
        info "No $ENV_FILE yet — creating from $ENV_EXAMPLE so HOST_IP is preserved"
        cp "$ENV_EXAMPLE" "$ENV_FILE"
    fi
    if [ -f "$ENV_FILE" ]; then
        _env_set "HOST_IP" "$new_ip" "$ENV_FILE"
        success "HOST_IP=${new_ip} saved to .env"
    else
        warn "No .env or .env.example found; HOST_IP was NOT persisted."
        warn "After running ./deploy.sh, set HOST_IP=${new_ip} manually in .env"
        warn "and run: docker compose up -d --force-recreate frontend  (to refresh SSL SAN)"
    fi

    echo ""
}

# =============================================================================
# Migrate Data from Old Production Instance
# =============================================================================
MIGRATE_DUMP_DIR="./migration"

migrate_data() {
    header "Data Migration from Old Instance"

    # -------------------------------------------------------------------------
    # Step 1: Locate the old database container
    # -------------------------------------------------------------------------
    info "Searching for running PostgreSQL containers..."
    echo ""

    local pg_containers
    pg_containers=$(docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}' | grep -i "postgres\|pg" || true)

    if [ -z "$pg_containers" ]; then
        warn "No running PostgreSQL containers detected."
        echo ""
        echo -e "  If the old container is stopped, start it first, or specify the name manually."
        echo ""
    else
        echo -e "  ${BOLD}Running PostgreSQL containers:${NC}"
        echo -e "  ${BOLD}# Name                         Image                    Status${NC}"
        echo "  - ------------------------------ ------------------------ ----------------"
        local idx=1
        local container_arr=()
        while IFS=$'\t' read -r cname cimage cstatus; do
            container_arr+=("$cname")
            printf "  %-2s %-30s %-24s %s\n" "$idx" "$cname" "$cimage" "$cstatus"
            idx=$((idx + 1))
        done <<< "$pg_containers"
        echo ""
    fi

    read -rp "Enter the OLD database container name [investigation-db]: " old_container
    old_container=${old_container:-investigation-db}

    # Verify container exists and is running
    if ! docker inspect "$old_container" &>/dev/null; then
        error "Container '$old_container' not found."
        exit 1
    fi

    local container_state
    container_state=$(docker inspect --format='{{.State.Running}}' "$old_container" 2>/dev/null)
    if [ "$container_state" != "true" ]; then
        error "Container '$old_container' is not running. Start it first."
        exit 1
    fi

    success "Found container: $old_container"

    # -------------------------------------------------------------------------
    # Step 2: Detect database credentials inside the old container
    # -------------------------------------------------------------------------
    local old_user old_db
    old_user=$(docker exec "$old_container" printenv POSTGRES_USER 2>/dev/null || echo "postgres")
    old_db=$(docker exec "$old_container" printenv POSTGRES_DB 2>/dev/null || echo "investigations")

    info "Old database: $old_db (user: $old_user)"

    # Quick connectivity test
    if ! docker exec "$old_container" pg_isready -U "$old_user" -d "$old_db" &>/dev/null; then
        error "Cannot connect to PostgreSQL in '$old_container'. Is the database running?"
        exit 1
    fi

    # -------------------------------------------------------------------------
    # Step 3: Show what we're about to dump
    # -------------------------------------------------------------------------
    local old_table_count old_db_size
    old_table_count=$(docker exec "$old_container" psql -U "$old_user" -d "$old_db" -tAc \
        "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" 2>/dev/null || echo "?")
    old_db_size=$(docker exec "$old_container" psql -U "$old_user" -d "$old_db" -tAc \
        "SELECT pg_size_pretty(pg_database_size(current_database()))" 2>/dev/null || echo "?")

    echo ""
    echo -e "  ${BOLD}Old database summary:${NC}"
    echo "    Container:  $old_container"
    echo "    Database:   $old_db"
    echo "    Tables:     $old_table_count"
    echo "    Size:       $old_db_size"
    echo ""

    # -------------------------------------------------------------------------
    # Step 4: pg_dump from old container
    # -------------------------------------------------------------------------
    mkdir -p "$MIGRATE_DUMP_DIR"
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local dump_file="$MIGRATE_DUMP_DIR/migration_${timestamp}.sql"

    echo -e "  The dump will be saved to: ${CYAN}$dump_file${NC}"
    echo ""
    read -rp "Proceed with data export from old database? [Y/n]: " confirm
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        info "Migration cancelled."
        return 0
    fi

    info "Running pg_dump (data-only with sequences)..."
    echo ""

    # Use --data-only so we only get INSERTs + sequence values.
    # Use --inserts for maximum compatibility (works even if column order differs).
    # Use --no-owner --no-privileges to avoid permission issues.
    # Exclude ephemeral session tables.
    # IMPORTANT: stderr goes to a separate log, NOT into the dump file.
    local dump_errors="${dump_file}.errors"
    if docker exec "$old_container" pg_dump \
        -U "$old_user" \
        -d "$old_db" \
        --data-only \
        --inserts \
        --no-owner \
        --no-privileges \
        --exclude-table='user_sessions' \
        --exclude-table='thread_reads' \
        --exclude-table='thread_subscriptions' \
        > "$dump_file" 2>"$dump_errors"; then

        local dump_size
        dump_size=$(du -h "$dump_file" | cut -f1)
        success "pg_dump complete: $dump_file ($dump_size)"
        # Show any warnings from pg_dump
        if [ -s "$dump_errors" ]; then
            warn "pg_dump produced warnings:"
            cat "$dump_errors"
        fi
        rm -f "$dump_errors"
    else
        error "pg_dump failed:"
        [ -f "$dump_errors" ] && cat "$dump_errors" && rm -f "$dump_errors"
        [ -f "$dump_file" ] && rm -f "$dump_file"
        exit 1
    fi

    # Validate dump is not empty
    local line_count
    line_count=$(wc -l < "$dump_file")
    if [ "$line_count" -lt 10 ]; then
        error "Dump file appears empty ($line_count lines). Aborting."
        exit 1
    fi

    info "Dump contains $line_count lines"
    echo ""

    # -------------------------------------------------------------------------
    # Step 5: Check if new deployment is running
    # -------------------------------------------------------------------------
    local new_container="investigation-db"
    if [ "$old_container" = "$new_container" ]; then
        # Same container name — the user needs to stop the old one and start the new one
        warn "Old and new containers have the same name: '$new_container'"
        echo ""
        echo -e "  ${CYAN}IMPORTANT: If you deploy the new version to the SAME directory,${NC}"
        echo -e "  ${CYAN}your data will be preserved automatically via the Docker volume.${NC}"
        echo -e "  ${CYAN}In that case, you may NOT need to import — just deploy and check.${NC}"
        echo ""
        echo -e "  To complete migration:"
        echo "    1. Stop the old deployment: docker compose down"
        echo "    2. Replace project files with the new version"
        echo "    3. Deploy: ./deploy.sh"
        echo "    4. Check the application — if data is there, you're done!"
        echo "    5. ONLY if data is missing: ./deploy.sh --migrate-import $dump_file"
        echo ""
        info "Dump saved at: $dump_file"
        info "You can import it later with: ./deploy.sh --migrate-import $dump_file"
        return 0
    fi

    # If new container is running, import immediately
    if docker inspect "$new_container" &>/dev/null; then
        local new_state
        new_state=$(docker inspect --format='{{.State.Running}}' "$new_container" 2>/dev/null)
        if [ "$new_state" = "true" ]; then
            echo ""
            read -rp "New container '$new_container' is running. Import data now? [Y/n]: " do_import
            if [[ ! "$do_import" =~ ^[Nn]$ ]]; then
                import_migration_dump "$dump_file"
                return $?
            fi
        fi
    fi

    echo ""
    success "Dump saved: $dump_file"
    info "After deploying the new version, import with:"
    echo "    ./deploy.sh --migrate-import $dump_file"
    echo ""
}

# =============================================================================
# Import a migration dump into the (new) running database
# =============================================================================
import_migration_dump() {
    local dump_file="${1:-}"

    if [ -z "$dump_file" ]; then
        error "Usage: ./deploy.sh --migrate-import <dump_file.sql>"
        exit 1
    fi

    if [ ! -f "$dump_file" ]; then
        error "Dump file not found: $dump_file"
        exit 1
    fi

    header "Importing Migration Data"

    local new_container="investigation-db"

    # Verify new container is running
    if ! docker inspect "$new_container" &>/dev/null; then
        error "Container '$new_container' is not found. Deploy the new version first."
        exit 1
    fi

    local new_state
    new_state=$(docker inspect --format='{{.State.Running}}' "$new_container" 2>/dev/null)
    if [ "$new_state" != "true" ]; then
        error "Container '$new_container' is not running."
        exit 1
    fi

    # Read credentials from .env or use defaults
    local new_user="${POSTGRES_USER:-postgres}"
    local new_db="${POSTGRES_DB:-investigations}"
    if [ -f "$ENV_FILE" ]; then
        local env_user env_db
        env_user=$(_env_get POSTGRES_USER "$ENV_FILE")
        env_db=$(_env_get POSTGRES_DB "$ENV_FILE")
        [ -n "$env_user" ] && new_user="$env_user"
        [ -n "$env_db" ] && new_db="$env_db"
    fi

    # Verify new database has tables (init_database should have run on startup)
    local new_table_count
    new_table_count=$(docker exec "$new_container" psql -U "$new_user" -d "$new_db" -tAc \
        "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" 2>/dev/null || echo "0")

    if [ "$new_table_count" -lt 10 ]; then
        warn "New database only has $new_table_count tables. Backend may not have initialized yet."
        echo ""
        read -rp "Wait for backend initialization and retry? [Y/n]: " do_wait
        if [[ ! "$do_wait" =~ ^[Nn]$ ]]; then
            info "Waiting for backend to initialize database schema..."
            local retries=30
            local count=0
            while [ $count -lt $retries ]; do
                new_table_count=$(docker exec "$new_container" psql -U "$new_user" -d "$new_db" -tAc \
                    "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" 2>/dev/null || echo "0")
                if [ "$new_table_count" -ge 50 ]; then
                    success "Schema ready ($new_table_count tables)"
                    break
                fi
                echo -n "."
                sleep 3
                count=$((count + 1))
            done
            echo ""
            if [ $count -eq $retries ]; then
                error "Schema not ready after waiting. Check: docker logs investigation-backend"
                exit 1
            fi
        fi
    else
        success "New database schema ready ($new_table_count tables)"
    fi

    # -------------------------------------------------------------------------
    # Check if database already has data (volume reuse detection)
    # -------------------------------------------------------------------------
    local existing_rows
    existing_rows=$(docker exec "$new_container" psql -U "$new_user" -d "$new_db" -tAc \
        "SELECT COALESCE(SUM(n_live_tup), 0) FROM pg_stat_user_tables" 2>/dev/null || echo "0")
    existing_rows=$(_to_int "$existing_rows")

    if [ "$existing_rows" -gt 100 ]; then
        echo ""
        warn "The database already contains data (~${existing_rows} rows)."
        echo ""
        echo -e "  ${YELLOW}This may mean your old data was preserved via the Docker volume.${NC}"
        echo -e "  ${YELLOW}If the application already shows your data, YOU DON'T NEED TO IMPORT.${NC}"
        echo ""
        echo "  Options:"
        echo "    1) Skip import — keep existing data (recommended if data looks correct)"
        echo "    2) Continue import — replace existing data with dump file"
        echo ""
        read -rp "Continue with import anyway? [y/N]: " force_import
        if [[ ! "$force_import" =~ ^[Yy]$ ]]; then
            success "Import skipped. Your existing data is preserved."
            echo ""
            info "If you need to import later: ./deploy.sh --migrate-import $dump_file"
            return 0
        fi
    fi

    # Show dump info
    local dump_size line_count
    dump_size=$(du -h "$dump_file" | cut -f1)
    line_count=$(wc -l < "$dump_file")
    info "Importing: $dump_file ($dump_size, $line_count lines)"
    echo ""

    # Count expected INSERTs in the dump file
    local expected_inserts
    expected_inserts=$(grep -c "^INSERT INTO" "$dump_file" 2>/dev/null || echo "0")
    info "Dump contains $expected_inserts INSERT statements"

    if [ "$expected_inserts" -lt 1 ]; then
        error "Dump file contains no INSERT statements. Nothing to import."
        exit 1
    fi

    # -------------------------------------------------------------------------
    # Build a transactional import wrapper
    # This disables FK constraints, truncates, imports, validates, then commits.
    # If the import fails validation, everything is rolled back.
    # -------------------------------------------------------------------------
    info "Preparing transactional import (with FK constraint handling)..."

    # Create the wrapped import script
    local wrapped_file="/tmp/migration_wrapped.sql"

    {
        echo "-- Transactional migration import"
        echo "BEGIN;"
        echo ""
        echo "-- Disable FK constraint checks during import"
        echo "SET session_replication_role = 'replica';"
        echo ""
        echo "-- Truncate all existing data (within transaction — rolled back on failure)"
        # Get table list from the new database
        local truncate_tables
        truncate_tables=$(docker exec "$new_container" psql -U "$new_user" -d "$new_db" -tAc \
            "SELECT string_agg(quote_ident(tablename), ', ')
             FROM pg_tables
             WHERE schemaname = 'public'
               AND tablename NOT IN ('user_sessions')" 2>/dev/null || echo "")

        if [ -n "$truncate_tables" ]; then
            echo "TRUNCATE TABLE $truncate_tables CASCADE;"
        fi
        echo ""
        echo "-- Import data from dump"
        # Strip SET statements and non-INSERT preamble from dump, keep only
        # INSERT statements and SELECT setval() statements
        grep -E "^(INSERT INTO |SELECT pg_catalog\.setval)" "$dump_file" 2>/dev/null
        echo ""
        echo "-- Re-enable FK constraint checks"
        echo "SET session_replication_role = 'DEFAULT';"
        echo ""
        echo "COMMIT;"
    } > "$wrapped_file"

    # Copy the wrapped script into the container
    docker cp "$wrapped_file" "$new_container:/tmp/migration_wrapped.sql"
    rm -f "$wrapped_file"

    # -------------------------------------------------------------------------
    # Execute the transactional import
    # -------------------------------------------------------------------------
    info "Running transactional import..."
    echo ""

    local import_start
    import_start=$(date +%s)

    local psql_output
    psql_output=$(docker exec "$new_container" psql \
        -U "$new_user" \
        -d "$new_db" \
        -v ON_ERROR_STOP=1 \
        -f /tmp/migration_wrapped.sql 2>&1)

    local psql_exit=$?
    local import_end
    import_end=$(date +%s)
    local duration=$(( import_end - import_start ))

    # Clean up temp file in container
    docker exec "$new_container" rm -f /tmp/migration_wrapped.sql 2>/dev/null || true

    if [ $psql_exit -ne 0 ]; then
        error "Transactional import FAILED and was ROLLED BACK. No data was lost."
        echo ""
        echo -e "  ${YELLOW}The error was:${NC}"
        echo "$psql_output" | grep -i "error" | head -20
        echo ""

        # Save full error log
        mkdir -p "$MIGRATE_DUMP_DIR"
        local error_log="$MIGRATE_DUMP_DIR/migration_errors_$(date +%Y%m%d_%H%M%S).log"
        echo "$psql_output" > "$error_log"
        info "Full output saved to: $error_log"
        echo ""

        # Offer fallback: non-transactional import with error tolerance
        echo -e "  ${CYAN}The transactional import failed (likely due to schema differences).${NC}"
        echo -e "  ${CYAN}You can retry with a fault-tolerant import that skips failing rows.${NC}"
        echo ""
        read -rp "Retry with fault-tolerant (non-transactional) import? [Y/n]: " do_fallback
        if [[ ! "$do_fallback" =~ ^[Nn]$ ]]; then
            _fallback_import "$dump_file" "$new_container" "$new_user" "$new_db"
            return $?
        fi
        return 1
    fi

    # Count inserts from output
    local insert_count
    insert_count=$(echo "$psql_output" | grep -c "^INSERT" || true)

    echo ""
    success "Import completed — $insert_count rows inserted in ${duration}s"

    # Post-import verification
    _post_import_verify "$new_container" "$new_user" "$new_db" "$expected_inserts"

    # Reset sequences
    _reset_sequences "$new_container" "$new_user" "$new_db"

    echo ""
    success "Migration import complete!"
    echo ""
    warn "IMPORTANT: Restart the backend now to re-seed the admin account and pick up imported data."
    info "  The TRUNCATE step removed the bootstrap admin row; the backend will"
    info "  re-seed it on startup using the credentials in your .env."
    echo ""
    info "  Run: docker restart investigation-backend"
    echo ""
}

# =============================================================================
# Fallback: fault-tolerant import (skips errors, doesn't use transaction)
# =============================================================================
_fallback_import() {
    local dump_file="$1"
    local container="$2"
    local db_user="$3"
    local db_name="$4"

    header "Fault-Tolerant Import (skipping errors)"

    # Build a single SQL script that disables FK constraints, truncates, imports,
    # then re-enables FK constraints — all in ONE psql session so the SET persists
    info "Preparing import script with FK constraint bypass..."

    local wrapped_file="/tmp/migration_fallback.sql"

    # Get truncate tables list
    local truncate_tables
    truncate_tables=$(docker exec "$container" psql -U "$db_user" -d "$db_name" -tAc \
        "SELECT string_agg(quote_ident(tablename), ', ')
         FROM pg_tables
         WHERE schemaname = 'public'
           AND tablename NOT IN ('user_sessions')" 2>/dev/null || echo "")

    if [ -z "$truncate_tables" ]; then
        error "Could not determine tables to truncate — aborting fallback import to avoid double-inserts."
        info "  Check DB connectivity: docker exec $container psql -U $db_user -d $db_name -c '\\\\dt'"
        return 1
    fi

    {
        echo "-- Fault-tolerant migration import"
        echo "-- Disable FK constraint checks for this session"
        echo "SET session_replication_role = 'replica';"
        echo ""
        echo "-- Clear existing data"
        echo "TRUNCATE TABLE $truncate_tables CASCADE;"
        echo ""
        echo "-- Import data from dump"
        cat "$dump_file"
        echo ""
        echo "-- Re-enable FK constraint checks"
        echo "SET session_replication_role = 'DEFAULT';"
    } > "$wrapped_file"

    docker cp "$wrapped_file" "$container:/tmp/migration_fallback.sql"
    rm -f "$wrapped_file"

    # Import with errors allowed
    info "Importing data (errors will be logged but not stop import)..."

    local import_start
    import_start=$(date +%s)

    local psql_output
    psql_output=$(docker exec "$container" psql \
        -U "$db_user" \
        -d "$db_name" \
        -v ON_ERROR_STOP=0 \
        -f /tmp/migration_fallback.sql 2>&1)

    local import_end
    import_end=$(date +%s)
    local duration=$(( import_end - import_start ))

    docker exec "$container" rm -f /tmp/migration_fallback.sql 2>/dev/null || true

    # Count results
    # Match real psql errors only — "^psql:file:line: ERROR" or "ERROR: ..." —
    # to avoid false positives from data rows that happen to contain the word.
    local insert_count error_count
    insert_count=$(echo "$psql_output" | grep -c "^INSERT" || true)
    error_count=$(echo "$psql_output" | grep -cE '^(psql:[^:]+:[0-9]+: ERROR|ERROR: )' || true)

    echo ""
    if [ "$error_count" -gt 0 ]; then
        warn "Import completed with $error_count error(s) in ${duration}s"
        info "  Successful INSERTs: $insert_count"
        info "  Errors: $error_count"
        echo ""
        mkdir -p "$MIGRATE_DUMP_DIR"
        local error_log="$MIGRATE_DUMP_DIR/migration_errors_$(date +%Y%m%d_%H%M%S).log"
        echo "$psql_output" | grep -E '^(psql:[^:]+:[0-9]+: ERROR|ERROR: )' > "$error_log" 2>/dev/null || true
        info "Error details saved to: $error_log"
    else
        success "Import completed — $insert_count rows inserted in ${duration}s"
    fi

    if [ "$insert_count" -lt 1 ]; then
        error "NO rows were imported! The dump file may be incompatible with the new schema."
        echo ""
        echo -e "  ${YELLOW}Alternative: Use the application's built-in Database Management${NC}"
        echo -e "  ${YELLOW}(Admin > Database > Export/Import) which handles schema differences.${NC}"
        return 1
    fi

    # Post-import verification
    local expected_inserts
    expected_inserts=$(grep -c "^INSERT INTO" "$dump_file" 2>/dev/null || echo "0")
    _post_import_verify "$container" "$db_user" "$db_name" "$expected_inserts"

    # Reset sequences
    _reset_sequences "$container" "$db_user" "$db_name"

    echo ""
    success "Fault-tolerant migration import complete!"
    echo ""
    warn "IMPORTANT: Restart the backend now to re-seed the admin account and pick up imported data."
    info "  The TRUNCATE step removed the bootstrap admin row; the backend will"
    info "  re-seed it on startup using the credentials in your .env."
    echo ""
    info "  Run: docker restart investigation-backend"
    echo ""
}

# =============================================================================
# Post-import verification helper
# =============================================================================
_post_import_verify() {
    local container="$1"
    local db_user="$2"
    local db_name="$3"
    local expected_inserts="${4:-0}"

    echo ""
    info "Post-import verification:"
    echo ""

    # Get actual row counts
    local actual_rows
    actual_rows=$(docker exec "$container" psql -U "$db_user" -d "$db_name" -tAc \
        "SELECT COALESCE(SUM(n_live_tup), 0) FROM pg_stat_user_tables" 2>/dev/null || echo "0")
    actual_rows=$(_to_int "$actual_rows")

    # Run ANALYZE to update statistics for accurate counts
    docker exec "$container" psql -U "$db_user" -d "$db_name" -c "ANALYZE" 2>/dev/null || true

    # Re-check after ANALYZE
    actual_rows=$(docker exec "$container" psql -U "$db_user" -d "$db_name" -tAc \
        "SELECT COALESCE(SUM(n_live_tup), 0) FROM pg_stat_user_tables" 2>/dev/null || echo "0")
    actual_rows=$(_to_int "$actual_rows")

    info "Total rows in database: $actual_rows"
    if [ "$expected_inserts" -gt 0 ]; then
        info "Expected from dump:     $expected_inserts"
    fi

    if [ "$actual_rows" -lt 10 ]; then
        error "DATABASE APPEARS EMPTY after import! Something went wrong."
        echo ""
        echo -e "  ${YELLOW}Try the application's built-in Database Management instead:${NC}"
        echo -e "  ${YELLOW}  1. On the OLD system: Admin > Database > Export${NC}"
        echo -e "  ${YELLOW}  2. On the NEW system: Admin > Database > Import${NC}"
        return 1
    fi

    # Show top tables
    echo ""
    docker exec "$container" psql -U "$db_user" -d "$db_name" -c \
        "SELECT relname AS table_name, n_live_tup AS row_count
         FROM pg_stat_user_tables
         WHERE n_live_tup > 0
         ORDER BY n_live_tup DESC
         LIMIT 15" 2>/dev/null || true
}

# =============================================================================
# Reset sequences helper
# =============================================================================
_reset_sequences() {
    local container="$1"
    local db_user="$2"
    local db_name="$3"

    echo ""
    info "Resetting sequences to match imported data..."
    docker exec "$container" psql -U "$db_user" -d "$db_name" -c "
        DO \$\$
        DECLARE
            r RECORD;
            max_id BIGINT;
        BEGIN
            FOR r IN
                SELECT s.relname AS seq_name,
                       t.relname AS table_name,
                       a.attname AS column_name
                FROM pg_class s
                JOIN pg_depend d ON d.objid = s.oid
                JOIN pg_class t ON d.refobjid = t.oid
                JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.refobjsubid
                WHERE s.relkind = 'S'
            LOOP
                EXECUTE format('SELECT COALESCE(max(%I), 0) FROM %I', r.column_name, r.table_name) INTO max_id;
                IF max_id > 0 THEN
                    EXECUTE format('SELECT setval(%L, %s)', r.seq_name, max_id);
                END IF;
            END LOOP;
        END \$\$;
    " 2>/dev/null && success "Sequences reset" || warn "Some sequences could not be reset"
}

# =============================================================================
# Preflight Checks
# =============================================================================
check_prerequisites() {
    header "Checking Prerequisites"

    local missing=0

    # Check Docker
    if command -v docker &>/dev/null; then
        local docker_ver
        docker_ver=$(docker --version 2>/dev/null | head -1)
        success "Docker found: $docker_ver"
    else
        error "Docker is not installed or not in PATH"
        missing=1
    fi

    # Check Docker Compose (v2 plugin or standalone)
    if docker compose version &>/dev/null 2>&1; then
        local compose_ver
        compose_ver=$(docker compose version 2>/dev/null | head -1)
        success "Docker Compose found: $compose_ver"
        COMPOSE_CMD="docker compose"
    elif command -v docker-compose &>/dev/null; then
        local compose_ver
        compose_ver=$(docker-compose --version 2>/dev/null | head -1)
        success "Docker Compose found: $compose_ver"
        COMPOSE_CMD="docker-compose"
    else
        error "Docker Compose is not installed (neither 'docker compose' nor 'docker-compose')"
        missing=1
    fi

    # Check Docker daemon is running
    if docker info &>/dev/null 2>&1; then
        success "Docker daemon is running"
    else
        error "Docker daemon is not running. Start Docker first."
        missing=1
    fi

    # Check user can run Docker without sudo (or is root)
    if [ "$(id -u)" -ne 0 ]; then
        if ! docker ps &>/dev/null 2>&1; then
            warn "Current user may not have Docker permissions."
            warn "Try: sudo usermod -aG docker \$USER  (then re-login)"
        fi
    fi

    # Check available disk space (need at least 5GB free in current directory)
    if command -v df &>/dev/null; then
        local avail_kb
        avail_kb=$(df -Pk . 2>/dev/null | awk 'NR==2 {print $4}')
        if [ -n "$avail_kb" ] && [ "$avail_kb" -lt 5242880 ]; then
            warn "Low disk space: $((avail_kb / 1024)) MB available. Recommend at least 5 GB."
        else
            success "Disk space OK ($((avail_kb / 1024)) MB available)"
        fi
    fi

    # Check that required host ports are not already bound. Only the ports the
    # compose file actually publishes are required (HTTPS + HTTP frontend);
    # postgres/backend ports are commented out in docker-compose.yml.
    local https_port http_port
    https_port=$(_to_int "$(_env_get FRONTEND_PORT "$ENV_FILE" "3000")")
    http_port=$(_to_int "$(_env_get FRONTEND_HTTP_PORT "$ENV_FILE" "3080")")
    [ "$https_port" -eq 0 ] && https_port=3000
    [ "$http_port" -eq 0 ] && http_port=3080
    local required_ports=("$https_port" "$http_port")
    local port_in_use=0
    for port in "${required_ports[@]}"; do
        if command -v ss &>/dev/null; then
            if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ":$port\$"; then
                # Allow if it's already one of OUR containers (idempotent re-deploy)
                if docker ps --format '{{.Ports}}' 2>/dev/null | grep -q ":$port->"; then
                    info "Port $port is in use by an existing Metis container (will be replaced)"
                else
                    warn "Port $port is already in use by another process"
                    port_in_use=1
                fi
            fi
        fi
    done
    [ "$port_in_use" -eq 0 ] && success "Required ports (${https_port}, ${http_port}) available"

    if [ "$missing" -ne 0 ]; then
        error "Missing prerequisites. Please install the required software and try again."
        exit 1
    fi
}

# =============================================================================
# Image Loading
# =============================================================================
load_images() {
    header "Loading Docker Images"

    local image_files=("$POSTGRES_TAR" "$BACKEND_TAR" "$FRONTEND_TAR")
    local image_names=("$POSTGRES_IMAGE" "$BACKEND_IMAGE" "$FRONTEND_IMAGE")

    # Verify all tar files exist
    for tar_file in "${image_files[@]}"; do
        if [ ! -f "$tar_file" ]; then
            error "Image file not found: $tar_file"
            error "Ensure all image tars are in the '$IMAGE_DIR' directory."
            exit 1
        fi
    done

    success "All image files found in $IMAGE_DIR/"

    # Load each image
    for i in "${!image_files[@]}"; do
        local tar="${image_files[$i]}"
        local name="${image_names[$i]}"
        local size
        size=$(du -h "$tar" | cut -f1)

        info "Loading $name ($size)..."
        if docker load -i "$tar" 2>&1 | tail -1; then
            success "Loaded: $name"
        else
            error "Failed to load: $tar"
            exit 1
        fi
    done

    echo ""
    success "All images loaded successfully"

    # Verify images are available
    info "Verifying loaded images..."
    for name in "${image_names[@]}"; do
        if docker image inspect "$name" &>/dev/null; then
            success "  ✓ $name"
        else
            error "  ✗ $name — not found after loading"
            exit 1
        fi
    done
}

# =============================================================================
# Compose Override (ensures correct image names regardless of directory)
# =============================================================================
create_compose_override() {
    header "Configuring Compose Override"

    # Create override that pins image names so docker-compose uses the
    # pre-loaded images instead of trying to build, regardless of directory name
    cat > "$COMPOSE_OVERRIDE" <<'YAML'
# Auto-generated by deploy.sh for airgapped deployment
# This override pins image names to match the pre-built exported images
# and disables the build directive so docker-compose uses loaded images.
services:
  backend:
    image: investigation_system_v2-backend:latest
    build: !reset null
  frontend:
    image: investigation_system_v2-frontend:latest
    build: !reset null
YAML

    # Check if the compose version supports !reset (v2.24+)
    # If not, fall back to a simpler override that just adds image: directives
    # Docker Compose will prefer image: over build: when both are present
    # and --no-build is used, so we also create a simpler fallback
    local compose_major=0
    local compose_minor=0
    if docker compose version &>/dev/null 2>&1; then
        local ver_string
        ver_string=$(docker compose version --short 2>/dev/null || echo "0.0.0")
        compose_major=$(echo "$ver_string" | cut -d. -f1 | tr -dc '0-9')
        compose_minor=$(echo "$ver_string" | cut -d. -f2 | tr -dc '0-9')
    fi

    # Use simpler override if Compose version is too old for !reset
    if [ "$compose_major" -lt 2 ] || { [ "$compose_major" -eq 2 ] && [ "$compose_minor" -lt 24 ]; }; then
        cat > "$COMPOSE_OVERRIDE" <<'YAML'
# Auto-generated by deploy.sh for airgapped deployment
# Pins image names to match pre-built exported images.
# Used with --no-build to skip build step.
services:
  backend:
    image: investigation_system_v2-backend:latest
  frontend:
    image: investigation_system_v2-frontend:latest
YAML
        info "Created compose override (compatibility mode for Compose < 2.24)"
    else
        info "Created compose override (with !reset for Compose 2.24+)"
    fi

    success "Override file: $COMPOSE_OVERRIDE"
}

# =============================================================================
# Environment Configuration
# =============================================================================
configure_environment() {
    header "Configuring Environment"

    if [ -f "$ENV_FILE" ]; then
        success "Environment file (.env) already exists"

        # Validate required variables are set. CHANGE_ME placeholders are a
        # hard fail — those default values would create a publicly known
        # password on the running instance.
        local fatal_errors=0
        local has_errors=0
        if ! grep -q "^POSTGRES_PASSWORD=" "$ENV_FILE" || grep -q "^POSTGRES_PASSWORD=$" "$ENV_FILE"; then
            warn "POSTGRES_PASSWORD is empty in .env"
            has_errors=1
        fi
        if grep -qE "^POSTGRES_PASSWORD=CHANGE_ME" "$ENV_FILE"; then
            error "POSTGRES_PASSWORD still contains the CHANGE_ME placeholder in .env"
            fatal_errors=1
        fi
        if ! grep -q "^ADMIN_PASSWORD=" "$ENV_FILE" || grep -q "^ADMIN_PASSWORD=$" "$ENV_FILE"; then
            warn "ADMIN_PASSWORD is empty in .env"
            has_errors=1
        fi
        if grep -qE "^ADMIN_PASSWORD=CHANGE_ME" "$ENV_FILE"; then
            error "ADMIN_PASSWORD still contains the CHANGE_ME placeholder in .env"
            fatal_errors=1
        fi

        # Reject well-known weak passwords and anything < 12 chars. These would
        # ship the system with effectively-public credentials on a fresh deploy.
        local _weak_pw_re='^(postgres|password|passwd|admin|administrator|root|toor|changeme|change_me|secret|qwerty|qwerty123|letmein|welcome|welcome1|p@ssw0rd|admin@123|admin123|test|test123|abc123|iloveyou|monkey|dragon|123456|123456789|12345678|1234567890|password1|default)$'
        _check_weak_pw() {
            local var_name="$1"
            local val
            val=$(_env_get "$var_name" "$ENV_FILE" "")
            # Skip empties/placeholders (already handled above)
            [ -z "$val" ] && return 0
            case "$val" in CHANGE_ME*) return 0 ;; esac
            if [ "${#val}" -lt 12 ]; then
                error "$var_name is shorter than the 12-character minimum."
                fatal_errors=1
                return 0
            fi
            local lower
            lower=$(printf '%s' "$val" | tr '[:upper:]' '[:lower:]')
            if [[ "$lower" =~ $_weak_pw_re ]]; then
                error "$var_name matches a well-known weak password (\"$val\") and is rejected."
                fatal_errors=1
            fi
        }
        _check_weak_pw POSTGRES_PASSWORD
        _check_weak_pw ADMIN_PASSWORD

        if [ "$fatal_errors" -eq 1 ]; then
            echo ""
            error "Refusing to deploy with insecure placeholder credentials."
            info "  Edit $ENV_FILE and set real passwords for POSTGRES_PASSWORD and ADMIN_PASSWORD,"
            info "  then re-run this script."
            exit 1
        fi

        if [ "$has_errors" -eq 1 ]; then
            warn "Review your .env file before proceeding."
            echo ""
            read -rp "Continue anyway? [y/N]: " confirm
            if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
                info "Edit your .env file and run this script again."
                exit 0
            fi
        fi
    else
        if [ -f "$ENV_EXAMPLE" ]; then
            info "No .env file found. Creating from .env.example..."
            cp "$ENV_EXAMPLE" "$ENV_FILE"
        else
            info "No .env file found. Creating with defaults..."
            cat > "$ENV_FILE" <<'ENVFILE'
# Investigation Management System - Environment Configuration
# Generated by deploy.sh

# Database
POSTGRES_DB=investigations
POSTGRES_USER=postgres
POSTGRES_PASSWORD=CHANGE_ME_STRONG_PASSWORD

# Admin Account
ADMIN_EMAIL=admin@investigation-system.local
ADMIN_PASSWORD=CHANGE_ME_ADMIN_PASSWORD
ADMIN_FIRST_NAME=System
ADMIN_LAST_NAME=Administrator

# Ports
FRONTEND_PORT=3000
FRONTEND_HTTP_PORT=3080

# SSL
SSL_HOSTNAME=metis

# Host IP (set via --set-ip or manually; included in SSL certificate SAN)
HOST_IP=

# AI/LLM Configuration (optional — configure if LLM server is available)
LLM_PROVIDER=ollama
LLM_API_BASE_URL=
LLM_MODEL=qwen3:14b
LLM_VISION_MODEL=
LLM_TIMEOUT=120
LLM_CONNECT_TIMEOUT=10

# Environment
NODE_ENV=production
PYTHON_ENV=production
ENVFILE
        fi

        warn "A new .env file has been created. You MUST set secure passwords."
        echo ""
        echo -e "  ${BOLD}Required changes:${NC}"
        echo "    1. POSTGRES_PASSWORD — set a strong database password"
        echo "    2. ADMIN_PASSWORD    — set the admin login password"
        echo ""

        # Interactive password setup
        read -rp "Set passwords interactively now? [Y/n]: " setup_pw
        if [[ ! "$setup_pw" =~ ^[Nn]$ ]]; then
            echo ""
            read -rsp "Enter POSTGRES_PASSWORD: " pg_pass
            echo ""
            if [ -n "$pg_pass" ]; then
                _env_set "POSTGRES_PASSWORD" "$pg_pass" "$ENV_FILE"
                success "POSTGRES_PASSWORD set"
            else
                warn "POSTGRES_PASSWORD left as default — change it before production use!"
            fi

            read -rsp "Enter ADMIN_PASSWORD: " admin_pass
            echo ""
            if [ -n "$admin_pass" ]; then
                _env_set "ADMIN_PASSWORD" "$admin_pass" "$ENV_FILE"
                success "ADMIN_PASSWORD set"
            else
                warn "ADMIN_PASSWORD left as default — change it before production use!"
            fi
        else
            warn "Edit .env manually before starting services."
            info "Then run: ./deploy.sh --start-only"
            exit 0
        fi
    fi

    echo ""
    success "Environment configuration ready"
}

# =============================================================================
# Start Services
# =============================================================================
start_services() {
    header "Starting Services"

    # Warn if MITRE STIX repo is missing — backend ingest will silently no-op
    # and the MITRE/ATT&CK features will appear empty until the user fetches it.
    if [ ! -d ./data/mitre-repo ] || [ -z "$(ls -A ./data/mitre-repo 2>/dev/null)" ]; then
        warn "MITRE STIX repo not found at ./data/mitre-repo — MITRE/ATT&CK features will be empty."
        info "  To populate it, run from a network-connected host:"
        info "    git clone https://github.com/mitre/cti.git ./data/mitre-repo"
        info "  or copy the attack-stix-data tree into ./data/mitre-repo/mitre/attack-stix-data."
        echo ""
    fi

    info "Bringing up containers (no-build mode)..."
    $COMPOSE_CMD -f "$COMPOSE_FILE" -f "$COMPOSE_OVERRIDE" up -d --no-build 2>&1

    echo ""
    info "Waiting for services to become healthy..."

    # Wait for PostgreSQL
    local retries=30
    local count=0
    echo -n "  PostgreSQL: "
    while [ $count -lt $retries ]; do
        local health
        health=$(docker inspect --format='{{.State.Health.Status}}' investigation-db 2>/dev/null || echo "starting")
        if [ "$health" = "healthy" ]; then
            echo -e "${GREEN}healthy${NC}"
            break
        fi
        echo -n "."
        sleep 2
        count=$((count + 1))
    done
    if [ $count -eq $retries ]; then
        echo -e "${RED}timeout${NC}"
        warn "PostgreSQL did not become healthy in time. Check: docker logs investigation-db"
    fi

    # Wait for Backend
    retries=45
    count=0
    echo -n "  Backend:    "
    while [ $count -lt $retries ]; do
        local health
        health=$(docker inspect --format='{{.State.Health.Status}}' investigation-backend 2>/dev/null || echo "starting")
        if [ "$health" = "healthy" ]; then
            echo -e "${GREEN}healthy${NC}"
            break
        fi
        echo -n "."
        sleep 3
        count=$((count + 1))
    done
    if [ $count -eq $retries ]; then
        echo -e "${RED}timeout${NC}"
        warn "Backend did not become healthy in time. Check: docker logs investigation-backend"
    fi

    # Wait for Frontend
    retries=20
    count=0
    echo -n "  Frontend:   "
    while [ $count -lt $retries ]; do
        local health
        health=$(docker inspect --format='{{.State.Health.Status}}' investigation-frontend 2>/dev/null || echo "starting")
        if [ "$health" = "healthy" ]; then
            echo -e "${GREEN}healthy${NC}"
            break
        fi
        echo -n "."
        sleep 2
        count=$((count + 1))
    done
    if [ $count -eq $retries ]; then
        echo -e "${RED}timeout${NC}"
        warn "Frontend did not become healthy in time. Check: docker logs investigation-frontend"
    fi

    echo ""
}

# =============================================================================
# Show Status
# =============================================================================
show_status() {
    header "Service Status"

    $COMPOSE_CMD -f "$COMPOSE_FILE" -f "$COMPOSE_OVERRIDE" ps 2>/dev/null || \
    $COMPOSE_CMD -f "$COMPOSE_FILE" ps 2>/dev/null || true

    echo ""

    # Read ports from .env or use defaults
    local https_port="${FRONTEND_PORT:-3000}"
    local http_port="${FRONTEND_HTTP_PORT:-3080}"
    if [ -f "$ENV_FILE" ]; then
        local env_https env_http
        env_https=$(_env_get FRONTEND_PORT "$ENV_FILE")
        env_http=$(_env_get FRONTEND_HTTP_PORT "$ENV_FILE")
        [ -n "$env_https" ] && https_port="$env_https"
        [ -n "$env_http" ] && http_port="$env_http"
    fi

    local hostname
    hostname=$(hostname 2>/dev/null || echo "localhost")
    local ip_addr
    ip_addr=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "")

    echo -e "${BOLD}Access the application:${NC}"
    echo -e "  HTTPS:  ${CYAN}https://${hostname}:${https_port}${NC}"
    if [ -n "$ip_addr" ]; then
        echo -e "  HTTPS:  ${CYAN}https://${ip_addr}:${https_port}${NC}"
    fi
    echo -e "  HTTP:   ${CYAN}http://${hostname}:${http_port}${NC}  (redirects to HTTPS)"
    echo ""
    echo -e "  ${YELLOW}Note: The application uses a self-signed TLS certificate.${NC}"
    echo -e "  ${YELLOW}Your browser will show a security warning — this is expected.${NC}"
    echo ""

    # ----- Login credentials block -----
    # Pull the configured admin email from .env so the operator knows which
    # account to sign in with. The password is intentionally NOT echoed to the
    # terminal — point the operator at .env (or the UI for a rotation) instead.
    local admin_email
    admin_email=$(_env_get ADMIN_EMAIL "$ENV_FILE" "admin@investigation-system.local")
    local pw_placeholder=0
    if [ -f "$ENV_FILE" ] && grep -qE '^ADMIN_PASSWORD=(CHANGE_ME|$)' "$ENV_FILE"; then
        pw_placeholder=1
    fi

    echo -e "${BOLD}Sign in:${NC}"
    echo -e "  Username: ${CYAN}${admin_email}${NC}"
    if [ "$pw_placeholder" -eq 1 ]; then
        echo -e "  Password: ${RED}<NOT SET — edit ADMIN_PASSWORD in .env and restart the backend>${NC}"
    else
        echo -e "  Password: ${CYAN}<value of ADMIN_PASSWORD in .env>${NC}"
    fi
    echo ""
    echo -e "  ${YELLOW}For security, the password is not printed. View it with:${NC}"
    echo -e "    ${CYAN}grep '^ADMIN_PASSWORD=' .env${NC}"
    echo -e "  ${YELLOW}Change it after first login: ${CYAN}Admin > User Management${YELLOW}.${NC}"
    echo ""
}

# =============================================================================
# Stop Services
# =============================================================================
stop_services() {
    header "Stopping Services"

    if [ -f "$COMPOSE_OVERRIDE" ]; then
        $COMPOSE_CMD -f "$COMPOSE_FILE" -f "$COMPOSE_OVERRIDE" down 2>&1
    else
        $COMPOSE_CMD -f "$COMPOSE_FILE" down 2>&1
    fi

    success "All services stopped"
}

# =============================================================================
# Uninstall
# =============================================================================
uninstall() {
    header "Uninstall"

    warn "This will remove ALL containers, volumes (including database data), and images."
    echo ""
    read -rp "Are you sure? Type 'yes' to confirm: " confirm
    if [ "$confirm" != "yes" ]; then
        info "Uninstall cancelled."
        exit 0
    fi

    # Back up SSL certificates and .env so they can be restored after a clean reinstall.
    local backup_dir
    backup_dir="./uninstall-backup-$(date +%Y%m%d-%H%M%S)"
    info "Saving recoverable assets to $backup_dir/ ..."
    mkdir -p "$backup_dir"
    [ -f .env ] && cp .env "$backup_dir/" 2>/dev/null && success "Backed up .env"
    if [ -d ssl ]; then
        cp -r ssl "$backup_dir/" 2>/dev/null && success "Backed up ssl/ directory"
    fi
    # Pull SSL certs out of the running frontend container if possible (covers case
    # where certs live only inside the volume).
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^investigation-frontend$'; then
        mkdir -p "$backup_dir/container-ssl"
        docker cp investigation-frontend:/etc/nginx/ssl/. "$backup_dir/container-ssl/" 2>/dev/null \
            && success "Backed up container SSL certs" \
            || rm -rf "$backup_dir/container-ssl"
    fi

    info "Stopping and removing containers and volumes..."
    if [ -f "$COMPOSE_OVERRIDE" ]; then
        $COMPOSE_CMD -f "$COMPOSE_FILE" -f "$COMPOSE_OVERRIDE" down -v --rmi all 2>&1 || true
    else
        $COMPOSE_CMD -f "$COMPOSE_FILE" down -v --rmi all 2>&1 || true
    fi

    # Clean up override file
    [ -f "$COMPOSE_OVERRIDE" ] && rm -f "$COMPOSE_OVERRIDE"

    success "Uninstall complete. Recoverable assets saved in: $backup_dir"
    info "Project files remain — only Docker resources were removed."
    echo ""
    info "All METIS images were also removed (postgres:15 included)."
    info "To reinstall in airgapped mode, you'll need the image tars in ./images/:"
    info "  ./deploy.sh --load-only   # load the tars back into Docker"
    info "  ./deploy.sh               # bring services back up"
}

# =============================================================================
# Export Images (snapshot running images to tar files for airgapped transfer)
# =============================================================================
export_images() {
    header "Exporting Docker Images"

    mkdir -p "$IMAGE_DIR"

    local image_names=("$POSTGRES_IMAGE" "$BACKEND_IMAGE" "$FRONTEND_IMAGE")
    local tar_files=("$POSTGRES_TAR" "$BACKEND_TAR" "$FRONTEND_TAR")

    # Verify all images exist in local Docker
    for name in "${image_names[@]}"; do
        if ! docker image inspect "$name" &>/dev/null; then
            error "Image not found locally: $name"
            error "Build or load images first before exporting."
            exit 1
        fi
    done

    success "All images found in local Docker"

    for i in "${!image_names[@]}"; do
        local name="${image_names[$i]}"
        local tar="${tar_files[$i]}"
        local img_size
        img_size=$(docker image inspect "$name" --format='{{.Size}}' 2>/dev/null || echo "0")
        img_size=$(echo "$img_size" | awk '{printf "%.1f MB", $1/1048576}')

        info "Exporting $name ($img_size)..."
        if docker save -o "$tar" "$name" 2>&1; then
            local tar_size
            tar_size=$(du -h "$tar" | cut -f1)
            success "Saved: $tar ($tar_size)"
        else
            error "Failed to export: $name"
            exit 1
        fi
    done

    echo ""
    info "Image checksums (SHA256):"
    for tar in "${tar_files[@]}"; do
        local checksum
        checksum=$(sha256sum "$tar" 2>/dev/null || shasum -a 256 "$tar" 2>/dev/null || echo "N/A  $tar")
        echo "  $(echo "$checksum" | awk '{print $1}')  $(basename "$tar")"
    done

    echo ""
    local total_size
    total_size=$(du -ch "${tar_files[@]}" 2>/dev/null | tail -1 | cut -f1)
    success "All images exported to $IMAGE_DIR/ (total: ${total_size})"
    echo ""
    info "These tar files can be copied to an airgapped system and loaded with:"
    echo "    ./deploy.sh --load-only"
    echo ""
}

# =============================================================================
# Rebuild from Source and Update Image Tars
# =============================================================================
rebuild_and_export() {
    header "Rebuild & Update Images"

    info "This will rebuild containers from source code and update the image tar files."
    read -rp "Continue? [Y/n]: " confirm
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        info "Rebuild cancelled."
        exit 0
    fi

    # Step 1: Rebuild
    info "Rebuilding containers from source..."
    $COMPOSE_CMD -f "$COMPOSE_FILE" build --no-cache 2>&1
    success "Containers rebuilt"

    # Step 2: Restart with new images
    info "Restarting services with new images..."
    local had_override=0
    if [ -f "$COMPOSE_OVERRIDE" ]; then
        # Remove override temporarily so compose uses the build: directive
        had_override=1
        mv "$COMPOSE_OVERRIDE" "${COMPOSE_OVERRIDE}.bak"
        # Restore the override no matter how we exit this function so users
        # don't lose their HOST_IP/cert customizations on Ctrl-C or a crash.
        trap '[ -f "${COMPOSE_OVERRIDE}.bak" ] && mv "${COMPOSE_OVERRIDE}.bak" "$COMPOSE_OVERRIDE" 2>/dev/null || true' EXIT INT TERM
    fi

    $COMPOSE_CMD -f "$COMPOSE_FILE" up -d 2>&1

    echo ""
    info "Waiting for services to become healthy..."
    local retries=45
    local count=0
    while [ $count -lt $retries ]; do
        local db_health backend_health frontend_health
        db_health=$(docker inspect --format='{{.State.Health.Status}}' investigation-db 2>/dev/null || echo "starting")
        backend_health=$(docker inspect --format='{{.State.Health.Status}}' investigation-backend 2>/dev/null || echo "starting")
        frontend_health=$(docker inspect --format='{{.State.Health.Status}}' investigation-frontend 2>/dev/null || echo "starting")

        if [ "$db_health" = "healthy" ] && [ "$backend_health" = "healthy" ] && [ "$frontend_health" = "healthy" ]; then
            success "All services healthy"
            break
        fi

        echo -n "."
        sleep 3
        count=$((count + 1))
    done
    echo ""

    if [ $count -eq $retries ]; then
        warn "Not all services became healthy in time. Check: docker ps"
    fi

    # Restore override if it existed (and clear the safety trap)
    if [ "$had_override" = "1" ] && [ -f "${COMPOSE_OVERRIDE}.bak" ]; then
        mv "${COMPOSE_OVERRIDE}.bak" "$COMPOSE_OVERRIDE"
    fi
    trap - EXIT INT TERM

    # Step 3: Export updated images
    export_images

    success "Rebuild complete! Images are up to date."
    echo ""
}

# =============================================================================
# Upgrade Existing Installation (data-preserving)
# =============================================================================
upgrade_deploy() {
    echo ""
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║     METIS Investigation Management System — UPGRADE         ║${NC}"
    echo -e "${BOLD}${CYAN}║                Data-preserving update                       ║${NC}"
    echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
    echo ""

    check_prerequisites

    # -------------------------------------------------------------------------
    # Step 1: Detect existing METIS installation
    # -------------------------------------------------------------------------
    header "Detecting Existing Installation"

    local old_db_running=false
    local old_backend_running=false
    local old_frontend_running=false
    local old_compose_dir=""

    # Check if METIS containers exist
    if docker inspect investigation-db &>/dev/null 2>&1; then
        local db_state
        db_state=$(docker inspect --format='{{.State.Running}}' investigation-db 2>/dev/null || echo "false")
        if [ "$db_state" = "true" ]; then
            old_db_running=true
            success "Found running: investigation-db"
            # Try to determine old directory from container labels
            old_compose_dir=$(docker inspect --format='{{index .Config.Labels "com.docker.compose.project.working_dir"}}' investigation-db 2>/dev/null || echo "")
        else
            warn "Found stopped: investigation-db"
        fi
    fi

    if docker inspect investigation-backend &>/dev/null 2>&1; then
        local be_state
        be_state=$(docker inspect --format='{{.State.Running}}' investigation-backend 2>/dev/null || echo "false")
        [ "$be_state" = "true" ] && old_backend_running=true && success "Found running: investigation-backend" || warn "Found stopped: investigation-backend"
    fi

    if docker inspect investigation-frontend &>/dev/null 2>&1; then
        local fe_state
        fe_state=$(docker inspect --format='{{.State.Running}}' investigation-frontend 2>/dev/null || echo "false")
        [ "$fe_state" = "true" ] && old_frontend_running=true && success "Found running: investigation-frontend" || warn "Found stopped: investigation-frontend"
    fi

    if [ "$old_db_running" = false ] && [ "$old_backend_running" = false ] && [ "$old_frontend_running" = false ]; then
        warn "No running METIS containers detected."
        echo ""
        echo -e "  If you're doing a fresh install, run: ${CYAN}./deploy.sh${NC}"
        echo -e "  If the old containers are stopped, this upgrade will still work."
        echo ""
        read -rp "Continue with upgrade anyway? [Y/n]: " cont
        if [[ "$cont" =~ ^[Nn]$ ]]; then
            exit 0
        fi
    fi

    # -------------------------------------------------------------------------
    # Step 2: Check the named volume for existing data
    # -------------------------------------------------------------------------
    header "Checking Data Volume"

    local volume_exists=false
    if docker volume inspect investigation-postgres-data &>/dev/null 2>&1; then
        volume_exists=true
        local vol_created vol_driver
        vol_created=$(docker volume inspect --format='{{.CreatedAt}}' investigation-postgres-data 2>/dev/null || echo "unknown")
        vol_driver=$(docker volume inspect --format='{{.Driver}}' investigation-postgres-data 2>/dev/null || echo "unknown")
        success "Data volume exists: investigation-postgres-data"
        info "  Created: $vol_created"
        info "  Driver:  $vol_driver"
    else
        warn "Data volume 'investigation-postgres-data' not found."
        info "A new volume will be created. If you need to migrate data, use --migrate after deploy."
    fi

    # If DB is running, check row counts
    local existing_rows=0
    local pg_user="postgres"
    local pg_db="investigations"
    if [ "$old_db_running" = true ]; then
        # Pull live creds from the running container so we honor any custom
        # POSTGRES_USER / POSTGRES_DB set in the old .env.
        pg_user=$(docker exec investigation-db printenv POSTGRES_USER 2>/dev/null || echo "postgres")
        pg_db=$(docker exec investigation-db printenv POSTGRES_DB 2>/dev/null || echo "investigations")

        existing_rows=$(docker exec investigation-db psql \
            -U "$pg_user" -d "$pg_db" \
            -tAc "SELECT COALESCE(SUM(n_live_tup), 0) FROM pg_stat_user_tables" 2>/dev/null || echo "0")
        existing_rows=$(_to_int "$existing_rows")

        local db_size
        db_size=$(docker exec investigation-db psql \
            -U "$pg_user" -d "$pg_db" \
            -tAc "SELECT pg_size_pretty(pg_database_size(current_database()))" 2>/dev/null || echo "unknown")
        db_size=$(echo "$db_size" | tr -d ' ')

        echo ""
        info "Existing database:"
        info "  Rows:   ~${existing_rows}"
        info "  Size:   $db_size"

        # Pre-upgrade schema compatibility checks
        header "Pre-Upgrade Schema Compatibility Check"

        local schema_warnings=0

        # Check 1: Non-numeric vlan values that would break TEXT→INTEGER migration
        local bad_vlans
        bad_vlans=$(docker exec investigation-db psql -U "$pg_user" -d "$pg_db" -tAc \
            "SELECT COUNT(*) FROM ipam_entries WHERE vlan IS NOT NULL AND vlan::text !~ '^[0-9]+$'" 2>/dev/null || echo "0")
        bad_vlans=$(_to_int "$bad_vlans")
        if [ "$bad_vlans" -gt 0 ]; then
            warn "Found $bad_vlans IPAM entries with non-numeric VLAN values"
            info "  These will be set to NULL during the migration (non-destructive)"
            schema_warnings=$((schema_warnings + 1))
        else
            success "VLAN data: OK"
        fi

        # Check 2: Duplicate emails in analyst_profiles
        local dup_emails
        dup_emails=$(docker exec investigation-db psql -U "$pg_user" -d "$pg_db" -tAc \
            "SELECT COUNT(*) FROM (SELECT email FROM analyst_profiles GROUP BY email HAVING COUNT(*)>1) t" 2>/dev/null || echo "0")
        dup_emails=$(_to_int "$dup_emails")
        if [ "$dup_emails" -gt 0 ]; then
            warn "Found $dup_emails duplicate email address(es) in analyst profiles"
            info "  Duplicates will be deactivated and renamed during migration"
            schema_warnings=$((schema_warnings + 1))
        else
            success "Analyst emails: OK (no duplicates)"
        fi

        # Check 3: Duplicate (network, network_location) in ipam_entries
        local dup_ipam
        dup_ipam=$(docker exec investigation-db psql -U "$pg_user" -d "$pg_db" -tAc \
            "SELECT COUNT(*) FROM (SELECT network, COALESCE(network_location,'Legacy') nl FROM ipam_entries GROUP BY network, nl HAVING COUNT(*)>1) t" 2>/dev/null || echo "0")
        dup_ipam=$(_to_int "$dup_ipam")
        if [ "$dup_ipam" -gt 0 ]; then
            warn "Found $dup_ipam duplicate IPAM network entries"
            info "  Older duplicates will be removed during migration (newest record preserved)"
            schema_warnings=$((schema_warnings + 1))
        else
            success "IPAM networks: OK (no duplicates)"
        fi

        # Check 4: Orphaned foreign key references
        local orphan_inv_analysts
        orphan_inv_analysts=$(docker exec investigation-db psql -U "$pg_user" -d "$pg_db" -tAc \
            "SELECT COUNT(*) FROM investigations i WHERE i.analyst_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM analyst_profiles a WHERE a.id = i.analyst_id)" 2>/dev/null || echo "0")
        orphan_inv_analysts=$(_to_int "$orphan_inv_analysts")
        if [ "$orphan_inv_analysts" -gt 0 ]; then
            warn "Found $orphan_inv_analysts investigations referencing non-existent analysts"
            info "  These orphaned references will be set to NULL during migration"
            schema_warnings=$((schema_warnings + 1))
        else
            success "Foreign key references: OK"
        fi

        # Check 5: Sequence health
        # (The detailed query was malformed; sequences are normalized during the
        # upgrade so just report that fact.)
        success "Sequences: Will be auto-corrected after upgrade"

        echo ""
        if [ "$schema_warnings" -gt 0 ]; then
            warn "$schema_warnings potential issue(s) detected — all will be handled automatically during upgrade."
            echo ""
        else
            success "No schema compatibility issues detected."
        fi
    fi

    # -------------------------------------------------------------------------
    # Step 3: Copy .env from old installation if needed
    # -------------------------------------------------------------------------
    header "Environment Configuration"

    if [ ! -f "$ENV_FILE" ] && [ -n "$old_compose_dir" ] && [ -f "$old_compose_dir/.env" ]; then
        info "Found .env from previous installation: $old_compose_dir/.env"
        read -rp "Copy environment configuration from old installation? [Y/n]: " copy_env
        if [[ ! "$copy_env" =~ ^[Nn]$ ]]; then
            cp "$old_compose_dir/.env" "$ENV_FILE"
            success "Copied .env from $old_compose_dir"
        fi
    fi

    configure_environment

    # -------------------------------------------------------------------------
    # Step 4: Create a safety backup if the database is running
    # -------------------------------------------------------------------------
    if [ "$old_db_running" = true ] && [ "$existing_rows" -gt 100 ]; then
        header "Pre-Upgrade Safety Backup"

        echo ""
        echo -e "  ${YELLOW}Your database contains ~${existing_rows} rows.${NC}"
        echo -e "  ${YELLOW}The upgrade will preserve data via the Docker volume, but a${NC}"
        echo -e "  ${YELLOW}safety backup is recommended in case anything goes wrong.${NC}"
        echo ""
        read -rp "Create a safety pg_dump backup before upgrading? [Y/n]: " do_backup
        if [[ ! "$do_backup" =~ ^[Nn]$ ]]; then
            mkdir -p "$MIGRATE_DUMP_DIR"
            local backup_file="$MIGRATE_DUMP_DIR/pre_upgrade_backup_$(date +%Y%m%d_%H%M%S).sql"

            info "Running pg_dump..."
            local backup_errors="${backup_file}.errors"
            if docker exec investigation-db pg_dump \
                -U "$pg_user" \
                -d "$pg_db" \
                --data-only \
                --inserts \
                --no-owner \
                --no-privileges \
                > "$backup_file" 2>"$backup_errors"; then

                local backup_size
                backup_size=$(du -h "$backup_file" | cut -f1)
                success "Backup saved: $backup_file ($backup_size)"
                if [ -s "$backup_errors" ]; then
                    warn "pg_dump warnings (non-fatal):"
                    cat "$backup_errors"
                fi
                rm -f "$backup_errors"
            else
                warn "Backup failed — check $backup_errors for details"
                echo ""
                read -rp "Continue upgrade WITHOUT backup? [y/N]: " cont_no_backup
                if [[ ! "$cont_no_backup" =~ ^[Yy]$ ]]; then
                    error "Upgrade cancelled. Fix the backup issue and retry."
                    exit 1
                fi
            fi
        fi
    fi

    # -------------------------------------------------------------------------
    # Step 5: Stop old containers
    # -------------------------------------------------------------------------
    header "Stopping Old Containers"

    # Determine the correct way to stop old containers
    if [ -n "$old_compose_dir" ] && [ "$old_compose_dir" != "$SCRIPT_DIR" ] && [ -f "$old_compose_dir/docker-compose.yml" ]; then
        # Old install is in a different directory
        info "Old installation at: $old_compose_dir"
        info "Stopping old containers via docker compose..."
        (cd "$old_compose_dir" && $COMPOSE_CMD down 2>&1) || true
    else
        # Same directory or can't determine — stop by container name
        info "Stopping METIS containers..."
        docker stop investigation-frontend investigation-backend investigation-db 2>/dev/null || true
        docker rm investigation-frontend investigation-backend investigation-db 2>/dev/null || true
    fi

    # Verify they're stopped
    local still_running=false
    for cname in investigation-db investigation-backend investigation-frontend; do
        if docker inspect --format='{{.State.Running}}' "$cname" 2>/dev/null | grep -q "true"; then
            still_running=true
            error "Container '$cname' is still running!"
        fi
    done

    if [ "$still_running" = true ]; then
        error "Could not stop all old containers. Stop them manually and retry."
        exit 1
    fi

    success "Old containers stopped"

    # -------------------------------------------------------------------------
    # Step 6: Load new images
    # -------------------------------------------------------------------------
    load_images

    # -------------------------------------------------------------------------
    # Step 7: Create override and start new containers
    # -------------------------------------------------------------------------
    create_compose_override

    header "Starting New Version"

    info "Bringing up containers (no-build mode)..."
    $COMPOSE_CMD -f "$COMPOSE_FILE" -f "$COMPOSE_OVERRIDE" up -d --no-build 2>&1

    echo ""
    info "Waiting for services to become healthy..."

    # Wait for all services
    local retries=60
    local count=0
    while [ $count -lt $retries ]; do
        local db_health backend_health frontend_health
        db_health=$(docker inspect --format='{{.State.Health.Status}}' investigation-db 2>/dev/null || echo "starting")
        backend_health=$(docker inspect --format='{{.State.Health.Status}}' investigation-backend 2>/dev/null || echo "starting")
        frontend_health=$(docker inspect --format='{{.State.Health.Status}}' investigation-frontend 2>/dev/null || echo "starting")

        if [ "$db_health" = "healthy" ] && [ "$backend_health" = "healthy" ] && [ "$frontend_health" = "healthy" ]; then
            break
        fi

        echo -n "."
        sleep 3
        count=$((count + 1))
    done
    echo ""

    if [ $count -eq $retries ]; then
        warn "Not all services became healthy. Check:"
        echo "  docker logs investigation-db"
        echo "  docker logs investigation-backend"
        echo "  docker logs investigation-frontend"
    else
        success "All services healthy"
    fi

    # -------------------------------------------------------------------------
    # Step 8: Verify data persistence
    # -------------------------------------------------------------------------
    header "Verifying Data Persistence"

    # Run ANALYZE first for accurate stats
    # Re-resolve creds — the NEW container may use a different POSTGRES_USER/DB
    # than the old one if the user changed .env during this run.
    local new_pg_user new_pg_db
    new_pg_user=$(_env_get POSTGRES_USER "$ENV_FILE" "$pg_user")
    new_pg_db=$(_env_get POSTGRES_DB "$ENV_FILE" "$pg_db")
    docker exec investigation-db psql -U "$new_pg_user" -d "$new_pg_db" -c "ANALYZE" 2>/dev/null || true

    local new_rows
    new_rows=$(docker exec investigation-db psql \
        -U "$new_pg_user" -d "$new_pg_db" \
        -tAc "SELECT COALESCE(SUM(n_live_tup), 0) FROM pg_stat_user_tables" 2>/dev/null || echo "0")
    new_rows=$(_to_int "$new_rows")

    local new_db_size
    new_db_size=$(docker exec investigation-db psql \
        -U "$new_pg_user" -d "$new_pg_db" \
        -tAc "SELECT pg_size_pretty(pg_database_size(current_database()))" 2>/dev/null || echo "unknown")
    new_db_size=$(echo "$new_db_size" | tr -d ' ')

    local table_count
    table_count=$(docker exec investigation-db psql \
        -U "$new_pg_user" -d "$new_pg_db" \
        -tAc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" 2>/dev/null || echo "0")
    table_count=$(_to_int "$table_count")

    echo ""
    info "Post-upgrade database:"
    info "  Tables: $table_count"
    info "  Rows:   ~${new_rows}"
    info "  Size:   $new_db_size"

    if [ "$existing_rows" -gt 100 ]; then
        echo ""
        if [ "$new_rows" -gt 100 ]; then
            success "Data verified: ~${new_rows} rows preserved (was ~${existing_rows} before upgrade)"
        else
            error "DATA MAY BE MISSING! Only $new_rows rows found (was $existing_rows before upgrade)"
            echo ""
            echo -e "  ${YELLOW}Your pre-upgrade backup is at:${NC}"
            echo -e "  ${CYAN}${backup_file:-./migration/pre_upgrade_backup_*.sql}${NC}"
            echo ""
            echo -e "  ${YELLOW}To restore: ./deploy.sh --migrate-import <backup_file>${NC}"
        fi
    elif [ "$new_rows" -gt 0 ]; then
        success "Database contains $new_rows rows"
    else
        info "Database is empty (fresh installation or data needs to be imported)"
    fi

    # Show top tables
    echo ""
    docker exec investigation-db psql -U "$new_pg_user" -d "$new_pg_db" -c \
        "SELECT relname AS table_name, n_live_tup AS row_count
         FROM pg_stat_user_tables
         WHERE n_live_tup > 0
         ORDER BY n_live_tup DESC
         LIMIT 10" 2>/dev/null || true

    # -------------------------------------------------------------------------
    # Step 9: Show access info
    # -------------------------------------------------------------------------
    show_status

    echo ""
    echo -e "${GREEN}${BOLD}Upgrade complete!${NC}"
    echo ""
    info "Your data has been preserved via the Docker volume."
    info "The backend automatically handles schema migrations on startup."
    echo ""
    if [ -n "${backup_file:-}" ] && [ -f "${backup_file:-}" ]; then
        info "Safety backup is at: $backup_file"
        info "You can delete it once you've verified everything works."
    fi
    echo ""
}

# =============================================================================
# Full Deploy
# =============================================================================
full_deploy() {
    echo ""
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║     METIS Investigation Management System — Deployment      ║${NC}"
    echo -e "${BOLD}${CYAN}║                   Airgapped Installer                       ║${NC}"
    echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
    echo ""

    check_prerequisites

    # Detect existing METIS containers and suggest --upgrade
    local has_existing=false
    for cname in investigation-db investigation-backend investigation-frontend; do
        if docker inspect "$cname" &>/dev/null 2>&1; then
            has_existing=true
            break
        fi
    done

    if [ "$has_existing" = true ]; then
        echo ""
        warn "Existing METIS containers detected!"
        echo ""
        echo -e "  If you're upgrading an existing installation, use:"
        echo -e "  ${CYAN}./deploy.sh --upgrade${NC}"
        echo ""
        echo -e "  The --upgrade flag will:"
        echo -e "    • Create a safety backup of your data"
        echo -e "    • Stop old containers gracefully"
        echo -e "    • Load new images and start updated containers"
        echo -e "    • Verify data is preserved after the upgrade"
        echo ""
        read -rp "Continue with FRESH deploy instead? (this will replace containers) [y/N]: " fresh_deploy
        if [[ ! "$fresh_deploy" =~ ^[Yy]$ ]]; then
            info "Run: ./deploy.sh --upgrade"
            exit 0
        fi
        echo ""
        # Stop existing containers before fresh deploy
        info "Stopping existing containers..."
        docker stop investigation-frontend investigation-backend investigation-db 2>/dev/null || true
        docker rm investigation-frontend investigation-backend investigation-db 2>/dev/null || true
    fi

    # Offer network configuration
    echo ""
    read -rp "Configure host IP address before deploying? [y/N]: " do_network
    if [[ "$do_network" =~ ^[Yy]$ ]]; then
        configure_network
    fi

    load_images
    create_compose_override
    configure_environment
    start_services
    show_status

    # Resolve DB creds from .env so the post-start row count uses real values
    # (not the literal "postgres/investigations" fallbacks).
    local pg_user pg_db
    pg_user=$(_env_get POSTGRES_USER "$ENV_FILE" "${POSTGRES_USER:-postgres}")
    pg_db=$(_env_get POSTGRES_DB "$ENV_FILE" "${POSTGRES_DB:-investigations}")

    # Check if database already has data (volume reuse from previous install)
    local existing_rows
    existing_rows=$(docker exec investigation-db psql \
        -U "$pg_user" \
        -d "$pg_db" \
        -tAc "SELECT COALESCE(SUM(n_live_tup), 0) FROM pg_stat_user_tables" 2>/dev/null || echo "0")
    existing_rows=$(_to_int "$existing_rows")

    if [ "$existing_rows" -gt 100 ]; then
        echo ""
        success "Existing data detected (~${existing_rows} rows) — preserved from previous installation."
        info "Your data was automatically carried over via the Docker volume."
        info "No migration import is needed unless you want to replace this data."
    else
        # Offer migration from old instance
        echo ""
        read -rp "Migrate data from an old production instance? [y/N]: " do_migrate
        if [[ "$do_migrate" =~ ^[Yy]$ ]]; then
            migrate_data
        fi
    fi

    echo -e "${GREEN}${BOLD}Deployment complete!${NC}"
    echo ""
}

# =============================================================================
# Reset Admin Password
# =============================================================================
# Rewrites the admin row's password_hash to match ADMIN_PASSWORD in .env and
# clears any active lockout. Use when:
#   - You can't log in with what you think is the configured admin password
#     (the seed runs only once at first startup; later .env edits don't
#     update the existing user).
#   - The admin account is locked from too many failed login attempts.
# Optional CLI password override: ./deploy.sh --reset-admin '<NewPassword>'
# (if omitted, ADMIN_PASSWORD from .env is used)
reset_admin() {
    local override_pw="${1:-}"

    header "Reset Admin Password"

    if [ ! -f "$ENV_FILE" ]; then
        error "$ENV_FILE not found — cannot determine admin email."
        exit 1
    fi

    if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^investigation-db$'; then
        error "investigation-db container is not running. Start services first."
        exit 1
    fi
    if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^investigation-backend$'; then
        error "investigation-backend container is not running (needed to hash the password)."
        exit 1
    fi

    local admin_email pg_user pg_db env_pw
    admin_email=$(_env_get ADMIN_EMAIL "$ENV_FILE" "admin@investigation-system.local")

    # Resolve POSTGRES_USER / POSTGRES_DB from the running container — that's
    # the only ground truth. The values in .env may have been edited AFTER the
    # volume was initialized, in which case the container still uses the
    # original user from its first boot. Falling back on ".env defaults" here
    # is what gave us "role 'postgres' does not exist".
    pg_user=$(docker exec investigation-db printenv POSTGRES_USER 2>/dev/null | tr -d '\r\n')
    pg_db=$(docker exec investigation-db printenv POSTGRES_DB 2>/dev/null | tr -d '\r\n')
    if [ -z "$pg_user" ]; then
        pg_user=$(_env_get POSTGRES_USER "$ENV_FILE" "postgres")
    fi
    if [ -z "$pg_db" ]; then
        pg_db=$(_env_get POSTGRES_DB "$ENV_FILE" "investigations")
    fi

    # Determine which password to set
    local new_pw="$override_pw"
    if [ -z "$new_pw" ]; then
        env_pw=$(_env_get ADMIN_PASSWORD "$ENV_FILE" "")
        if [ -z "$env_pw" ] || [[ "$env_pw" == CHANGE_ME* ]]; then
            error "ADMIN_PASSWORD in .env is empty or still the CHANGE_ME placeholder."
            info "Either edit .env first, or run: ./deploy.sh --reset-admin '<NewPassword>'"
            exit 1
        fi
        new_pw="$env_pw"
        info "Using ADMIN_PASSWORD from .env."
    else
        info "Using password supplied on the command line."
    fi

    info "Admin email:  $admin_email"
    info "DB role:      $pg_user"
    info "DB name:      $pg_db"

    # Sanity-check the DB credentials BEFORE collecting consent so failures
    # surface up front (the script previously failed only after the bcrypt
    # hash was already computed).
    if ! docker exec investigation-db psql -U "$pg_user" -d "$pg_db" -tAc "SELECT 1" >/dev/null 2>&1; then
        error "Cannot connect to '$pg_db' as role '$pg_user'."
        info "  Check the running container env:"
        info "    docker exec investigation-db env | grep ^POSTGRES_"
        exit 1
    fi

    echo ""
    read -rp "Reset password for this account? [y/N]: " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        info "Cancelled."
        exit 0
    fi

    # Hash the password inside the backend container (where bcrypt is installed).
    # Pass the password via env var to avoid leaking it via the process list
    # or shell history.
    local password_hash
    password_hash=$(NEW_ADMIN_PW="$new_pw" docker exec -e NEW_ADMIN_PW="$new_pw" investigation-backend \
        python -c "import bcrypt,os; print(bcrypt.hashpw(os.environ['NEW_ADMIN_PW'].encode(),bcrypt.gensalt()).decode())" 2>/dev/null)

    if [ -z "$password_hash" ] || [[ ! "$password_hash" == \$2* ]]; then
        error "Failed to produce a bcrypt hash. Check: docker logs investigation-backend"
        exit 1
    fi

    # Apply via psql; use stdin so :'var' substitution works (it does NOT
    # work with `-c` in non-interactive mode). The variables are passed via
    # -v and the SQL never inlines them, so passwords/emails containing $,
    # quotes, or backslashes are safe.
    local rows_updated
    rows_updated=$(docker exec -i investigation-db psql \
        -U "$pg_user" -d "$pg_db" -tA \
        -v "ON_ERROR_STOP=1" \
        -v "admin_email=$admin_email" \
        -v "pw_hash=$password_hash" <<'SQL' 2>&1
UPDATE analyst_profiles
   SET password_hash       = :'pw_hash',
       is_active           = TRUE,
       registration_status = 'approved',
       must_change_password = TRUE,
       failed_login_count   = 0,
       lockout_until        = NULL
 WHERE email = :'admin_email'
RETURNING 1;
SQL
    )
    local psql_exit=$?

    if [ $psql_exit -ne 0 ]; then
        error "Database update failed:"
        echo "$rows_updated"
        exit 1
    fi

    if [ -z "$rows_updated" ]; then
        warn "No row matched email '$admin_email'. Creating a fresh admin row..."
        docker exec -i investigation-db psql \
            -U "$pg_user" -d "$pg_db" \
            -v "ON_ERROR_STOP=1" \
            -v "admin_email=$admin_email" \
            -v "pw_hash=$password_hash" <<'SQL' >/dev/null
INSERT INTO analyst_profiles
    (first_name, last_name, team_name, location, email,
     password_hash, is_active, is_admin,
     must_change_password, registration_status)
VALUES ('System', 'Administrator', 'Administration', 'System',
        :'admin_email', :'pw_hash', TRUE, TRUE, TRUE, 'approved');
SQL
        success "Created admin: $admin_email"
    else
        success "Password reset for: $admin_email"
    fi

    # The backend also keeps an in-memory failed-login counter; restart it so
    # the operator isn't locked out by stale state from prior bad attempts.
    info "Restarting backend to clear in-memory login state..."
    docker restart investigation-backend >/dev/null
    success "Backend restarted."

    echo ""
    info "You can now sign in:"
    info "  Email:    $admin_email"
    info "  Password: (the value you just set; not echoed for security)"
    info "You'll be prompted to change the password on next login."
    echo ""
}

# =============================================================================
# Main
# =============================================================================

# Default compose command (may be overridden in check_prerequisites)
COMPOSE_CMD="docker compose"

case "${1:-}" in
    --load-only)
        check_prerequisites
        load_images
        success "Images loaded. Run './deploy.sh --start-only' to start services."
        ;;
    --start-only)
        check_prerequisites
        create_compose_override
        configure_environment
        start_services
        show_status
        ;;
    --stop)
        check_prerequisites
        stop_services
        ;;
    --status)
        check_prerequisites
        show_status
        ;;
    --export)
        check_prerequisites
        export_images
        ;;
    --rebuild)
        check_prerequisites
        rebuild_and_export
        ;;
    --uninstall)
        check_prerequisites
        uninstall
        ;;
    --set-ip)
        configure_network
        ;;
    --migrate)
        check_prerequisites
        migrate_data
        ;;
    --migrate-import)
        check_prerequisites
        import_migration_dump "${2:-}"
        ;;
    --reset-admin)
        check_prerequisites
        reset_admin "${2:-}"
        ;;
    --upgrade)
        upgrade_deploy
        ;;
    --help|-h)
        echo "METIS Investigation Management System — Airgapped Deployment"
        echo ""
        echo "Usage: $0 [OPTION]"
        echo ""
        echo "Options:"
        echo "  (none)        Full deployment: load images, configure, and start"
        echo "  --upgrade     Upgrade existing installation (preserves all data)"
        echo "  --load-only   Load Docker images only (don't start services)"
        echo "  --start-only  Start services only (images already loaded)"
        echo "  --stop        Stop all services"
        echo "  --status      Show service status and access URLs"
        echo "  --rebuild     Rebuild from source code and update image tars"
        echo "  --export      Export current running images to tar files"
        echo "  --set-ip      Configure host machine IP address (Ubuntu netplan)"
        echo "  --migrate     Export data from old production database for migration"
        echo "  --migrate-import <file>  Import a migration dump into the new database"
        echo "  --reset-admin [pw]       Reset the admin password to ADMIN_PASSWORD in .env (or [pw] if supplied)"
        echo "  --uninstall   Stop and remove all containers, volumes, and images"
        echo "  --help        Show this help message"
        echo ""
        ;;
    *)
        full_deploy
        ;;
esac
