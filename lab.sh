#!/usr/bin/env bash
# =============================================================================
# lab.sh — PQC Lab Management Script
# =============================================================================
# Usage:
#   ./lab.sh up        — Generate certs, build images, start all containers
#   ./lab.sh down      — Stop and remove containers (keeps volumes)
#   ./lab.sh clean     — Stop containers AND delete volumes + certs
#   ./lab.sh scan      — Run a full PQC assessment scan against the lab
#   ./lab.sh status    — Show container health and open ports
#   ./lab.sh logs      — Tail logs from all containers
#   ./lab.sh results   — List saved scan results
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"
ENV_FILE="$SCRIPT_DIR/.env"
SCANNER_URL="http://localhost:8000"

# Colours
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

banner() {
  echo -e "${CYAN}"
  echo "╔══════════════════════════════════════════════════════════════════╗"
  echo "║      PQC Migration Toolkit — Docker Lab Environment             ║"
  echo "║      Automated Post-Quantum Cryptography Research               ║"
  echo "╚══════════════════════════════════════════════════════════════════╝"
  echo -e "${NC}"
}

info()    { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; }
section() { echo -e "\n${BLUE}${BOLD}── $* ──────────────────────────────────────────${NC}"; }

# ---------------------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------------------
check_deps() {
  section "Checking dependencies"
  local missing=0
  for cmd in docker openssl curl; do
    if command -v "$cmd" &>/dev/null; then
      info "  ✓ $cmd $(${cmd} --version 2>&1 | head -1)"
    else
      error "  ✗ $cmd not found"
      ((missing++))
    fi
  done
  if ! docker compose version &>/dev/null 2>&1; then
    error "  ✗ docker compose (v2) not found — install Docker Desktop or docker-compose-plugin"
    ((missing++))
  else
    info "  ✓ docker compose $(docker compose version --short)"
  fi
  [ "$missing" -gt 0 ] && { error "Install missing dependencies and retry."; exit 1; }
}

# ---------------------------------------------------------------------------
# Environment setup
# ---------------------------------------------------------------------------
setup_env() {
  if [ ! -f "$ENV_FILE" ]; then
    info "Creating .env from .env.example"
    cp "$SCRIPT_DIR/.env.example" "$ENV_FILE"
    warn "Review $ENV_FILE and change passwords before production use!"
  fi
  # Create host log directory
  mkdir -p /var/log/pqc-lab/nginx 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Certificate generation
# ---------------------------------------------------------------------------
gen_certs() {
  section "Generating TLS certificates"
  if [ -f "$SCRIPT_DIR/certs/ca/ca.crt" ]; then
    warn "Certificates already exist. Skipping generation."
    warn "Delete certs/ and re-run to regenerate."
    return
  fi
  bash "$SCRIPT_DIR/scripts/gen-certs.sh"
  info "✓ Certificates generated in certs/"
}

# ---------------------------------------------------------------------------
# Copy certs into service SSL directories
# ---------------------------------------------------------------------------
stage_certs() {
  section "Staging certificates into service directories"

  # nginx
  mkdir -p "$SCRIPT_DIR/nginx/ssl"
  cp "$SCRIPT_DIR/certs/nginx/"*.{key,crt,pem} "$SCRIPT_DIR/nginx/ssl/" 2>/dev/null || true
  info "  ✓ nginx certs staged"

  # api
  mkdir -p "$SCRIPT_DIR/api/ssl"
  cp "$SCRIPT_DIR/certs/api/"*.{key,crt,pem} "$SCRIPT_DIR/api/ssl/" 2>/dev/null || true
  info "  ✓ api certs staged"

  # postgres
  mkdir -p "$SCRIPT_DIR/postgres/ssl"
  cp "$SCRIPT_DIR/certs/postgres/"*.{key,crt} "$SCRIPT_DIR/postgres/ssl/" 2>/dev/null || true
  info "  ✓ postgres certs staged"

  # monitoring
  mkdir -p "$SCRIPT_DIR/monitoring/ssl"
  cp "$SCRIPT_DIR/certs/monitoring/"*.{key,crt,pem} "$SCRIPT_DIR/monitoring/ssl/" 2>/dev/null || true
  info "  ✓ monitoring certs staged"
}

# ---------------------------------------------------------------------------
# Up
# ---------------------------------------------------------------------------
cmd_up() {
  banner
  check_deps
  setup_env
  gen_certs
  stage_certs

  section "Building and starting containers"
  docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" \
    up --build --detach --remove-orphans

  section "Waiting for services to become healthy"
  local services=(pqc-nginx-web pqc-api-server pqc-postgres-db pqc-monitoring pqc-scanner)
  for container in "${services[@]}"; do
    local max=30 count=0
    echo -n "  Waiting for $container "
    while [ $count -lt $max ]; do
      status=$(docker inspect --format='{{.State.Health.Status}}' "$container" 2>/dev/null || echo "starting")
      if [ "$status" = "healthy" ]; then
        echo -e " ${GREEN}✓ healthy${NC}"
        break
      fi
      echo -n "."
      sleep 2
      ((count++))
    done
    if [ $count -ge $max ]; then
      echo -e " ${YELLOW}⚠ timeout (check: docker logs $container)${NC}"
    fi
  done

  section "Lab is ready!"
  echo ""
  echo -e "  ${BOLD}Service URLs:${NC}"
  echo -e "  ${GREEN}nginx Web Server${NC}   → https://localhost        (RSA-2048 TLS)"
  echo -e "  ${GREEN}FastAPI Server${NC}     → https://localhost:8443   (ECDSA P-256 TLS)"
  echo -e "  ${GREEN}PostgreSQL${NC}         → localhost:5432            (RSA-4096 mutual TLS)"
  echo -e "  ${GREEN}Prometheus${NC}         → http://localhost:9090    (RSA-2048 TLS on :9443)"
  echo -e "  ${GREEN}Grafana${NC}            → http://localhost:3001    (admin / see .env)"
  echo -e "  ${GREEN}PQC Scanner API${NC}    → http://localhost:8000    "
  echo -e "  ${GREEN}Scanner Docs${NC}       → http://localhost:8000/docs"
  echo ""
  echo -e "  ${BOLD}Quick scan:${NC}"
  echo -e "  ${CYAN}curl -s http://localhost:8000/scan-lab | python3 -m json.tool${NC}"
}

# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------
cmd_scan() {
  section "Running PQC assessment scan"
  info "Target: $SCANNER_URL/scan-lab"
  echo ""
  if ! curl -sf "$SCANNER_URL/health" &>/dev/null; then
    error "Scanner not responding at $SCANNER_URL — is the lab running? (./lab.sh up)"
    exit 1
  fi

  echo -e "${CYAN}Initiating full lab scan...${NC}"
  RESULT=$(curl -sf -X POST "$SCANNER_URL/scan-lab" \
    -H "Content-Type: application/json" \
    -d '{"target":"172.28.0.0/24","ports":"443,8443,5432,9443","full_report":true}')

  if [ -z "$RESULT" ]; then
    error "Empty response from scanner"
    exit 1
  fi

  echo "$RESULT" | python3 -c "
import json, sys
data = json.load(sys.stdin)
print()
print('╔══════════════════════════════════════════════════════════════╗')
print('║                PQC Lab Scan Results                         ║')
print('╠══════════════════════════════════════════════════════════════╣')
summary = data.get('summary', {})
print(f'║  Targets scanned:    {summary.get(\"total_targets\", 0):<38} ║')
print(f'║  Reachable:          {summary.get(\"reachable\", 0):<38} ║')
print(f'║  CRITICAL risk:      {summary.get(\"critical\", 0):<38} ║')
print(f'║  Quantum vulnerable: {summary.get(\"quantum_vulnerable\", 0):<38} ║')
print(f'║  Overall risk:       {summary.get(\"overall_risk\", \"?\"):<38} ║')
print('╠══════════════════════════════════════════════════════════════╣')
print('║  Per-Target Results:                                         ║')
for t in data.get('lab_targets', []):
    name = t.get('name', '?')[:15]
    ip   = t.get('ip', '?')
    risk = t.get('risk', {})
    level = risk.get('risk_level', '?')
    score = risk.get('composite_score', 0)
    algo  = risk.get('key_algorithm', '?')
    reach = '✓' if t.get('tls_profile', {}).get('reachable') else '✗'
    print(f'║  {reach} {name:<15} {ip:<14} {algo:<8} {level:<10} {score:>5.1f}/100 ║')
print('╠══════════════════════════════════════════════════════════════╣')
plan = data.get('migration_plan', {})
print(f'║  Migration: {plan.get(\"summary\", \"\")[:50]:<50} ║')
print(f'║  LOE: {plan.get(\"total_loe_days\", 0)} engineer-days{\"\":>43} ║')
print('╚══════════════════════════════════════════════════════════════╝')
print()
print(f'  Scan ID:  {data.get(\"scan_id\", \"?\")}')
print(f'  Elapsed:  {data.get(\"elapsed_sec\", 0)}s')
print(f'  Full report: curl {sys.argv[0] if len(sys.argv) > 1 else \"http://localhost:8000\"}/results/{data.get(\"scan_id\", \"?\")}')
" "$SCANNER_URL"
}

# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------
cmd_status() {
  section "Container status"
  docker compose -f "$COMPOSE_FILE" ps --format "table {{.Name}}\t{{.Status}}\t{{.Ports}}"
  echo ""
  section "Network"
  docker network inspect pqc-lab-net \
    --format '{{range .Containers}}  {{.IPv4Address}}  {{.Name}}{{"\n"}}{{end}}' 2>/dev/null || \
    warn "Network not running — start with: ./lab.sh up"
}

# ---------------------------------------------------------------------------
# Down / Clean
# ---------------------------------------------------------------------------
cmd_down() {
  section "Stopping lab"
  docker compose -f "$COMPOSE_FILE" down
  info "Containers stopped. Data volumes preserved."
  info "Run './lab.sh clean' to also remove volumes and certificates."
}

cmd_clean() {
  section "Cleaning lab (volumes + certs)"
  docker compose -f "$COMPOSE_FILE" down -v --remove-orphans
  rm -rf "$SCRIPT_DIR/certs"
  rm -f  "$SCRIPT_DIR/nginx/ssl/"* \
         "$SCRIPT_DIR/api/ssl/"* \
         "$SCRIPT_DIR/postgres/ssl/"* \
         "$SCRIPT_DIR/monitoring/ssl/"* 2>/dev/null || true
  info "✓ Volumes deleted. Run './lab.sh up' to start fresh."
}

# ---------------------------------------------------------------------------
# Logs / Results
# ---------------------------------------------------------------------------
cmd_logs() {
  docker compose -f "$COMPOSE_FILE" logs -f --tail=50
}

cmd_results() {
  section "Saved scan results"
  curl -sf "$SCANNER_URL/results" | python3 -m json.tool || \
    error "Scanner not running — start with: ./lab.sh up"
}

# ---------------------------------------------------------------------------
# Main dispatcher
# ---------------------------------------------------------------------------
case "${1:-help}" in
  up)      cmd_up      ;;
  down)    cmd_down    ;;
  clean)   cmd_clean   ;;
  scan)    cmd_scan    ;;
  status)  cmd_status  ;;
  logs)    cmd_logs    ;;
  results) cmd_results ;;
  *)
    banner
    echo "Usage: $0 <command>"
    echo ""
    echo "  up        Build and start the full PQC lab"
    echo "  down      Stop containers (keep data)"
    echo "  clean     Stop containers + delete volumes and certs"
    echo "  scan      Run a full PQC assessment scan"
    echo "  status    Show container health and IPs"
    echo "  logs      Tail all container logs"
    echo "  results   List saved scan reports"
    echo ""
    ;;
esac
