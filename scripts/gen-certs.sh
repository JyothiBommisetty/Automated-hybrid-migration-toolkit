#!/usr/bin/env bash
# =============================================================================
# gen-certs.sh
# Generates a Root CA + per-service TLS certificates for the PQC lab.
#
# Certificate configurations (intentionally varied for scanning research):
#   nginx      -> RSA-2048  + SHA-256  (common legacy config, Shor-vulnerable)
#   api        -> ECDSA P-256 + SHA-256 (modern classical, still Shor-vulnerable)
#   postgres   -> RSA-4096  + SHA-256  (stronger RSA, mutual TLS)
#   monitoring -> RSA-2048  + SHA-256  (standard baseline)
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="$SCRIPT_DIR/../certs"
CA_DIR="$CERTS_DIR/ca"
DAYS=3650

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[CERT]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
fatal() { echo -e "${RED}[FAIL]${NC} $*"; exit 1; }

command -v openssl &>/dev/null || fatal "openssl not found - install with: apt-get install openssl"

mkdir -p "$CA_DIR"

# =============================================================================
# Root Certificate Authority
# =============================================================================
info "Step 1/5: Generating Root CA (RSA-4096)"
openssl genrsa -out "$CA_DIR/ca.key" 4096 2>/dev/null

openssl req -new -x509 -days "$DAYS" \
  -key "$CA_DIR/ca.key" \
  -out "$CA_DIR/ca.crt" \
  -subj "/C=US/ST=Research/L=PQCLab/O=PQC Research CA/OU=CryptoLab/CN=pqc-lab-root-ca" \
  2>/dev/null

info "  Root CA fingerprint: $(openssl x509 -in "$CA_DIR/ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"

# =============================================================================
# Helper function: create SAN extension file
# =============================================================================
write_san_ext() {
  local filepath="$1"; shift
  local dns_entries="" ip_entries="" dns_count=1 ip_count=1
  for entry in "$@"; do
    if [[ "$entry" == IP:* ]]; then
      ip_entries+="IP.$ip_count = ${entry#IP:}\n"
      ((ip_count++))
    else
      dns_entries+="DNS.$dns_count = $entry\n"
      ((dns_count++))
    fi
  done

  cat > "$filepath" << EOF
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names
[alt_names]
$(echo -e "$dns_entries$ip_entries")
EOF
}

# =============================================================================
# Helper function: sign CSR with the CA
# =============================================================================
sign_with_ca() {
  local csr="$1" out_crt="$2" ext_file="$3"
  openssl x509 -req \
    -days "$DAYS" \
    -in "$csr" \
    -CA "$CA_DIR/ca.crt" \
    -CAkey "$CA_DIR/ca.key" \
    -CAcreateserial \
    -out "$out_crt" \
    -extfile "$ext_file" \
    -extensions v3_req \
    -sha256 2>/dev/null
}

# =============================================================================
# nginx: RSA-2048 (intentionally allows TLS 1.2 + weak ciphers for scan demo)
# =============================================================================
info "Step 2/5: nginx certificate (RSA-2048, TLS 1.2+1.3)"
NGINX_DIR="$CERTS_DIR/nginx"; mkdir -p "$NGINX_DIR"

openssl genrsa -out "$NGINX_DIR/server.key" 2048 2>/dev/null

write_san_ext "$NGINX_DIR/ext.cnf" \
  "nginx.pqc-lab.local" \
  "web.pqc-lab.local" \
  "localhost" \
  "IP:172.28.0.10" \
  "IP:127.0.0.1"

openssl req -new \
  -key "$NGINX_DIR/server.key" \
  -out "$NGINX_DIR/server.csr" \
  -subj "/C=US/ST=Research/L=PQCLab/O=PQC Web/OU=Web/CN=nginx.pqc-lab.local" 2>/dev/null

sign_with_ca "$NGINX_DIR/server.csr" "$NGINX_DIR/server.crt" "$NGINX_DIR/ext.cnf"
cat "$NGINX_DIR/server.crt" "$CA_DIR/ca.crt" > "$NGINX_DIR/chain.pem"
cp "$CA_DIR/ca.crt" "$NGINX_DIR/ca.crt"
chmod 644 "$NGINX_DIR/server.key"
info "  nginx: RSA-2048 key created"

# =============================================================================
# API: ECDSA P-256 (TLS 1.3 only - forward secrecy focus)
# =============================================================================
info "Step 3/5: API certificate (ECDSA P-256, TLS 1.3 only)"
API_DIR="$CERTS_DIR/api"; mkdir -p "$API_DIR"

openssl ecparam -name prime256v1 -genkey -noout -out "$API_DIR/server.key" 2>/dev/null

write_san_ext "$API_DIR/ext.cnf" \
  "api.pqc-lab.local" \
  "fastapi.pqc-lab.local" \
  "localhost" \
  "IP:172.28.0.20" \
  "IP:127.0.0.1"

openssl req -new \
  -key "$API_DIR/server.key" \
  -out "$API_DIR/server.csr" \
  -subj "/C=US/ST=Research/L=PQCLab/O=PQC API/OU=API/CN=api.pqc-lab.local" 2>/dev/null

sign_with_ca "$API_DIR/server.csr" "$API_DIR/server.crt" "$API_DIR/ext.cnf"
cat "$API_DIR/server.crt" "$CA_DIR/ca.crt" > "$API_DIR/chain.pem"
cp "$CA_DIR/ca.crt" "$API_DIR/ca.crt"
info "  API: ECDSA P-256 key created"

# =============================================================================
# PostgreSQL: RSA-4096 + mutual TLS (server + client certs)
# =============================================================================
info "Step 4/5: PostgreSQL certificate (RSA-4096 + mutual TLS)"
PG_DIR="$CERTS_DIR/postgres"; mkdir -p "$PG_DIR"

# Server certificate
openssl genrsa -out "$PG_DIR/server.key" 4096 2>/dev/null
chmod 600 "$PG_DIR/server.key"

write_san_ext "$PG_DIR/ext.cnf" \
  "postgres.pqc-lab.local" \
  "db.pqc-lab.local" \
  "localhost" \
  "IP:172.28.0.30" \
  "IP:127.0.0.1"

openssl req -new \
  -key "$PG_DIR/server.key" \
  -out "$PG_DIR/server.csr" \
  -subj "/C=US/ST=Research/L=PQCLab/O=PQC Database/OU=DB/CN=postgres.pqc-lab.local" 2>/dev/null

sign_with_ca "$PG_DIR/server.csr" "$PG_DIR/server.crt" "$PG_DIR/ext.cnf"
cp "$CA_DIR/ca.crt" "$PG_DIR/ca.crt"

# Client certificate for mutual TLS
openssl genrsa -out "$PG_DIR/client.key" 2048 2>/dev/null
openssl req -new \
  -key "$PG_DIR/client.key" \
  -out "$PG_DIR/client.csr" \
  -subj "/C=US/ST=Research/L=PQCLab/O=PQC App/CN=pqc_app" 2>/dev/null

cat > "$PG_DIR/client_ext.cnf" << 'EOF'
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -days "$DAYS" \
  -in "$PG_DIR/client.csr" \
  -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial \
  -out "$PG_DIR/client.crt" \
  -extfile "$PG_DIR/client_ext.cnf" \
  -extensions v3_req \
  -sha256 2>/dev/null

info "  PostgreSQL: RSA-4096 server + RSA-2048 client cert created"

# =============================================================================
# Monitoring: RSA-2048 (Prometheus/Grafana TLS)
# =============================================================================
info "Step 5/5: Monitoring certificate (RSA-2048)"
MON_DIR="$CERTS_DIR/monitoring"; mkdir -p "$MON_DIR"

openssl genrsa -out "$MON_DIR/server.key" 2048 2>/dev/null

write_san_ext "$MON_DIR/ext.cnf" \
  "monitoring.pqc-lab.local" \
  "prometheus.pqc-lab.local" \
  "grafana.pqc-lab.local" \
  "localhost" \
  "IP:172.28.0.40" \
  "IP:127.0.0.1"

openssl req -new \
  -key "$MON_DIR/server.key" \
  -out "$MON_DIR/server.csr" \
  -subj "/C=US/ST=Research/L=PQCLab/O=PQC Monitoring/OU=Ops/CN=monitoring.pqc-lab.local" 2>/dev/null

sign_with_ca "$MON_DIR/server.csr" "$MON_DIR/server.crt" "$MON_DIR/ext.cnf"
cat "$MON_DIR/server.crt" "$CA_DIR/ca.crt" > "$MON_DIR/chain.pem"
cp "$CA_DIR/ca.crt" "$MON_DIR/ca.crt"
info "  Monitoring: RSA-2048 key created"

# =============================================================================
# Summary
# =============================================================================
echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║            PQC Lab Certificate Summary                      ║"
echo "╠══════════════════════════════════════════════════════════════╣"
for svc in ca nginx api postgres monitoring; do
  dir="$CERTS_DIR/$svc"
  crt_file="$dir/$( [[ "$svc" == "ca" ]] && echo "ca.crt" || echo "server.crt" )"
  if [[ -f "$crt_file" ]]; then
    algo=$(openssl x509 -in "$crt_file" -noout -text 2>/dev/null \
           | grep "Public Key Algorithm" | head -1 | sed 's/.*: //')
    bits=$(openssl x509 -in "$crt_file" -noout -text 2>/dev/null \
           | grep "Public-Key:" | head -1 | grep -oP '\d+' || echo "?")
    exp=$(openssl x509 -in "$crt_file" -noout -enddate 2>/dev/null | cut -d= -f2)
    printf "║  %-12s  %-22s  %4s-bit  ║\n" "[$svc]" "$algo" "$bits"
  fi
done
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
echo "All certificates written to: $CERTS_DIR"
echo ""
echo "QUANTUM RISK NOTE:"
echo "  RSA and ECDSA keys are FULLY BROKEN by Shor's algorithm on a CRQC."
echo "  These certificates exist to demonstrate what the PQC scanner detects."
