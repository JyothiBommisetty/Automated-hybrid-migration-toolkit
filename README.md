<<<<<<< HEAD
# PQC Migration Toolkit — Docker Lab Environment

A self-contained Docker network that simulates a small enterprise running
**classical cryptography** so the PQC toolkit can scan it, score quantum risk,
and generate a migration roadmap.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    PQC Lab Network  172.28.0.0/24                           │
│                                                                             │
│  ┌──────────────────┐   ┌──────────────────┐   ┌──────────────────┐        │
│  │  nginx-web       │   │  api-server       │   │  postgres-db     │        │
│  │  172.28.0.10     │   │  172.28.0.20      │   │  172.28.0.30     │        │
│  │                  │   │                   │   │                  │        │
│  │  TLS: RSA-2048   │   │  TLS: ECDSA P-256 │   │  TLS: RSA-4096   │        │
│  │  Vers: 1.2+1.3   │   │  Vers: 1.3 only   │   │  Mode: mTLS      │        │
│  │  Port: 443       │   │  Port: 8443        │   │  Port: 5432      │        │
│  │  Risk: CRITICAL  │   │  Risk: CRITICAL    │   │  Risk: CRITICAL  │        │
│  └────────┬─────────┘   └────────┬──────────┘   └────────┬─────────┘        │
│           │                      │                        │                  │
│           └──────────────────────┼────────────────────────┘                 │
│                                  │                                           │
│  ┌──────────────────┐   ┌────────┴─────────┐                                │
│  │  monitoring      │   │  pqc-scanner     │                                │
│  │  172.28.0.40     │   │  172.28.0.50     │                                │
│  │                  │   │                   │                                │
│  │  Prometheus      │   │  PQC Toolkit API  │                                │
│  │  Grafana         │   │  Port: 8000       │──── scans all targets ────►   │
│  │  Port: 9090/9443 │   │                   │                                │
│  └──────────────────┘   └───────────────────┘                               │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## TLS Configuration Matrix

| Container | IP | Port | Key Algorithm | TLS Versions | Cipher Suite | Quantum Risk |
|---|---|---|---|---|---|---|
| **nginx-web** | 172.28.0.10 | 443 | RSA-2048 | TLS 1.2 + 1.3 | ECDHE-RSA-AES256-GCM | 🔴 CRITICAL |
| **api-server** | 172.28.0.20 | 8443 | ECDSA P-256 | TLS 1.3 only | TLS_AES_256_GCM_SHA384 | 🔴 CRITICAL |
| **postgres-db** | 172.28.0.30 | 5432 | RSA-4096 + mTLS | TLS 1.2 + 1.3 | ECDHE-RSA-AES256-GCM | 🔴 CRITICAL |
| **monitoring** | 172.28.0.40 | 9443 | RSA-2048 | TLS 1.3 | TLS_AES_256_GCM_SHA384 | 🔴 CRITICAL |

> **Key research point:** ALL configurations are quantum-vulnerable. Even RSA-4096 and ECDSA
> are fully broken by Shor's algorithm — key size provides zero additional quantum resistance.

---

## Quick Start

### Prerequisites

- Docker Engine 24+ and Docker Compose v2
- OpenSSL (for certificate generation)
- 4 GB RAM, 10 GB disk

### One-command startup

```bash
# Clone or unzip the lab files, then:
chmod +x lab.sh
./lab.sh up
```

This will:
1. Check all dependencies
2. Generate the Root CA + four service TLS certificates
3. Build all Docker images
4. Start all six containers
5. Wait for health checks to pass

### Verify the lab is running

```bash
./lab.sh status
```

Expected output:
```
NAME              STATUS        PORTS
pqc-nginx-web     Up (healthy)  0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp
pqc-api-server    Up (healthy)  0.0.0.0:8443->8443/tcp
pqc-postgres-db   Up (healthy)  0.0.0.0:5432->5432/tcp
pqc-monitoring    Up (healthy)  0.0.0.0:9090->9090/tcp, 0.0.0.0:9443->9443/tcp
pqc-grafana       Up (healthy)  0.0.0.0:3001->3000/tcp
pqc-scanner       Up (healthy)  0.0.0.0:8000->8000/tcp
```

---

## How the Toolkit Scans the Lab

The scanning workflow proceeds in five stages, each building on the previous.

### Stage 1 — Network Discovery (nmap)

The scanner container has `NET_ADMIN` + `NET_RAW` capabilities, allowing nmap
to perform SYN scans across the lab subnet.

```
pqc-scanner (172.28.0.50)
    │
    ├─── nmap -sV --script ssl-enum-ciphers,ssl-cert
    │         -p 443,8443,5432,9090,9443
    │         172.28.0.0/24
    │
    ├──► 172.28.0.10:443   → nginx   (RSA-2048, TLS 1.2+1.3)
    ├──► 172.28.0.20:8443  → FastAPI (ECDSA P-256, TLS 1.3)
    ├──► 172.28.0.30:5432  → Postgres (RSA-4096, mutual TLS)
    └──► 172.28.0.40:9443  → Prometheus (RSA-2048, TLS 1.3)
```

**API call:**
```bash
curl -X POST http://localhost:8000/scan-network \
  -H "Content-Type: application/json" \
  -d '{"target": "172.28.0.0/24", "ports": "443,8443,5432,9443"}'
```

**What it discovers:** live hosts, open ports, OS fingerprints, service banners,
and the list of TLS cipher suites supported by each port.

---

### Stage 2 — Crypto Discovery (OpenSSL + sslscan)

For each TLS port found in Stage 1, the scanner establishes an SSL/TLS connection
using Python's `ssl` module and optionally `sslscan` to:

- Fetch the **X.509 certificate** (key algorithm, key size, issuer, expiry, SANs)
- Record the **negotiated cipher suite** and **TLS version**
- Check for **HSTS headers** and **OCSP stapling**
- Enumerate **all supported cipher suites** (sslscan)

```
For each host:port:
    ssl.create_default_context()
    ctx.wrap_socket(host, port)
        → cipher()           # negotiated cipher
        → version()          # negotiated TLS version
        → getpeercert()      # X.509 DER bytes
            → parse key type (RSA / ECDSA)
            → extract key size, expiry, SANs
    HEAD / HTTP/1.1          # check HSTS header
```

**API call:**
```bash
curl -X POST http://localhost:8000/analyze-crypto \
  -H "Content-Type: application/json" \
  -d '[{"host": "172.28.0.10", "port": 443},
       {"host": "172.28.0.20", "port": 8443}]'
```

**Lab discoveries:**

| Host | TLS | Key | Cipher | HSTS |
|------|-----|-----|--------|------|
| 172.28.0.10 | TLSv1.2 | RSA-2048 | ECDHE-RSA-AES256-GCM-SHA384 | Yes |
| 172.28.0.20 | TLSv1.3 | ECDSA-P256 | TLS_AES_256_GCM_SHA384 | Yes |
| 172.28.0.30 | TLSv1.2 | RSA-4096 | ECDHE-RSA-AES256-GCM-SHA384 | No |
| 172.28.0.40 | TLSv1.3 | RSA-2048 | TLS_AES_256_GCM_SHA384 | No |

---

### Stage 3 — Quantum Risk Scoring

Each crypto profile is scored 0–100 using a weighted multi-factor model:

```
composite_score = Σ(factor × weight), capped at 100

Factors:
  Shor's algorithm vulnerability   (weight 1.00)
    RSA     → 85.0  (fully broken — polynomial time attack)
    ECDSA   → 82.0  (fully broken — same as RSA for quantum)
    DH/ECDH → 80.0  (key exchange broken)

  Grover's algorithm weakening     (weight 0.40)
    AES-128 → 55.0  (effective 64-bit security)
    AES-256 → 10.0  (effective 128-bit — acceptable)
    SHA-256 → 45.0  (effective 128-bit collision resistance)

  TLS protocol version             (weight 0.30)
    TLS 1.0 → 55.0  (deprecated + POODLE/BEAST)
    TLS 1.2 → 15.0  (acceptable but older)
    TLS 1.3 →  5.0  (best available)

  Key size penalty                 (weight 0.25)
    RSA-2048 → 8.0  (below NIST 3072 recommendation to 2031)
    RSA-1024 → 15.0 (critically below minimum)
```

**Expected scores for lab targets:**

| Host | Score | Risk Level |
|------|-------|------------|
| nginx (RSA-2048, TLS 1.2) | ~91 | 🔴 CRITICAL |
| api (ECDSA P-256, TLS 1.3) | ~84 | 🔴 CRITICAL |
| postgres (RSA-4096, TLS 1.2) | ~87 | 🔴 CRITICAL |
| monitoring (RSA-2048, TLS 1.3) | ~88 | 🔴 CRITICAL |

All four score CRITICAL because **key exchange algorithms (RSA/ECDSA) dominate
the score** — and ALL of them are broken by Shor's algorithm regardless of key size.

**API call:**
```bash
curl -X POST http://localhost:8000/calculate-risk \
  -H "Content-Type: application/json" \
  -d '{"profiles": [...crypto profiles from stage 2...], "scan_id": "lab-001"}'
```

---

### Stage 4 — Quantum Risk Simulation (liboqs)

The simulator shows the *before/after* performance comparison of replacing
classical algorithms with NIST-standardised PQC:

```
Classical RSA-2048          →   CRYSTALS-Kyber1024
  keygen:  1,800 μs              keygen:    44 μs    (41× faster)
  encrypt:   600 μs              encap:     48 μs    (12× faster)
  PK size:   294 bytes           PK size: 1,568 bytes (5× larger)

Classical ECDSA P-256       →   CRYSTALS-Dilithium3
  sign:       70 μs              sign:     142 μs    (2× slower)
  verify:    180 μs              verify:   153 μs    (similar)
  sig size:   64 bytes           sig:    3,293 bytes (51× larger)
```

**API call:**
```bash
curl -X POST http://localhost:8000/simulate-quantum-risk \
  -H "Content-Type: application/json" \
  -d '{"algorithms": ["RSA", "ECDSA", "EC", "DH"]}'
```

> If `liboqs-python` is installed, the scanner runs **real KEM operations**
> and returns measured timings. Otherwise it returns NIST-published benchmarks.

---

### Stage 5 — Migration Recommendation

The migration engine generates a prioritised, actionable migration roadmap:

```
Priority 1  →  nginx (score 91)    CRITICAL  →  Kyber1024 + Dilithium3
Priority 2  →  monitoring (88)     CRITICAL  →  Kyber1024 + Dilithium3
Priority 3  →  postgres (87)       CRITICAL  →  Kyber1024 + Dilithium3
Priority 4  →  api-server (84)     CRITICAL  →  Kyber768  + Dilithium3
```

For each target, the plan includes:

1. **Recommended algorithms** — KEM + signature replacement
2. **Hybrid mode config** — deploy classical + PQC simultaneously
3. **Config snippets** — ready-to-apply nginx, openssl.cnf, Python patches
4. **LOE estimate** — engineer-days per service
5. **Migration phase** — PLAN / PREPARE / MIGRATE / VERIFY

**Example nginx config snippet generated:**
```nginx
# Before (RSA-2048, Shor-vulnerable)
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;

# After (CRYSTALS-Kyber1024 hybrid)
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519Kyber1024Draft00:X25519:P-256;
ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
```

**API call:**
```bash
curl -X POST http://localhost:8000/recommend-migration \
  -H "Content-Type: application/json" \
  -d '{"risk_scores": [...from stage 3...], "hybrid_mode": true}'
```

---

### Full Pipeline (one shot)

Run all five stages in sequence:

```bash
# Via the management script:
./lab.sh scan

# Or directly via curl:
curl -X POST http://localhost:8000/scan-lab \
  -H "Content-Type: application/json" \
  -d '{"target": "172.28.0.0/24", "full_report": true}' \
  | python3 -m json.tool
```

---

## Service URLs

| Service | URL | Notes |
|---------|-----|-------|
| Scanner API | http://localhost:8000 | Main PQC toolkit |
| Scanner Docs | http://localhost:8000/docs | Interactive Swagger UI |
| nginx web | https://localhost | RSA-2048 scan target |
| FastAPI | https://localhost:8443 | ECDSA scan target |
| PostgreSQL | localhost:5432 | RSA-4096 mutual TLS |
| Prometheus | http://localhost:9090 | Metrics |
| Grafana | http://localhost:3001 | Dashboards (admin/see .env) |

---

## File Structure

```
pqc-lab/
├── docker-compose.yml          ← Orchestrates all 6 containers
├── .env.example                ← Copy to .env and set passwords
├── lab.sh                      ← Management script (up/down/scan/status)
│
├── scripts/
│   └── gen-certs.sh            ← Generates Root CA + 4 service certs
│
├── certs/                      ← Generated by gen-certs.sh (gitignored)
│   ├── ca/                     → Root CA (RSA-4096)
│   ├── nginx/                  → RSA-2048 (server.key, server.crt, chain.pem)
│   ├── api/                    → ECDSA P-256
│   ├── postgres/               → RSA-4096 + client cert for mutual TLS
│   └── monitoring/             → RSA-2048
│
├── nginx/
│   ├── Dockerfile
│   ├── conf/nginx.conf         ← Main nginx config
│   ├── conf/server.conf        ← Virtual host: RSA-2048 / TLS 1.2+1.3
│   └── html/index.html
│
├── api/
│   ├── Dockerfile
│   └── app/
│       ├── main.py             ← FastAPI: ECDSA P-256 / TLS 1.3 scan target
│       └── requirements.txt
│
├── postgres/
│   ├── Dockerfile
│   ├── postgresql-tls.conf     ← TLS settings
│   ├── pg_hba.conf             ← Mutual TLS enforcement
│   └── init/01-init.sql        ← Schema + seed data
│
├── monitoring/
│   ├── Dockerfile              ← Prometheus
│   └── config/
│       ├── prometheus.yml      ← Scrape config for all lab services
│       ├── web.yml             ← Prometheus TLS config
│       └── grafana-datasources.yml
│
└── scanner/
    ├── Dockerfile              ← PQC toolkit + nmap + sslscan + liboqs
    └── app/
        ├── main.py             ← Full scanner API (all 5 stages)
        └── requirements.txt
```

---

## Teardown

```bash
./lab.sh down    # Stop containers, keep volumes and certs
./lab.sh clean   # Full wipe — containers, volumes, generated certs
```

---

## Quantum Risk — Key Concepts

### Why is RSA-4096 still CRITICAL?

Shor's algorithm runs in **polynomial time** on a CRQC, making key size irrelevant:
- RSA-1024: ~2,048 qubits needed
- RSA-2048: ~4,096 qubits needed
- RSA-4096: ~8,000 qubits needed

A large enough CRQC breaks ALL of them. The only solution is to replace RSA entirely
with a **lattice-based algorithm** like CRYSTALS-Kyber (KEM) or Dilithium (signatures).

### NIST-Standardised PQC Replacements

| Classical | PQC Replacement | NIST Standard | Security Level |
|-----------|----------------|---------------|----------------|
| RSA-2048 (KEM) | CRYSTALS-Kyber1024 | FIPS 203 | Level 5 |
| ECDSA P-256 (Sig) | CRYSTALS-Dilithium3 | FIPS 204 | Level 3 |
| RSA-PSS (Sig) | Falcon-1024 | FIPS 206 | Level 5 |
| Any KEM | CRYSTALS-Kyber768 | FIPS 203 | Level 3 |

### Hybrid Mode

During transition, run **classical + PQC simultaneously**:
```
TLS handshake:  X25519 (classical) + Kyber1024 (PQC)
Signature:      RSA-2048 (classical) + Dilithium3 (PQC)
```
This protects against both classical attacks today AND quantum attacks when CRQCs arrive.
=======
# Automated-hybrid-migration-toolkit
>>>>>>> 8fd76811b7aa99f14840c3fb4d0567458f9117c3
