"""
main.py
-------
FastAPI application for the Automated Post-Quantum Cryptography Migration Toolkit.

API Endpoints:
    POST /scan-network          — Discover hosts and services via Nmap
    POST /analyze-crypto        — Probe TLS/SSL and extract cert details
    POST /calculate-risk        — Score crypto assets for quantum risk
    POST /simulate-quantum-risk — Benchmark PQC algorithms with liboqs
    POST /recommend-migration   — Generate a prioritised PQC migration plan
    GET  /monitor-performance   — Real-time system metrics via psutil

Run with:
    uvicorn main:app --reload --host 0.0.0.0 --port 8000
"""

import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# ── Module imports ────────────────────────────────────────────────────────
from modules.logger import get_logger
from modules.schemas import (
    AnalyzeCryptoRequest, AnalyzeCryptoResponse,
    CalculateRiskRequest, CalculateRiskResponse,
    ErrorResponse, HealthResponse,
    MonitorPerformanceResponse,
    RecommendMigrationRequest, RecommendMigrationResponse,
    ScanNetworkRequest, ScanNetworkResponse,
    SimulateQuantumRiskRequest, SimulateQuantumRiskResponse,
)
from modules.network_scanner  import run_network_scan
from modules.crypto_discovery import run_crypto_analysis
from modules.risk_engine      import calculate_risk
from modules.quantum_simulator import simulate_quantum_risk
from modules.migration_engine import recommend_migration
from modules.perf_monitor     import monitor_performance, get_monitor

logger = get_logger(__name__)

APP_VERSION = "1.0.0"
APP_TITLE   = "PQC Migration Toolkit API"


# ---------------------------------------------------------------------------
# Lifespan — startup / shutdown hooks
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start background performance monitoring on startup; stop on shutdown."""
    logger.info("app.startup", version=APP_VERSION)
    monitor = get_monitor()   # initialises and starts background polling
    yield
    monitor.stop_background_polling()
    logger.info("app.shutdown")


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

app = FastAPI(
    title=APP_TITLE,
    description=(
        "Automated Post-Quantum Cryptography Migration Toolkit.\n\n"
        "Discover classical cryptography across a network, score quantum risk, "
        "simulate PQC algorithm performance, and generate a prioritised migration plan."
    ),
    version=APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",    # Streamlit dev
        "http://localhost:3000",    # React dev
        "http://dashboard:8501",    # Docker compose
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Request / response logging middleware
# ---------------------------------------------------------------------------

@app.middleware("http")
async def log_requests(request: Request, call_next):
    request_id = str(uuid.uuid4())[:8]
    start_time = time.perf_counter()

    logger.info(
        "http.request",
        request_id=request_id,
        method=request.method,
        path=request.url.path,
    )

    response = await call_next(request)

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
    logger.info(
        "http.response",
        request_id=request_id,
        status_code=response.status_code,
        elapsed_ms=elapsed_ms,
    )

    # Record timing for performance stats
    monitor = get_monitor()
    monitor.record_crypto_timing(
        operation=f"http_{request.url.path.replace('/', '_').strip('_')}",
        duration_ms=elapsed_ms,
    )

    response.headers["X-Request-ID"] = request_id
    response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
    return response


# ---------------------------------------------------------------------------
# Global exception handler
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "app.unhandled_exception",
        path=request.url.path,
        error=str(exc),
        exc_info=True,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=ErrorResponse(
            detail=f"Internal server error: {exc}",
            error_type=type(exc).__name__,
        ).model_dump(),
    )


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["System"],
    summary="Health check",
)
async def health_check() -> dict[str, Any]:
    """Returns the service status and version."""
    return {"status": "ok", "service": "pqc-toolkit-api", "version": APP_VERSION}


# ---------------------------------------------------------------------------
# Endpoint 1: /scan-network
# ---------------------------------------------------------------------------

@app.post(
    "/scan-network",
    response_model=ScanNetworkResponse,
    tags=["Network Scanner"],
    summary="Scan a network range for live hosts and open ports",
    status_code=status.HTTP_200_OK,
)
async def scan_network(body: ScanNetworkRequest) -> dict[str, Any]:
    """
    Uses **python-nmap** to scan the given target (IP, CIDR, or hostname).

    Discovers:
    - Live hosts and their OS fingerprints
    - Open ports, service names, and version banners
    - TLS-enabled services (identifies ports 443, 465, 636, 993, 995 etc.)
    - Cipher suites via nmap `ssl-enum-ciphers` script

    ⚠️ Requires the `nmap` binary to be installed on the host system.
    Returns mock data if nmap is unavailable (development mode).
    """
    logger.info("endpoint.scan_network", target=body.target, ports=body.ports)

    monitor = get_monitor()
    t0 = time.perf_counter()

    try:
        result = run_network_scan(
            target=body.target,
            ports=body.ports,
            timeout_sec=body.timeout_sec,
        )
    except Exception as exc:
        logger.error("endpoint.scan_network.error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Network scan failed: {exc}",
        )

    elapsed = (time.perf_counter() - t0) * 1000
    monitor.record_crypto_timing("scan_network", elapsed)
    return result


# ---------------------------------------------------------------------------
# Endpoint 2: /analyze-crypto
# ---------------------------------------------------------------------------

@app.post(
    "/analyze-crypto",
    response_model=AnalyzeCryptoResponse,
    tags=["Crypto Discovery"],
    summary="Deep-analyse TLS/SSL configuration and certificates",
    status_code=status.HTTP_200_OK,
)
async def analyze_crypto(body: AnalyzeCryptoRequest) -> dict[str, Any]:
    """
    Connects to each **host:port** pair using Python's `ssl` module and
    optionally `sslscan` to extract:

    - Negotiated TLS version and cipher suite
    - Full X.509 certificate chain details (key algorithm, key size, expiry, SANs)
    - All supported cipher suites (requires `sslscan` binary)
    - HSTS header presence
    - Quantum vulnerability flag (Shor / Grover exposure)

    Accepts up to 50 targets per request.
    """
    logger.info("endpoint.analyze_crypto", targets=len(body.targets))

    monitor = get_monitor()
    t0 = time.perf_counter()

    try:
        targets = [{"host": t.host, "port": t.port} for t in body.targets]
        result = run_crypto_analysis(targets)
    except Exception as exc:
        logger.error("endpoint.analyze_crypto.error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Crypto analysis failed: {exc}",
        )

    elapsed = (time.perf_counter() - t0) * 1000
    monitor.record_crypto_timing("analyze_crypto", elapsed)
    return result


# ---------------------------------------------------------------------------
# Endpoint 3: /calculate-risk
# ---------------------------------------------------------------------------

@app.post(
    "/calculate-risk",
    response_model=CalculateRiskResponse,
    tags=["Risk Engine"],
    summary="Score crypto assets for quantum risk",
    status_code=status.HTTP_200_OK,
)
async def calculate_risk_endpoint(body: CalculateRiskRequest) -> dict[str, Any]:
    """
    Assigns a **0–100 composite quantum-risk score** to each crypto profile.

    Scoring factors:
    - **Shor's algorithm** vulnerability (RSA, ECDSA, ECDH, DH → CRITICAL/HIGH)
    - **Grover's algorithm** weakening (AES-128, SHA-256 → MEDIUM)
    - TLS protocol version weakness (TLS 1.0/1.1 → penalty)
    - RSA key size below NIST minimum → additional penalty
    - Certificate expiry urgency

    Returns a risk report with CRITICAL / HIGH / MEDIUM / LOW / MINIMAL
    classification and a prioritised list of factors per asset.
    """
    logger.info("endpoint.calculate_risk", profiles=len(body.profiles))

    monitor = get_monitor()
    t0 = time.perf_counter()

    try:
        result = calculate_risk(body.profiles, scan_id=body.scan_id)
    except Exception as exc:
        logger.error("endpoint.calculate_risk.error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Risk calculation failed: {exc}",
        )

    elapsed = (time.perf_counter() - t0) * 1000
    monitor.record_crypto_timing("calculate_risk", elapsed)
    return result


# ---------------------------------------------------------------------------
# Endpoint 4: /simulate-quantum-risk
# ---------------------------------------------------------------------------

@app.post(
    "/simulate-quantum-risk",
    response_model=SimulateQuantumRiskResponse,
    tags=["Quantum Simulator"],
    summary="Benchmark PQC algorithms and model quantum attack complexity",
    status_code=status.HTTP_200_OK,
)
async def simulate_quantum_risk_endpoint(
    body: SimulateQuantumRiskRequest,
) -> dict[str, Any]:
    """
    For each supplied classical algorithm, this endpoint:

    1. **Models the quantum attack** — estimates Shor/Grover complexity,
       qubit requirements, and time-to-break with a CRQC.
    2. **Benchmarks the recommended PQC replacement** using **liboqs-python**
       (CRYSTALS-Kyber for KEM, CRYSTALS-Dilithium / Falcon for signatures).
    3. Reports keygen / encap / decap latency (μs) and key/ciphertext size overhead.

    Falls back to NIST-published benchmark data if liboqs is not installed.

    Valid algorithm inputs: `RSA`, `EC`, `ECDSA`, `ECDH`, `DH`, `AES-128`, `AES-256`
    """
    logger.info("endpoint.simulate_quantum_risk", algorithms=body.algorithms)

    monitor = get_monitor()
    t0 = time.perf_counter()

    try:
        result = simulate_quantum_risk(body.algorithms)
    except Exception as exc:
        logger.error("endpoint.simulate_quantum_risk.error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Quantum simulation failed: {exc}",
        )

    elapsed = (time.perf_counter() - t0) * 1000
    monitor.record_crypto_timing("simulate_quantum", elapsed)
    return result


# ---------------------------------------------------------------------------
# Endpoint 5: /recommend-migration
# ---------------------------------------------------------------------------

@app.post(
    "/recommend-migration",
    response_model=RecommendMigrationResponse,
    tags=["Migration Engine"],
    summary="Generate a prioritised PQC migration roadmap",
    status_code=status.HTTP_200_OK,
)
async def recommend_migration_endpoint(
    body: RecommendMigrationRequest,
) -> dict[str, Any]:
    """
    Consumes the risk-scored asset list and generates an actionable
    **migration roadmap** ordered by priority (highest risk first).

    For each asset the plan includes:
    - Recommended KEM replacement (e.g. CRYSTALS-Kyber1024)
    - Recommended signature replacement (e.g. CRYSTALS-Dilithium3)
    - **Hybrid-mode config** — run classical + PQC simultaneously for backward compatibility
    - Ready-to-apply config snippets for nginx, openssl.cnf, and Python
    - Level-of-Effort estimate in engineer-days
    - Urgency message and migration phase (PLAN / PREPARE / MIGRATE / VERIFY)

    Set `hybrid_mode=true` (default) for a safe transitional deployment.
    """
    logger.info(
        "endpoint.recommend_migration",
        assets=len(body.risk_scores),
        hybrid=body.hybrid_mode,
    )

    monitor = get_monitor()
    t0 = time.perf_counter()

    try:
        result = recommend_migration(
            risk_scores=body.risk_scores,
            hybrid_mode=body.hybrid_mode,
            plan_id=body.plan_id,
        )
    except Exception as exc:
        logger.error("endpoint.recommend_migration.error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Migration recommendation failed: {exc}",
        )

    elapsed = (time.perf_counter() - t0) * 1000
    monitor.record_crypto_timing("recommend_migration", elapsed)
    return result


# ---------------------------------------------------------------------------
# Endpoint 6: /monitor-performance
# ---------------------------------------------------------------------------

@app.get(
    "/monitor-performance",
    response_model=MonitorPerformanceResponse,
    tags=["Performance Monitor"],
    summary="Real-time system and crypto operation metrics",
    status_code=status.HTTP_200_OK,
)
async def monitor_performance_endpoint() -> dict[str, Any]:
    """
    Returns a live system performance snapshot collected via **psutil**:

    - CPU utilisation (overall + per-core), frequency, load averages
    - Memory usage (RAM + swap), in GB and percent
    - Disk partitions with space usage, I/O read/write rates
    - Network interface stats, bytes sent/received per second
    - Top 10 processes by CPU + memory
    - Service health check (nmap, openssl, sslscan)

    Also returns aggregated statistics for all crypto operations
    performed since the service started (mean, min, max, p95 latency).
    """
    try:
        result = monitor_performance()
    except Exception as exc:
        logger.error("endpoint.monitor_performance.error", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Performance monitoring failed: {exc}",
        )
    return result


# ---------------------------------------------------------------------------
# Pipeline convenience endpoint: full scan → risk → simulate → migrate
# ---------------------------------------------------------------------------

@app.post(
    "/full-pipeline",
    tags=["Pipeline"],
    summary="Run the complete PQC assessment pipeline end-to-end",
    status_code=status.HTTP_200_OK,
)
async def full_pipeline(
    scan_request: ScanNetworkRequest,
) -> dict[str, Any]:
    """
    Convenience endpoint that chains all modules in sequence:

    1. **Scan** the target network
    2. **Analyse** crypto on each discovered TLS port
    3. **Score** quantum risk for each profile
    4. **Simulate** PQC replacements for unique vulnerable algorithms
    5. **Recommend** a migration plan

    Returns a combined JSON object with results from every stage.
    Useful for quick demos and testing without multiple API calls.
    """
    logger.info("endpoint.full_pipeline", target=scan_request.target)
    pipeline_start = time.perf_counter()

    # ── Stage 1: Scan ─────────────────────────────────────────────────
    scan_result = run_network_scan(
        target=scan_request.target,
        ports=scan_request.ports,
        timeout_sec=scan_request.timeout_sec,
    )

    # ── Stage 2: Crypto analysis on all TLS hosts ─────────────────────
    tls_targets = [
        {"host": host["ip"], "port": p["port"]}
        for host in scan_result.get("hosts", [])
        for p in host.get("open_ports", [])
        if p.get("tls_enabled")
    ]
    if not tls_targets:
        # Fall back to analysing port 443 on all discovered hosts
        tls_targets = [
            {"host": h["ip"], "port": 443}
            for h in scan_result.get("hosts", [])
        ]

    crypto_result = run_crypto_analysis(tls_targets[:20])   # cap at 20 targets

    # ── Stage 3: Risk scoring ─────────────────────────────────────────
    risk_result = calculate_risk(
        profiles=crypto_result.get("profiles", []),
        scan_id="pipeline-scan-001",
    )

    # ── Stage 4: Simulate unique vulnerable algorithms ────────────────
    vulnerable_algos = list({
        s["asset_description"].split()[0]
        for s in risk_result.get("scores", [])
        if s.get("shor_vulnerable")
    })
    sim_result = simulate_quantum_risk(vulnerable_algos or ["RSA"])

    # ── Stage 5: Migration plan ───────────────────────────────────────
    migration_result = recommend_migration(
        risk_scores=risk_result.get("scores", []),
        hybrid_mode=True,
        plan_id="pipeline-plan-001",
    )

    elapsed_ms = round((time.perf_counter() - pipeline_start) * 1000, 2)

    return {
        "pipeline_elapsed_ms": elapsed_ms,
        "stage_1_scan": scan_result,
        "stage_2_crypto": crypto_result,
        "stage_3_risk": risk_result,
        "stage_4_simulation": sim_result,
        "stage_5_migration": migration_result,
    }
