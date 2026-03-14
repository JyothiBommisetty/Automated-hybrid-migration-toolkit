"""
schemas.py
----------
Pydantic v2 request and response models for all API endpoints.

Centralising schemas here keeps the main.py clean and makes it easy
to generate OpenAPI documentation and client SDKs.
"""

from pydantic import BaseModel, Field, field_validator
from typing import Any


# ---------------------------------------------------------------------------
# Shared / common models
# ---------------------------------------------------------------------------

class HealthResponse(BaseModel):
    status: str
    service: str
    version: str


# ---------------------------------------------------------------------------
# /scan-network
# ---------------------------------------------------------------------------

class ScanNetworkRequest(BaseModel):
    target: str = Field(
        ...,
        description="Target IP, CIDR range, or hostname to scan.",
        examples=["192.168.1.0/24", "10.0.0.1", "example.internal"],
    )
    ports: str = Field(
        default="21-25,53,80,443,465,636,993,995,8080,8443",
        description="Port specification (nmap format).",
        examples=["1-1000", "443,8443", "80,443,8080"],
    )
    timeout_sec: int = Field(default=120, ge=10, le=600, description="Scan timeout in seconds.")

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("target must not be empty")
        return v


class ScanNetworkResponse(BaseModel):
    target: str
    hosts_found: int
    hosts_up: int
    nmap_version: str
    errors: list[str]
    hosts: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# /analyze-crypto
# ---------------------------------------------------------------------------

class CryptoTarget(BaseModel):
    host: str = Field(..., description="Hostname or IP address", examples=["example.com"])
    port: int = Field(default=443, ge=1, le=65535, description="Port number")


class AnalyzeCryptoRequest(BaseModel):
    targets: list[CryptoTarget] = Field(
        ...,
        min_length=1,
        max_length=50,
        description="List of host:port pairs to analyse.",
    )


class AnalyzeCryptoResponse(BaseModel):
    targets_analysed: int
    quantum_vulnerable_count: int
    profiles: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# /calculate-risk
# ---------------------------------------------------------------------------

class CalculateRiskRequest(BaseModel):
    profiles: list[dict[str, Any]] = Field(
        ...,
        min_length=1,
        description="Crypto profiles from /analyze-crypto response.",
    )
    scan_id: str = Field(default="scan-001", description="Identifier to tag this risk report.")


class CalculateRiskResponse(BaseModel):
    scan_id: str
    total_assets: int
    summary: dict[str, Any]
    scores: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# /simulate-quantum-risk
# ---------------------------------------------------------------------------

VALID_CLASSICAL_ALGORITHMS = frozenset({
    "RSA", "EC", "ECDSA", "ECDH", "DH", "DSA", "Ed25519", "Ed448",
    "AES-128", "AES-192", "AES-256",
})


class SimulateQuantumRiskRequest(BaseModel):
    algorithms: list[str] = Field(
        ...,
        min_length=1,
        max_length=10,
        description="List of classical algorithm names to simulate.",
        examples=[["RSA", "EC", "DH"]],
    )

    @field_validator("algorithms")
    @classmethod
    def validate_algorithms(cls, v: list[str]) -> list[str]:
        normalised = []
        for algo in v:
            upper = algo.upper()
            if upper not in VALID_CLASSICAL_ALGORITHMS:
                raise ValueError(
                    f"Unknown algorithm '{algo}'. "
                    f"Valid options: {sorted(VALID_CLASSICAL_ALGORITHMS)}"
                )
            normalised.append(upper)
        return normalised


class SimulateQuantumRiskResponse(BaseModel):
    liboqs_available: bool
    algorithms_simulated: int
    results: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# /recommend-migration
# ---------------------------------------------------------------------------

class RecommendMigrationRequest(BaseModel):
    risk_scores: list[dict[str, Any]] = Field(
        ...,
        min_length=1,
        description="Risk score list from /calculate-risk response.",
    )
    hybrid_mode: bool = Field(
        default=True,
        description="Deploy classical + PQC simultaneously during transition.",
    )
    plan_id: str = Field(
        default="plan-001",
        description="Identifier for this migration plan.",
    )


class RecommendMigrationResponse(BaseModel):
    plan_id: str
    total_steps: int
    total_loe_days: int
    hybrid_mode_enabled: bool
    phases: list[str]
    executive_summary: str
    steps: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# /monitor-performance
# ---------------------------------------------------------------------------

class MonitorPerformanceResponse(BaseModel):
    snapshot: dict[str, Any]
    crypto_operation_stats: dict[str, Any]
    snapshot_history_size: int


# ---------------------------------------------------------------------------
# Error response
# ---------------------------------------------------------------------------

class ErrorResponse(BaseModel):
    detail: str
    error_type: str = "InternalError"
    request_id: str | None = None
