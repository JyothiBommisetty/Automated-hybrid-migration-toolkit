"""
risk_engine.py
--------------
Quantum Risk Scoring Engine for the PQC Migration Toolkit.

Scores each discovered cryptographic asset on a 0–100 scale based on:
  - Algorithm vulnerability to Shor's / Grover's quantum algorithms
  - Key size relative to NIST post-quantum security thresholds
  - TLS protocol version weaknesses
  - Certificate expiry risk
  - Cipher suite strength

The final score drives the migration priority queue.
"""

from dataclasses import dataclass, field
from typing import Any

from modules.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# NIST-informed scoring tables
# ---------------------------------------------------------------------------

# Algorithms fully broken by Shor's algorithm on a CRQC (Cryptographically Relevant QC)
# Score contribution: highest — these MUST be replaced
SHOR_SCORES: dict[str, float] = {
    "RSA":     85.0,
    "EC":      82.0,
    "ECDSA":   82.0,
    "ECDH":    82.0,
    "DH":      80.0,
    "DSA":     80.0,
    "Ed25519": 75.0,
    "Ed448":   75.0,
    "X25519":  75.0,
    "X448":    75.0,
}

# Algorithms weakened (not broken) by Grover's algorithm — effective bits halved
# Score contribution: moderate — larger key sizes can mitigate
GROVER_SCORES: dict[str, float] = {
    "AES-128":    55.0,   # effective 64-bit security → HIGH risk
    "AES-192":    25.0,   # effective 96-bit security → LOW risk
    "AES-256":    10.0,   # effective 128-bit security → acceptable
    "SHA-1":      70.0,   # already deprecated + Grover weakens further
    "SHA-256":    45.0,   # effective 128-bit → MEDIUM risk
    "SHA-384":    20.0,
    "SHA-512":    10.0,
    "3DES":       65.0,   # 112-bit effective → HIGH
    "DES":        95.0,   # Broken regardless of quantum
    "RC4":        90.0,   # Broken regardless of quantum
    "MD5":        90.0,   # Broken regardless of quantum
}

# TLS version risk scores
TLS_VERSION_SCORES: dict[str, float] = {
    "SSLv2":   95.0,
    "SSLv3":   90.0,
    "TLSv1.0": 55.0,
    "TLSv1.1": 40.0,
    "TLSv1.2": 15.0,    # Acceptable with strong ciphers
    "TLSv1.3": 5.0,     # Best available; still needs PQC KEMs
}

# RSA key size → additional score penalty (smaller = more urgent)
RSA_KEY_PENALTY: dict[int, float] = {
    512:  20.0,
    1024: 15.0,
    2048: 8.0,
    3072: 4.0,
    4096: 2.0,
}


# ---------------------------------------------------------------------------
# Risk level thresholds
# ---------------------------------------------------------------------------

def _score_to_level(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "MINIMAL"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class RiskFactor:
    """A single contributing factor to the overall risk score."""
    name: str
    score_contribution: float
    description: str
    remediation_hint: str


@dataclass
class RiskScore:
    """Complete risk assessment for one crypto asset."""
    host: str
    port: int
    asset_description: str          # e.g. "RSA-2048 certificate on HTTPS"

    # Core flags
    shor_vulnerable: bool           # broken by quantum Shor's algorithm
    grover_weakened: bool           # weakened by quantum Grover's algorithm
    tls_protocol_weak: bool

    # Scoring
    composite_score: float          # 0–100 (100 = most urgent replacement)
    risk_level: str                 # CRITICAL | HIGH | MEDIUM | LOW | MINIMAL
    factors: list[RiskFactor] = field(default_factory=list)

    # Context
    estimated_threat_year: int = 2030    # conservative CRQC estimate
    urgency_days: int = 365              # suggested migration window in days
    confidence_pct: int = 85


@dataclass
class RiskReport:
    """Aggregated risk report for an entire network scan."""
    scan_id: str
    total_assets: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    minimal_count: int
    average_score: float
    highest_score: float
    scores: list[RiskScore] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Scoring engine
# ---------------------------------------------------------------------------

class RiskScoringEngine:
    """
    Computes a composite quantum-risk score for a list of crypto profiles.

    Scoring formula (capped at 100):
        base_score  = algorithm_score (Shor or Grover table)
        + tls_penalty   (TLS version weakness)
        + key_penalty   (key size below recommended)
        + expiry_penalty (cert close to expiry adds urgency)
    """

    # Recommended minimum key sizes (bits) for post-quantum migration window
    RECOMMENDED_KEY_SIZES = {
        "RSA": 3072,    # NIST SP 800-131A minimum to 2031
        "EC":  256,     # P-256 minimum (all EC is still quantum-vulnerable)
        "DH":  2048,
        "DSA": 2048,
    }

    def score_profile(self, profile: dict[str, Any]) -> RiskScore:
        """
        Score a single crypto profile dict (output from crypto_discovery.py).

        Args:
            profile: dict with keys: host, port, key_algorithm_family,
                     cipher_suite_negotiated, tls_version_negotiated, certificate

        Returns:
            RiskScore with full factor breakdown
        """
        host = profile.get("host", "unknown")
        port = int(profile.get("port", 443))
        key_family = (profile.get("key_algorithm_family") or "UNKNOWN").upper()
        tls_version = profile.get("tls_version_negotiated") or ""
        negotiated_cipher = (profile.get("cipher_suite_negotiated") or "").upper()
        cert = profile.get("certificate") or {}

        factors: list[RiskFactor] = []
        total_score = 0.0

        # ── Factor 1: Shor's algorithm vulnerability ──────────────────
        shor_score = SHOR_SCORES.get(key_family, 0.0)
        shor_vulnerable = shor_score > 0
        if shor_vulnerable:
            factors.append(RiskFactor(
                name="Shor's Algorithm Vulnerability",
                score_contribution=shor_score,
                description=(
                    f"{key_family} key exchange / signatures are fully broken by "
                    "Shor's algorithm running on a Cryptographically Relevant Quantum Computer (CRQC)."
                ),
                remediation_hint=(
                    "Replace with NIST-standardised PQC: CRYSTALS-Kyber (KEM) "
                    "or CRYSTALS-Dilithium / Falcon (signatures)."
                ),
            ))
            total_score += shor_score

        # ── Factor 2: Grover's algorithm weakening ────────────────────
        grover_score = 0.0
        grover_weakened = False
        for alg_name, g_score in GROVER_SCORES.items():
            if alg_name in negotiated_cipher or alg_name in key_family:
                grover_score = max(grover_score, g_score)
                grover_weakened = True

        if grover_weakened:
            factors.append(RiskFactor(
                name="Grover's Algorithm Weakening",
                score_contribution=grover_score,
                description=(
                    "Symmetric / hash primitives in the negotiated cipher suite have "
                    "their effective security halved by Grover's algorithm."
                ),
                remediation_hint="Use AES-256 and SHA-384/SHA-512 as minimum.",
            ))
            total_score += grover_score * 0.4   # Weighted less than Shor

        # ── Factor 3: TLS protocol version ────────────────────────────
        tls_score = TLS_VERSION_SCORES.get(tls_version, 0.0)
        tls_weak = tls_score >= 40.0
        if tls_score > 0:
            factors.append(RiskFactor(
                name="TLS Protocol Version Risk",
                score_contribution=tls_score,
                description=f"Negotiated TLS version: {tls_version or 'unknown'}",
                remediation_hint="Migrate to TLS 1.3 with PQC hybrid key exchange groups.",
            ))
            total_score += tls_score * 0.3   # Weighted as secondary factor

        # ── Factor 4: RSA key size penalty ───────────────────────────
        key_size = cert.get("key_size_bits")
        key_algo_cert = (cert.get("key_algorithm") or "").upper()
        key_penalty = 0.0
        if key_algo_cert == "RSA" and key_size:
            # Find the highest penalty whose threshold meets or exceeds the key size
            for threshold in sorted(RSA_KEY_PENALTY.keys()):
                if key_size <= threshold:
                    key_penalty = RSA_KEY_PENALTY[threshold]
                    break
        if key_penalty > 0:
            factors.append(RiskFactor(
                name="Insufficient Key Size",
                score_contribution=key_penalty,
                description=f"RSA-{key_size} is below NIST minimum ({self.RECOMMENDED_KEY_SIZES.get('RSA', 3072)}-bit).",
                remediation_hint="Use RSA-3072 as a transitional measure, then migrate to Kyber.",
            ))
            total_score += key_penalty * 0.25

        # ── Factor 5: Certificate expiry urgency ──────────────────────
        days_left = cert.get("days_until_expiry", 9999)
        expiry_score = 0.0
        if isinstance(days_left, int):
            if days_left < 0:
                expiry_score = 30.0
                factors.append(RiskFactor(
                    name="Certificate Expired",
                    score_contribution=expiry_score,
                    description="Certificate is expired — active security risk.",
                    remediation_hint="Renew certificate immediately with a PQC-hybrid signature.",
                ))
            elif days_left < 30:
                expiry_score = 20.0
                factors.append(RiskFactor(
                    name="Certificate Expiring Soon",
                    score_contribution=expiry_score,
                    description=f"Certificate expires in {days_left} days.",
                    remediation_hint="Renew with PQC-hybrid algorithm before expiry.",
                ))
            elif days_left < 90:
                expiry_score = 10.0
                factors.append(RiskFactor(
                    name="Certificate Expiring Within 90 Days",
                    score_contribution=expiry_score,
                    description=f"Certificate expires in {days_left} days.",
                    remediation_hint="Plan PQC renewal in this maintenance window.",
                ))
        total_score += expiry_score * 0.15

        # ── Clamp and finalise ────────────────────────────────────────
        composite = round(min(total_score, 100.0), 2)
        risk_level = _score_to_level(composite)

        # Urgency window based on risk level
        urgency_map = {
            "CRITICAL": 90,
            "HIGH":     180,
            "MEDIUM":   365,
            "LOW":      730,
            "MINIMAL":  1460,
        }

        return RiskScore(
            host=host,
            port=port,
            asset_description=f"{key_family} on port {port} ({tls_version or 'unknown TLS'})",
            shor_vulnerable=shor_vulnerable,
            grover_weakened=grover_weakened,
            tls_protocol_weak=tls_weak,
            composite_score=composite,
            risk_level=risk_level,
            factors=factors,
            urgency_days=urgency_map.get(risk_level, 365),
        )

    def score_many(self, profiles: list[dict[str, Any]], scan_id: str = "scan-001") -> RiskReport:
        """Score a list of crypto profiles and return an aggregated RiskReport."""
        scores = [self.score_profile(p) for p in profiles]
        counts = {level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL")}
        for s in scores:
            counts[s.risk_level] = counts.get(s.risk_level, 0) + 1

        avg_score = round(sum(s.composite_score for s in scores) / len(scores), 2) if scores else 0.0
        max_score = max((s.composite_score for s in scores), default=0.0)

        return RiskReport(
            scan_id=scan_id,
            total_assets=len(scores),
            critical_count=counts["CRITICAL"],
            high_count=counts["HIGH"],
            medium_count=counts["MEDIUM"],
            low_count=counts["LOW"],
            minimal_count=counts["MINIMAL"],
            average_score=avg_score,
            highest_score=max_score,
            scores=scores,
        )


# ---------------------------------------------------------------------------
# Convenience function for the API layer
# ---------------------------------------------------------------------------

def calculate_risk(
    profiles: list[dict[str, Any]],
    scan_id: str = "scan-001",
) -> dict[str, Any]:
    """
    Entry point called by the FastAPI /calculate-risk endpoint.

    Args:
        profiles: list of crypto profile dicts from run_crypto_analysis()
        scan_id:  identifier to tag this report

    Returns:
        JSON-serialisable risk report dict
    """
    engine = RiskScoringEngine()
    report = engine.score_many(profiles, scan_id)

    return {
        "scan_id": report.scan_id,
        "total_assets": report.total_assets,
        "summary": {
            "critical": report.critical_count,
            "high": report.high_count,
            "medium": report.medium_count,
            "low": report.low_count,
            "minimal": report.minimal_count,
            "average_score": report.average_score,
            "highest_score": report.highest_score,
        },
        "scores": [
            {
                "host": s.host,
                "port": s.port,
                "asset_description": s.asset_description,
                "composite_score": s.composite_score,
                "risk_level": s.risk_level,
                "shor_vulnerable": s.shor_vulnerable,
                "grover_weakened": s.grover_weakened,
                "tls_protocol_weak": s.tls_protocol_weak,
                "urgency_days": s.urgency_days,
                "estimated_threat_year": s.estimated_threat_year,
                "factors": [
                    {
                        "name": f.name,
                        "score_contribution": f.score_contribution,
                        "description": f.description,
                        "remediation_hint": f.remediation_hint,
                    }
                    for f in s.factors
                ],
            }
            for s in report.scores
        ],
    }
