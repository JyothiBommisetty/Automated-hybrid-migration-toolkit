"""
modules/risk_engine/scorer.py
-------------------------------
Scores a CryptoProfile against NIST quantum-safe guidelines.
Produces a RiskReport with a 0-100 composite quantum risk score.
"""
from dataclasses import dataclass
from typing import Any

from backend.core.logging import get_logger

logger = get_logger(__name__)

# Algorithms broken by Shor's algorithm (exponential speedup)
SHOR_VULNERABLE: set[str] = {"RSA", "ECDSA", "ECDH", "DH", "DSA", "ECC"}

# Algorithms weakened by Grover's algorithm (quadratic speedup — key length halved)
GROVER_WEAKENED: dict[str, int] = {
    "AES-128": 64,   # effective bits after Grover
    "AES-192": 96,
    "SHA-256": 128,
    "SHA-1": 40,
    "MD5": 32,
}

# NIST recommended post-2030 minimum symmetric key bits
MIN_SAFE_BITS = 128

# Estimated year for cryptographically relevant quantum computer (CRQC)
CRQC_YEAR = 2030


@dataclass
class RiskScore:
    score: float               # 0 – 100  (100 = most dangerous)
    level: str                 # CRITICAL | HIGH | MEDIUM | LOW
    shor_vulnerable: bool
    grover_vulnerable: bool
    vulnerable_algorithms: list[str]
    estimated_threat_year: int
    confidence_pct: int


class RiskScoringEngine:

    def score_profile(self, profile: dict[str, Any]) -> RiskScore:
        """Compute quantum risk score from a CryptoProfile dict."""
        key_algo = (profile.get("key_algorithm") or "").upper()
        key_size = profile.get("key_size") or 0
        cipher_suites: list[str] = profile.get("cipher_suites") or []
        tls_version = profile.get("tls_version") or ""

        vulnerable: list[str] = []
        shor = any(alg in key_algo for alg in SHOR_VULNERABLE)
        grover = False
        base_score = 0.0

        # ── Shor impact (asymmetric) ───────────────────────
        if shor:
            vulnerable.append(key_algo)
            base_score += 70
            if key_size and key_size < 3072:
                base_score += 10   # extra penalty for short RSA keys
            logger.debug("risk.shor_vulnerable", algo=key_algo)

        # ── Grover impact (symmetric / hash) ──────────────
        for cipher in cipher_suites:
            cipher_upper = cipher.upper()
            for alg, effective_bits in GROVER_WEAKENED.items():
                if alg in cipher_upper and effective_bits < MIN_SAFE_BITS:
                    grover = True
                    vulnerable.append(alg)
                    base_score += 20
                    break

        # ── TLS version penalty ────────────────────────────
        if tls_version in ("TLSv1.0", "TLSv1.1"):
            base_score += 15
        elif tls_version == "TLSv1.2":
            base_score += 5

        score = min(base_score, 100.0)
        level = _score_to_level(score)

        return RiskScore(
            score=round(score, 2),
            level=level,
            shor_vulnerable=shor,
            grover_vulnerable=grover,
            vulnerable_algorithms=list(set(vulnerable)),
            estimated_threat_year=CRQC_YEAR,
            confidence_pct=85,
        )


def _score_to_level(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"
