"""
modules/migration_engine/planner.py
--------------------------------------
Generates a prioritised migration plan from classical → PQC cryptography.
Input: list of RiskReport dicts. Output: MigrationPlan dict.
"""
from dataclasses import dataclass, field
from typing import Any

from backend.core.logging import get_logger

logger = get_logger(__name__)

PQC_RECOMMENDATIONS: dict[str, dict[str, str]] = {
    "RSA":   {"kem": "CRYSTALS-Kyber1024", "sig": "CRYSTALS-Dilithium3",
              "reason": "RSA is broken by Shor's algorithm at any key size."},
    "ECDSA": {"kem": "CRYSTALS-Kyber768",  "sig": "CRYSTALS-Dilithium3",
              "reason": "ECDSA is vulnerable to Shor's algorithm."},
    "ECDH":  {"kem": "CRYSTALS-Kyber768",  "sig": "Falcon-1024",
              "reason": "ECDH key exchange is broken by quantum computers."},
    "DH":    {"kem": "CRYSTALS-Kyber512",  "sig": "SPHINCS+-SHA256-128f",
              "reason": "Classic DH is vulnerable to Shor's algorithm."},
}

EFFORT_MAP: dict[str, int] = {
    "CRITICAL": 5,
    "HIGH":     3,
    "MEDIUM":   2,
    "LOW":      1,
}


@dataclass
class MigrationStep:
    host_ip: str
    port: int
    current_algo: str
    recommended_kem: str
    recommended_sig: str
    risk_level: str
    reason: str
    loe_days: int
    hybrid_config: dict[str, Any] = field(default_factory=dict)


@dataclass
class GeneratedPlan:
    steps: list[MigrationStep]
    total_loe_days: int
    hybrid_mode: bool
    summary: str


class MigrationPlannerEngine:

    def generate_plan(
        self,
        risk_reports: list[dict[str, Any]],
        hybrid_mode: bool = True,
    ) -> GeneratedPlan:
        steps: list[MigrationStep] = []

        for report in sorted(risk_reports, key=lambda r: r.get("quantum_risk_score", 0), reverse=True):
            for algo in report.get("vulnerable_algorithms", []):
                algo_upper = algo.upper()
                if algo_upper not in PQC_RECOMMENDATIONS:
                    continue
                rec = PQC_RECOMMENDATIONS[algo_upper]
                step = MigrationStep(
                    host_ip=report.get("host_ip", "unknown"),
                    port=report.get("port", 443),
                    current_algo=algo,
                    recommended_kem=rec["kem"],
                    recommended_sig=rec["sig"],
                    risk_level=report.get("risk_level", "MEDIUM"),
                    reason=rec["reason"],
                    loe_days=EFFORT_MAP.get(report.get("risk_level", "LOW"), 1),
                    hybrid_config=_hybrid_config(algo_upper, rec, hybrid_mode),
                )
                steps.append(step)

        total_loe = sum(s.loe_days for s in steps)
        summary = (
            f"{len(steps)} migration steps required. "
            f"Estimated effort: {total_loe} days. "
            f"Hybrid mode: {'enabled' if hybrid_mode else 'disabled'}."
        )
        logger.info("planner.plan_generated", steps=len(steps), total_loe=total_loe)
        return GeneratedPlan(steps=steps, total_loe_days=total_loe, hybrid_mode=hybrid_mode, summary=summary)


def _hybrid_config(algo: str, rec: dict[str, str], hybrid: bool) -> dict[str, Any]:
    if not hybrid:
        return {}
    return {
        "classical_algo": algo,
        "pqc_algo": rec["kem"],
        "hybrid_group": f"X25519+{rec['kem']}",
        "tls_config_snippet": (
            f"ssl_ecdh_curve X25519:{rec['kem']};\n"
            f"ssl_protocols TLSv1.3;\n"
        ),
    }
