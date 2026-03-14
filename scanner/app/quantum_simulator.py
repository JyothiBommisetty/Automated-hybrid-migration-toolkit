"""
quantum_simulator.py
---------------------
Quantum Risk Simulator for the PQC Migration Toolkit.

Benchmarks NIST-standardised post-quantum cryptography algorithms using
liboqs-python and models the attack complexity of Shor's / Grover's
algorithms to illustrate the urgency of migration.

Dependencies: liboqs-python (pip install liboqs-python) — requires liboqs C library.
Falls back to realistic mock data if liboqs is not installed.
"""

import math
import time
from dataclasses import dataclass, field
from typing import Any

from modules.logger import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Optional liboqs import
# ---------------------------------------------------------------------------

try:
    import oqs  # type: ignore
    _OQS_AVAILABLE = True
    logger.info("simulator.liboqs_loaded", version=oqs.oqs_version())
except ImportError:
    _OQS_AVAILABLE = False
    logger.warning(
        "simulator.liboqs_unavailable",
        hint="pip install liboqs-python  (requires liboqs C library)",
        fallback="mock benchmark data will be used",
    )


# ---------------------------------------------------------------------------
# Reference data — classical algorithm parameters
# ---------------------------------------------------------------------------

#: Public key sizes in bytes for classical algorithms
CLASSICAL_PK_SIZES = {
    "RSA-1024": 128,
    "RSA-2048": 294,
    "RSA-4096": 550,
    "ECDSA-P256": 65,
    "ECDSA-P384": 97,
    "ECDH-X25519": 32,
    "DH-2048": 256,
}

#: Approximate classical operation latency in microseconds (benchmark reference)
CLASSICAL_LATENCY = {
    "RSA-2048":   {"keygen": 1800.0, "sign": 600.0,  "verify": 40.0},
    "ECDSA-P256": {"keygen": 60.0,   "sign": 70.0,   "verify": 180.0},
    "ECDH-X25519":{"keygen": 40.0,   "encap": 60.0,  "decap": 55.0},
    "DH-2048":    {"keygen": 900.0,  "encap": 950.0, "decap": 930.0},
}

#: NIST PQC algorithm categories
KEM_ALGORITHMS = [
    "Kyber512", "Kyber768", "Kyber1024",
]

SIGNATURE_ALGORITHMS = [
    "Dilithium2", "Dilithium3", "Dilithium5",
    "Falcon-512", "Falcon-1024",
    "SPHINCS+-SHA2-128f-simple",
]

#: Friendly algorithm name → liboqs KEM identifier
KEM_ID_MAP = {
    "CRYSTALS-Kyber512":  "Kyber512",
    "CRYSTALS-Kyber768":  "Kyber768",
    "CRYSTALS-Kyber1024": "Kyber1024",
}

#: Classical algo → recommended PQC replacement
MIGRATION_MAP = {
    "RSA":     {"kem": "CRYSTALS-Kyber1024", "sig": "CRYSTALS-Dilithium3"},
    "EC":      {"kem": "CRYSTALS-Kyber768",  "sig": "CRYSTALS-Dilithium3"},
    "ECDSA":   {"kem": "CRYSTALS-Kyber768",  "sig": "CRYSTALS-Dilithium3"},
    "ECDH":    {"kem": "CRYSTALS-Kyber768",  "sig": "Falcon-1024"},
    "DH":      {"kem": "CRYSTALS-Kyber512",  "sig": "SPHINCS+-SHA2-128f-simple"},
    "Ed25519": {"kem": "CRYSTALS-Kyber768",  "sig": "CRYSTALS-Dilithium2"},
}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class QuantumAttackModel:
    """Models the quantum attack complexity for a given classical algorithm."""
    algorithm: str
    classical_security_bits: int
    quantum_security_bits: int          # after Shor / Grover
    attack_algorithm: str               # "Shor" | "Grover"
    quantum_speedup_factor: str         # e.g. "Exponential" | "Quadratic"
    crqc_qubit_estimate: int            # rough qubit count needed
    estimated_break_years: int          # years until breakable (conservative)
    is_broken: bool                     # True = fully broken by quantum attack


@dataclass
class PQCBenchmark:
    """Benchmarked performance of one PQC algorithm."""
    algorithm: str
    category: str               # KEM | Signature
    security_level: int         # NIST level 1–5
    keygen_us: float            # key generation microseconds
    primary_op_us: float        # encap (KEM) or sign (Sig) microseconds
    secondary_op_us: float      # decap (KEM) or verify (Sig) microseconds
    public_key_bytes: int
    ciphertext_bytes: int       # ciphertext (KEM) or signature (Sig) bytes
    overhead_vs_classical_pct: float


@dataclass
class SimulationResult:
    """Full simulation result for one classical → PQC migration."""
    classical_algo: str
    recommended_kem: str
    recommended_sig: str
    attack_model: QuantumAttackModel
    kem_benchmark: PQCBenchmark
    sig_benchmark: PQCBenchmark | None
    summary: str


# ---------------------------------------------------------------------------
# Mock benchmark data (realistic values from NIST PQC Round 3 reports)
# ---------------------------------------------------------------------------

_MOCK_BENCHMARKS: dict[str, dict[str, Any]] = {
    "Kyber512": {
        "category": "KEM", "security_level": 1,
        "keygen_us": 24.7, "encap_us": 27.3, "decap_us": 30.2,
        "pk_bytes": 800,   "ct_bytes": 768,
    },
    "Kyber768": {
        "category": "KEM", "security_level": 3,
        "keygen_us": 35.1, "encap_us": 38.4, "decap_us": 41.9,
        "pk_bytes": 1184,  "ct_bytes": 1088,
    },
    "Kyber1024": {
        "category": "KEM", "security_level": 5,
        "keygen_us": 44.2, "encap_us": 47.8, "decap_us": 52.1,
        "pk_bytes": 1568,  "ct_bytes": 1568,
    },
    "Dilithium2": {
        "category": "Signature", "security_level": 2,
        "keygen_us": 78.4, "sign_us": 118.6, "verify_us": 90.2,
        "pk_bytes": 1312,  "sig_bytes": 2420,
    },
    "Dilithium3": {
        "category": "Signature", "security_level": 3,
        "keygen_us": 128.6, "sign_us": 142.3, "verify_us": 152.7,
        "pk_bytes": 1952,   "sig_bytes": 3293,
    },
    "Dilithium5": {
        "category": "Signature", "security_level": 5,
        "keygen_us": 191.2, "sign_us": 218.4, "verify_us": 230.1,
        "pk_bytes": 2592,   "sig_bytes": 4595,
    },
    "Falcon-512": {
        "category": "Signature", "security_level": 1,
        "keygen_us": 8200.0, "sign_us": 312.0, "verify_us": 74.0,
        "pk_bytes": 897,     "sig_bytes": 666,
    },
    "Falcon-1024": {
        "category": "Signature", "security_level": 5,
        "keygen_us": 16400.0, "sign_us": 624.0, "verify_us": 148.0,
        "pk_bytes": 1793,     "sig_bytes": 1280,
    },
    "SPHINCS+-SHA2-128f-simple": {
        "category": "Signature", "security_level": 1,
        "keygen_us": 5800.0, "sign_us": 48600.0, "verify_us": 1240.0,
        "pk_bytes": 32,       "sig_bytes": 17088,
    },
}

_QUANTUM_ATTACK_MODELS: dict[str, dict[str, Any]] = {
    "RSA": {
        "classical_bits": 112,
        "quantum_bits": 0,
        "attack": "Shor",
        "speedup": "Exponential (polynomial time on CRQC)",
        "qubits": 4096,
        "break_years": 8,
        "is_broken": True,
    },
    "EC": {
        "classical_bits": 128,
        "quantum_bits": 0,
        "attack": "Shor",
        "speedup": "Exponential (polynomial time on CRQC)",
        "qubits": 2048,
        "break_years": 8,
        "is_broken": True,
    },
    "DH": {
        "classical_bits": 112,
        "quantum_bits": 0,
        "attack": "Shor",
        "speedup": "Exponential",
        "qubits": 3072,
        "break_years": 8,
        "is_broken": True,
    },
    "AES-128": {
        "classical_bits": 128,
        "quantum_bits": 64,
        "attack": "Grover",
        "speedup": "Quadratic (sqrt time)",
        "qubits": 2953,
        "break_years": 12,
        "is_broken": False,
    },
    "AES-256": {
        "classical_bits": 256,
        "quantum_bits": 128,
        "attack": "Grover",
        "speedup": "Quadratic (sqrt time)",
        "qubits": 6681,
        "break_years": 25,
        "is_broken": False,
    },
}


# ---------------------------------------------------------------------------
# Simulator
# ---------------------------------------------------------------------------

class QuantumRiskSimulator:
    """
    Simulates quantum attack models and benchmarks PQC replacements.

    If liboqs is available, uses real KEM operations.
    Otherwise, falls back to NIST-reported benchmark data.
    """

    def simulate(self, classical_algo: str) -> SimulationResult:
        """
        Run full quantum simulation for a given classical algorithm.

        Args:
            classical_algo: One of RSA | EC | ECDSA | ECDH | DH | Ed25519

        Returns:
            SimulationResult with attack model + PQC benchmarks
        """
        algo_upper = classical_algo.upper()
        replacement = MIGRATION_MAP.get(algo_upper, MIGRATION_MAP["RSA"])
        kem_name = replacement["kem"]
        sig_name = replacement["sig"]

        logger.info("simulator.run", classical=classical_algo, kem=kem_name, sig=sig_name)

        # ── Attack model ──────────────────────────────────────────────
        attack_data = _QUANTUM_ATTACK_MODELS.get(algo_upper, _QUANTUM_ATTACK_MODELS["RSA"])
        attack_model = QuantumAttackModel(
            algorithm=classical_algo,
            classical_security_bits=attack_data["classical_bits"],
            quantum_security_bits=attack_data["quantum_bits"],
            attack_algorithm=attack_data["attack"],
            quantum_speedup_factor=attack_data["speedup"],
            crqc_qubit_estimate=attack_data["qubits"],
            estimated_break_years=attack_data["break_years"],
            is_broken=attack_data["is_broken"],
        )

        # ── KEM benchmark ─────────────────────────────────────────────
        kem_liboqs_id = KEM_ID_MAP.get(kem_name, "Kyber1024")
        kem_bench = self._benchmark_kem(kem_name, kem_liboqs_id, algo_upper)

        # ── Signature benchmark ───────────────────────────────────────
        sig_mock_key = sig_name.replace("CRYSTALS-", "")
        sig_bench = self._benchmark_sig_mock(sig_name, sig_mock_key)

        summary = self._build_summary(classical_algo, attack_model, kem_bench)

        return SimulationResult(
            classical_algo=classical_algo,
            recommended_kem=kem_name,
            recommended_sig=sig_name,
            attack_model=attack_model,
            kem_benchmark=kem_bench,
            sig_benchmark=sig_bench,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # KEM benchmarking
    # ------------------------------------------------------------------

    def _benchmark_kem(
        self, friendly_name: str, liboqs_id: str, classical_algo: str
    ) -> PQCBenchmark:
        """Benchmark a KEM algorithm — real if liboqs available, mock otherwise."""
        if _OQS_AVAILABLE:
            return self._liboqs_kem_benchmark(friendly_name, liboqs_id, classical_algo)
        return self._mock_kem_benchmark(friendly_name, liboqs_id, classical_algo)

    def _liboqs_kem_benchmark(
        self, friendly_name: str, liboqs_id: str, classical_algo: str
    ) -> PQCBenchmark:
        """Run actual liboqs KEM operations and time them."""
        runs = 50   # average over 50 iterations for stable timing
        try:
            with oqs.KeyEncapsulation(liboqs_id) as server_kem:
                # Keygen
                kg_times: list[float] = []
                for _ in range(runs):
                    t = time.perf_counter()
                    pub_key = server_kem.generate_keypair()
                    kg_times.append((time.perf_counter() - t) * 1e6)

                # Encapsulation
                enc_times: list[float] = []
                ct_len = 0
                for _ in range(runs):
                    with oqs.KeyEncapsulation(liboqs_id) as client_kem:
                        t = time.perf_counter()
                        ciphertext, _ = client_kem.encap_secret(pub_key)
                        enc_times.append((time.perf_counter() - t) * 1e6)
                        ct_len = len(ciphertext)

                # Decapsulation
                dec_times: list[float] = []
                for _ in range(runs):
                    t = time.perf_counter()
                    server_kem.decap_secret(ciphertext)
                    dec_times.append((time.perf_counter() - t) * 1e6)

            classical_pk = CLASSICAL_PK_SIZES.get(f"{classical_algo}-2048", 294)
            overhead = ((len(pub_key) - classical_pk) / classical_pk) * 100

            return PQCBenchmark(
                algorithm=friendly_name,
                category="KEM",
                security_level=_kem_security_level(liboqs_id),
                keygen_us=round(_avg(kg_times), 3),
                primary_op_us=round(_avg(enc_times), 3),
                secondary_op_us=round(_avg(dec_times), 3),
                public_key_bytes=len(pub_key),
                ciphertext_bytes=ct_len,
                overhead_vs_classical_pct=round(overhead, 1),
            )
        except Exception as exc:
            logger.error("simulator.liboqs_error", error=str(exc))
            return self._mock_kem_benchmark(friendly_name, liboqs_id, classical_algo)

    def _mock_kem_benchmark(
        self, friendly_name: str, liboqs_id: str, classical_algo: str
    ) -> PQCBenchmark:
        d = _MOCK_BENCHMARKS.get(liboqs_id, _MOCK_BENCHMARKS["Kyber1024"])
        classical_pk = CLASSICAL_PK_SIZES.get(f"{classical_algo}-2048", 294)
        overhead = ((d["pk_bytes"] - classical_pk) / classical_pk) * 100
        return PQCBenchmark(
            algorithm=friendly_name,
            category="KEM",
            security_level=d["security_level"],
            keygen_us=d["keygen_us"],
            primary_op_us=d["encap_us"],
            secondary_op_us=d["decap_us"],
            public_key_bytes=d["pk_bytes"],
            ciphertext_bytes=d["ct_bytes"],
            overhead_vs_classical_pct=round(overhead, 1),
        )

    def _benchmark_sig_mock(self, friendly_name: str, mock_key: str) -> PQCBenchmark | None:
        """Return mock benchmark for a signature algorithm."""
        d = _MOCK_BENCHMARKS.get(mock_key)
        if not d:
            return None
        classical_pk = 65   # ECDSA-P256 reference
        overhead = ((d["pk_bytes"] - classical_pk) / classical_pk) * 100
        return PQCBenchmark(
            algorithm=friendly_name,
            category="Signature",
            security_level=d["security_level"],
            keygen_us=d["keygen_us"],
            primary_op_us=d.get("sign_us", 0.0),
            secondary_op_us=d.get("verify_us", 0.0),
            public_key_bytes=d["pk_bytes"],
            ciphertext_bytes=d.get("sig_bytes", 0),
            overhead_vs_classical_pct=round(overhead, 1),
        )

    # ------------------------------------------------------------------
    # Summary builder
    # ------------------------------------------------------------------

    @staticmethod
    def _build_summary(
        classical_algo: str,
        attack: QuantumAttackModel,
        kem: PQCBenchmark,
    ) -> str:
        if attack.is_broken:
            threat = (
                f"{classical_algo} is FULLY BROKEN by Shor's algorithm. "
                f"A CRQC with ~{attack.crqc_qubit_estimate:,} qubits could break it. "
                f"Conservative estimate: {attack.estimated_break_years} years."
            )
        else:
            threat = (
                f"{classical_algo} is WEAKENED (not broken) by Grover's algorithm. "
                f"Effective security reduced from {attack.classical_security_bits} to "
                f"{attack.quantum_security_bits} bits."
            )
        perf = (
            f"Recommended KEM: {kem.algorithm} — "
            f"keygen {kem.keygen_us:.1f}μs, encap {kem.primary_op_us:.1f}μs, "
            f"decap {kem.secondary_op_us:.1f}μs. "
            f"PK size overhead: {kem.overhead_vs_classical_pct:.0f}% vs classical."
        )
        return f"{threat} {perf}"


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _avg(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _kem_security_level(kem_id: str) -> int:
    mapping = {"Kyber512": 1, "Kyber768": 3, "Kyber1024": 5}
    return mapping.get(kem_id, 3)


# ---------------------------------------------------------------------------
# Convenience function for the API layer
# ---------------------------------------------------------------------------

def simulate_quantum_risk(
    classical_algorithms: list[str],
) -> dict[str, Any]:
    """
    Entry point for the FastAPI /simulate-quantum-risk endpoint.

    Args:
        classical_algorithms: e.g. ["RSA", "EC", "DH"]

    Returns:
        JSON-serialisable dict with per-algorithm simulation results
    """
    simulator = QuantumRiskSimulator()
    results: list[dict] = []

    for algo in classical_algorithms:
        sim = simulator.simulate(algo)
        results.append({
            "classical_algorithm": sim.classical_algo,
            "recommended_kem": sim.recommended_kem,
            "recommended_signature": sim.recommended_sig,
            "summary": sim.summary,
            "attack_model": {
                "attack_algorithm": sim.attack_model.attack_algorithm,
                "classical_security_bits": sim.attack_model.classical_security_bits,
                "quantum_security_bits": sim.attack_model.quantum_security_bits,
                "quantum_speedup": sim.attack_model.quantum_speedup_factor,
                "crqc_qubit_estimate": sim.attack_model.crqc_qubit_estimate,
                "estimated_break_years": sim.attack_model.estimated_break_years,
                "is_fully_broken": sim.attack_model.is_broken,
            },
            "kem_benchmark": {
                "algorithm": sim.kem_benchmark.algorithm,
                "category": sim.kem_benchmark.category,
                "nist_security_level": sim.kem_benchmark.security_level,
                "keygen_us": sim.kem_benchmark.keygen_us,
                "encap_us": sim.kem_benchmark.primary_op_us,
                "decap_us": sim.kem_benchmark.secondary_op_us,
                "public_key_bytes": sim.kem_benchmark.public_key_bytes,
                "ciphertext_bytes": sim.kem_benchmark.ciphertext_bytes,
                "size_overhead_pct": sim.kem_benchmark.overhead_vs_classical_pct,
            },
            "signature_benchmark": {
                "algorithm": sim.sig_benchmark.algorithm,
                "nist_security_level": sim.sig_benchmark.security_level,
                "keygen_us": sim.sig_benchmark.keygen_us,
                "sign_us": sim.sig_benchmark.primary_op_us,
                "verify_us": sim.sig_benchmark.secondary_op_us,
                "public_key_bytes": sim.sig_benchmark.public_key_bytes,
                "signature_bytes": sim.sig_benchmark.ciphertext_bytes,
            } if sim.sig_benchmark else None,
        })

    return {
        "liboqs_available": _OQS_AVAILABLE,
        "algorithms_simulated": len(results),
        "results": results,
    }
