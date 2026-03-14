"""
modules/quantum_simulator/simulator.py
-----------------------------------------
Benchmarks NIST-standardised PQC algorithms using liboqs-python.
Falls back to mock data if liboqs is not installed (CI / dev environments).
"""
import time
from dataclasses import dataclass
from typing import Any

from backend.core.logging import get_logger

logger = get_logger(__name__)

try:
    import oqs  # type: ignore
    _OQS_AVAILABLE = True
except ImportError:
    _OQS_AVAILABLE = False
    logger.warning("simulator.liboqs_not_found", fallback="mock data will be used")


@dataclass
class BenchmarkResult:
    classical_algo: str
    pqc_algo: str
    keygen_us: float
    encap_us: float
    decap_us: float
    pk_size_bytes: int
    ct_size_bytes: int
    overhead_pct: float


# Mapping: classical algo → recommended PQC replacement
MIGRATION_MAP: dict[str, str] = {
    "RSA":   "CRYSTALS-Kyber1024",
    "ECDSA": "CRYSTALS-Dilithium3",
    "ECDH":  "CRYSTALS-Kyber768",
    "DH":    "CRYSTALS-Kyber512",
}

# Reference sizes for classical algorithms (bytes)
CLASSICAL_SIZES: dict[str, dict[str, int]] = {
    "RSA":   {"pk": 294, "ct": 256},
    "ECDSA": {"pk": 65,  "ct": 72},
    "ECDH":  {"pk": 65,  "ct": 65},
    "DH":    {"pk": 256, "ct": 256},
}


class QuantumRiskSimulator:

    def benchmark(self, classical_algo: str) -> BenchmarkResult:
        pqc_algo = MIGRATION_MAP.get(classical_algo.upper(), "CRYSTALS-Kyber1024")
        if _OQS_AVAILABLE:
            return self._run_liboqs(classical_algo, pqc_algo)
        return self._mock_benchmark(classical_algo, pqc_algo)

    def _run_liboqs(self, classical_algo: str, pqc_algo: str) -> BenchmarkResult:
        # Map friendly name to liboqs KEM identifier
        kem_id = _to_kem_id(pqc_algo)
        try:
            with oqs.KeyEncapsulation(kem_id) as kem:
                t0 = time.perf_counter()
                pub_key = kem.generate_keypair()
                keygen_us = (time.perf_counter() - t0) * 1e6

                t0 = time.perf_counter()
                ciphertext, _ = oqs.KeyEncapsulation(kem_id).encap_secret(pub_key)
                encap_us = (time.perf_counter() - t0) * 1e6

                t0 = time.perf_counter()
                kem.decap_secret(ciphertext)
                decap_us = (time.perf_counter() - t0) * 1e6

            classical = CLASSICAL_SIZES.get(classical_algo.upper(), {"pk": 256, "ct": 256})
            overhead = ((len(pub_key) - classical["pk"]) / classical["pk"]) * 100

            return BenchmarkResult(
                classical_algo=classical_algo,
                pqc_algo=pqc_algo,
                keygen_us=round(keygen_us, 3),
                encap_us=round(encap_us, 3),
                decap_us=round(decap_us, 3),
                pk_size_bytes=len(pub_key),
                ct_size_bytes=len(ciphertext),
                overhead_pct=round(overhead, 2),
            )
        except Exception as exc:
            logger.error("simulator.liboqs_error", error=str(exc))
            return self._mock_benchmark(classical_algo, pqc_algo)

    def _mock_benchmark(self, classical_algo: str, pqc_algo: str) -> BenchmarkResult:
        """Return realistic mock data when liboqs is unavailable."""
        mock_data: dict[str, Any] = {
            "CRYSTALS-Kyber1024": {"keygen": 44.2, "encap": 47.8, "decap": 52.1,
                                    "pk": 1568, "ct": 1568, "classical_pk": 294},
            "CRYSTALS-Kyber768":  {"keygen": 35.1, "encap": 38.4, "decap": 41.9,
                                    "pk": 1184, "ct": 1088, "classical_pk": 65},
            "CRYSTALS-Dilithium3": {"keygen": 128.6, "encap": 142.3, "decap": 152.7,
                                     "pk": 1952, "ct": 3293, "classical_pk": 65},
            "CRYSTALS-Kyber512":  {"keygen": 24.7, "encap": 27.3, "decap": 30.2,
                                    "pk": 800,  "ct": 768,  "classical_pk": 256},
        }
        d = mock_data.get(pqc_algo, mock_data["CRYSTALS-Kyber1024"])
        overhead = ((d["pk"] - d["classical_pk"]) / d["classical_pk"]) * 100
        return BenchmarkResult(
            classical_algo=classical_algo,
            pqc_algo=pqc_algo,
            keygen_us=d["keygen"],
            encap_us=d["encap"],
            decap_us=d["decap"],
            pk_size_bytes=d["pk"],
            ct_size_bytes=d["ct"],
            overhead_pct=round(overhead, 2),
        )


def _to_kem_id(friendly_name: str) -> str:
    mapping = {
        "CRYSTALS-Kyber512":  "Kyber512",
        "CRYSTALS-Kyber768":  "Kyber768",
        "CRYSTALS-Kyber1024": "Kyber1024",
    }
    return mapping.get(friendly_name, "Kyber1024")
