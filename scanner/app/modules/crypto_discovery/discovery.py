"""
modules/crypto_discovery/discovery.py
--------------------------------------
Deep-inspects TLS/SSL on a host:port using OpenSSL and sslscan subprocess calls.
Returns a normalised CryptoProfile dict.
"""
import json
import subprocess
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509 import load_pem_x509_certificate
import ssl
import socket

from backend.core.config import get_settings
from backend.core.logging import get_logger

logger = get_logger(__name__)
settings = get_settings()


class CryptoDiscoveryEngine:

    def analyse_host(self, ip: str, port: int = 443) -> dict[str, Any]:
        """Run sslscan + OpenSSL s_client against host:port and merge results."""
        logger.info("crypto.analyse", ip=ip, port=port)
        ssl_result = self._run_sslscan(ip, port)
        cert_result = self._fetch_certificate(ip, port)
        return {**ssl_result, **cert_result, "ip": ip, "port": port}

    # ── sslscan ───────────────────────────────────────────
    def _run_sslscan(self, ip: str, port: int) -> dict[str, Any]:
        try:
            proc = subprocess.run(
                ["sslscan", "--json", f"{ip}:{port}"],
                capture_output=True, text=True,
                timeout=settings.sslscan_timeout_sec,
            )
            data = json.loads(proc.stdout or "{}")
            ciphers = [c.get("cipher") for c in data.get("ciphers", []) if c.get("enabled")]
            tls_version = _best_tls(data.get("protocols", []))
            return {
                "cipher_suites": ciphers,
                "tls_version": tls_version,
                "hsts_enabled": data.get("hsts", False),
                "ocsp_stapling": data.get("ocsp_stapling", False),
            }
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as exc:
            logger.warning("crypto.sslscan_failed", error=str(exc))
            return {"cipher_suites": [], "tls_version": None, "hsts_enabled": False, "ocsp_stapling": False}

    # ── Certificate parsing ───────────────────────────────
    def _fetch_certificate(self, ip: str, port: int) -> dict[str, Any]:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=10) as sock:
                with ctx.wrap_socket(sock) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
            cert = load_pem_x509_certificate(
                ssl.DER_cert_to_PEM_cert(der_cert).encode()  # type: ignore
            )
            pub_key = cert.public_key()
            key_algo = type(pub_key).__name__
            key_size = getattr(pub_key, "key_size", None)
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            subject = {attr.oid.dotted_string: attr.value for attr in cert.subject}
            return {
                "key_algorithm": key_algo,
                "key_size": key_size,
                "cert_fingerprint": fingerprint,
                "cert_subject": subject,
                "cert_expiry": cert.not_valid_after_utc.isoformat(),
            }
        except Exception as exc:
            logger.warning("crypto.cert_fetch_failed", error=str(exc))
            return {"key_algorithm": None, "key_size": None, "cert_fingerprint": None,
                    "cert_subject": {}, "cert_expiry": None}


def _best_tls(protocols: list[dict]) -> str | None:
    preference = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"]
    enabled = {p.get("protocol") for p in protocols if p.get("enabled")}
    for ver in preference:
        if ver in enabled:
            return ver
    return None
