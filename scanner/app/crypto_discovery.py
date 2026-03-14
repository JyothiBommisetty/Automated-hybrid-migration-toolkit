"""
crypto_discovery.py
--------------------
Cryptographic Discovery Engine for the PQC Migration Toolkit.

Probes live hosts to extract TLS configuration, X.509 certificate details,
cipher suites, and key algorithms using OpenSSL (via the standard library's
`ssl` module + subprocess calls) and optionally sslscan.

Dependencies: cryptography (pip install cryptography)
Optional: sslscan binary for extended cipher enumeration
"""

import json
import socket
import ssl
import subprocess
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dh, dsa, ed25519, ed448
from cryptography.x509 import load_pem_x509_certificate, load_der_x509_certificate

from modules.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Algorithm family classification
# ---------------------------------------------------------------------------

#: Algorithms broken by Shor's algorithm on a CRQC
SHOR_VULNERABLE_FAMILIES = frozenset({"RSA", "EC", "ECDSA", "ECDH", "DH", "DSA",
                                       "Ed25519", "Ed448", "X25519", "X448"})

#: Algorithms weakened (not broken) by Grover's algorithm
GROVER_WEAKENED_FAMILIES = frozenset({"AES", "ChaCha20", "SHA", "SHA-256",
                                       "SHA-384", "SHA-512", "BLAKE2"})


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class CertificateInfo:
    """Parsed X.509 certificate fields."""
    subject: dict[str, str]
    issuer: dict[str, str]
    serial_number: str
    not_before: str
    not_after: str
    days_until_expiry: int
    signature_algorithm: str
    key_algorithm: str              # RSA | EC | DSA | Ed25519 …
    key_size_bits: int | None       # None for algorithms without a key size
    fingerprint_sha256: str
    san_entries: list[str]          # Subject Alternative Names
    is_self_signed: bool
    is_expired: bool
    is_ca: bool


@dataclass
class TLSProfile:
    """Full TLS/SSL profile for one host:port combination."""
    host: str
    port: int
    tls_versions_supported: list[str]          # TLSv1.2, TLSv1.3 …
    tls_version_negotiated: str | None
    cipher_suite_negotiated: str | None
    cipher_suites_all: list[str]               # from sslscan if available
    hsts_enabled: bool
    ocsp_stapling: bool
    certificate: CertificateInfo | None
    key_algorithm_family: str                  # RSA | EC | DH …
    quantum_vulnerable: bool
    scan_errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Crypto Discovery Engine
# ---------------------------------------------------------------------------

class CryptoDiscoveryEngine:
    """
    Analyses TLS/SSL on a target host:port using two methods:

    1. Python stdlib `ssl` module — fetches the negotiated cipher and the
       peer certificate for deep X.509 parsing.
    2. `sslscan` subprocess — enumerates all supported cipher suites if the
       binary is available on PATH.
    """

    CONNECT_TIMEOUT_SEC = 10

    def analyse(self, host: str, port: int = 443) -> TLSProfile:
        """
        Run full crypto analysis on *host*:*port*.

        Returns a TLSProfile populated from OpenSSL + sslscan (if available).
        """
        logger.info("crypto.analyse", host=host, port=port)
        errors: list[str] = []

        # ── 1. Fetch certificate and negotiated cipher via stdlib ssl ──
        cert_info, negotiated_cipher, negotiated_version = self._openssl_probe(
            host, port, errors
        )

        # ── 2. Enumerate all ciphers via sslscan (best-effort) ────────
        all_ciphers, supported_versions = self._sslscan_probe(host, port)

        # ── 3. Determine key algorithm family ─────────────────────────
        key_family = cert_info.key_algorithm if cert_info else "UNKNOWN"
        quantum_vulnerable = key_family in SHOR_VULNERABLE_FAMILIES

        # ── 4. Check HSTS header ──────────────────────────────────────
        hsts = self._check_hsts(host, port)

        profile = TLSProfile(
            host=host,
            port=port,
            tls_versions_supported=supported_versions or (
                [negotiated_version] if negotiated_version else []
            ),
            tls_version_negotiated=negotiated_version,
            cipher_suite_negotiated=negotiated_cipher,
            cipher_suites_all=all_ciphers,
            hsts_enabled=hsts,
            ocsp_stapling=False,       # Would need OCSP stapling check via openssl s_client
            certificate=cert_info,
            key_algorithm_family=key_family,
            quantum_vulnerable=quantum_vulnerable,
            scan_errors=errors,
        )

        logger.info(
            "crypto.done",
            host=host,
            port=port,
            tls=negotiated_version,
            cipher=negotiated_cipher,
            quantum_vulnerable=quantum_vulnerable,
        )
        return profile

    # ------------------------------------------------------------------
    # OpenSSL probe (stdlib ssl)
    # ------------------------------------------------------------------

    def _openssl_probe(
        self, host: str, port: int, errors: list[str]
    ) -> tuple[CertificateInfo | None, str | None, str | None]:
        """Connect with ssl and extract the peer certificate + cipher."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=self.CONNECT_TIMEOUT_SEC) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                    cipher_tuple = ssock.cipher()        # (name, protocol, bits)
                    negotiated_cipher = cipher_tuple[0] if cipher_tuple else None
                    negotiated_version = ssock.version()

                    der_cert = ssock.getpeercert(binary_form=True)

            if der_cert:
                cert_info = self._parse_der_cert(der_cert)
            else:
                cert_info = None

            return cert_info, negotiated_cipher, negotiated_version

        except ssl.SSLError as exc:
            errors.append(f"SSL error on {host}:{port} — {exc}")
            logger.warning("crypto.ssl_error", host=host, port=port, error=str(exc))
            return None, None, None
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            errors.append(f"Connection error on {host}:{port} — {exc}")
            return None, None, None

    # ------------------------------------------------------------------
    # Certificate parsing
    # ------------------------------------------------------------------

    def _parse_der_cert(self, der_bytes: bytes) -> CertificateInfo:
        """Parse a DER-encoded certificate into a CertificateInfo."""
        cert = load_der_x509_certificate(der_bytes)
        now = datetime.now(timezone.utc)

        # Subject / Issuer as {attr_name: value} dict
        subject = _name_to_dict(cert.subject)
        issuer = _name_to_dict(cert.issuer)

        # Expiry
        expiry = cert.not_valid_after_utc
        days_until = (expiry - now).days

        # Key algorithm + size
        pub_key = cert.public_key()
        key_algo, key_size = _classify_key(pub_key)

        # SHA-256 fingerprint
        fp = cert.fingerprint(hashes.SHA256()).hex(":")

        # SAN
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            san_entries = [str(name) for name in san_ext.value]
        except x509.ExtensionNotFound:
            san_entries = []

        # Is CA?
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            is_ca = bc.value.ca
        except x509.ExtensionNotFound:
            is_ca = False

        return CertificateInfo(
            subject=subject,
            issuer=issuer,
            serial_number=str(cert.serial_number),
            not_before=cert.not_valid_before_utc.isoformat(),
            not_after=expiry.isoformat(),
            days_until_expiry=days_until,
            signature_algorithm=cert.signature_algorithm_oid.dotted_string,
            key_algorithm=key_algo,
            key_size_bits=key_size,
            fingerprint_sha256=fp,
            san_entries=san_entries,
            is_self_signed=(subject == issuer),
            is_expired=(days_until < 0),
            is_ca=is_ca,
        )

    # ------------------------------------------------------------------
    # sslscan probe
    # ------------------------------------------------------------------

    def _sslscan_probe(
        self, host: str, port: int
    ) -> tuple[list[str], list[str]]:
        """
        Run sslscan and parse its JSON output.
        Returns (cipher_list, tls_versions).
        Silently returns empty lists if sslscan is not available.
        """
        if not shutil.which("sslscan"):
            return [], []

        try:
            proc = subprocess.run(
                ["sslscan", "--json", f"{host}:{port}"],
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return [], []

            data = json.loads(proc.stdout)
            ciphers = [
                c.get("cipher", "")
                for c in data.get("ciphers", [])
                if c.get("enabled")
            ]
            versions = [
                p.get("protocol", "")
                for p in data.get("protocols", [])
                if p.get("enabled")
            ]
            return [c for c in ciphers if c], [v for v in versions if v]

        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return [], []

    # ------------------------------------------------------------------
    # HSTS header check
    # ------------------------------------------------------------------

    def _check_hsts(self, host: str, port: int) -> bool:
        """Return True if the server sends a Strict-Transport-Security header."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                    request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                    ssock.sendall(request.encode())
                    response = ssock.recv(4096).decode(errors="ignore")
            return "strict-transport-security" in response.lower()
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _name_to_dict(name: x509.Name) -> dict[str, str]:
    """Convert an x509.Name to a {attribute_short_name: value} dict."""
    result: dict[str, str] = {}
    for attr in name:
        short_name = attr.oid._name if hasattr(attr.oid, "_name") else attr.oid.dotted_string
        result[short_name] = str(attr.value)
    return result


def _classify_key(public_key: Any) -> tuple[str, int | None]:
    """Return (algorithm_name, key_size_bits) for a public key object."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.key_size
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    if isinstance(public_key, dh.DHPublicKey):
        return "DH", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    return "UNKNOWN", None


# ---------------------------------------------------------------------------
# Convenience function for the API layer
# ---------------------------------------------------------------------------

def run_crypto_analysis(targets: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Analyse multiple host:port pairs and return a JSON-serialisable dict.

    Args:
        targets: list of {"host": str, "port": int} dicts

    Returns:
        {"profiles": [...], "summary": {...}}
    """
    engine = CryptoDiscoveryEngine()
    profiles: list[dict] = []
    vulnerable_count = 0

    for target in targets:
        host = target.get("host", "")
        port = int(target.get("port", 443))
        if not host:
            continue

        profile = engine.analyse(host, port)

        if profile.quantum_vulnerable:
            vulnerable_count += 1

        cert_dict: dict | None = None
        if profile.certificate:
            c = profile.certificate
            cert_dict = {
                "subject": c.subject,
                "issuer": c.issuer,
                "key_algorithm": c.key_algorithm,
                "key_size_bits": c.key_size_bits,
                "not_after": c.not_after,
                "days_until_expiry": c.days_until_expiry,
                "fingerprint_sha256": c.fingerprint_sha256,
                "is_expired": c.is_expired,
                "is_self_signed": c.is_self_signed,
                "san_entries": c.san_entries,
                "signature_algorithm": c.signature_algorithm,
            }

        profiles.append({
            "host": profile.host,
            "port": profile.port,
            "tls_version_negotiated": profile.tls_version_negotiated,
            "cipher_suite_negotiated": profile.cipher_suite_negotiated,
            "cipher_suites_all": profile.cipher_suites_all,
            "tls_versions_supported": profile.tls_versions_supported,
            "hsts_enabled": profile.hsts_enabled,
            "key_algorithm_family": profile.key_algorithm_family,
            "quantum_vulnerable": profile.quantum_vulnerable,
            "certificate": cert_dict,
            "scan_errors": profile.scan_errors,
        })

    return {
        "targets_analysed": len(profiles),
        "quantum_vulnerable_count": vulnerable_count,
        "profiles": profiles,
    }
