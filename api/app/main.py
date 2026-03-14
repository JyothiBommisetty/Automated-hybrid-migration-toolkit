"""
main.py — FastAPI API Server
TLS Profile: ECDSA P-256 / TLS 1.3 (PQC research scan target)

This server exposes endpoints that reveal its TLS configuration details,
making it a realistic target for the PQC Migration Toolkit scanner.
"""

import ssl
import socket
import os
from datetime import datetime, timezone
from typing import Any

import psutil
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import load_pem_x509_certificate

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="PQC Lab API Server",
    description=(
        "FastAPI server with ECDSA P-256 / TLS 1.3 — PQC research scan target.\n\n"
        "⚠️ ECDSA P-256 is broken by Shor's algorithm on a CRQC."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Path to this server's TLS certificate
CERT_PATH = "/app/ssl/server.crt"
KEY_PATH  = "/app/ssl/server.key"


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

@app.get("/health", tags=["System"])
async def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "service": "api-server",
        "tls": "ECDSA-P256",
        "tls_version": "TLS 1.3 only",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# TLS info endpoint — returns this server's crypto profile
# ---------------------------------------------------------------------------

@app.get("/tls-info", tags=["PQC Research"])
async def tls_info(request: Request) -> dict[str, Any]:
    """
    Returns the TLS configuration details of this API server.
    Used by the PQC scanner to enumerate cipher and certificate info.
    """
    cert_details = _load_certificate_details(CERT_PATH)

    return {
        "server": "FastAPI API Server",
        "tls_profile": {
            "certificate_algorithm": "ECDSA",
            "curve": "P-256 (prime256v1)",
            "key_size_bits": 256,
            "signature_hash": "SHA-256",
            "tls_versions_supported": ["TLSv1.3"],
            "tls_versions_disabled": ["TLSv1.0", "TLSv1.1", "TLSv1.2"],
            "hsts_enabled": True,
            "forward_secrecy": True,
            "ocsp_stapling": False,
        },
        "certificate": cert_details,
        "pqc_assessment": {
            "shor_vulnerable": True,
            "grover_weakened": False,
            "quantum_risk_level": "CRITICAL",
            "reason": "ECDSA P-256 is fully broken by Shor's algorithm on a CRQC.",
            "migration_priority": "CRITICAL",
            "recommended_kem": "CRYSTALS-Kyber768",
            "recommended_sig": "CRYSTALS-Dilithium3",
            "hybrid_group": "X25519Kyber768Draft00",
        },
    }


@app.get("/server-info", tags=["PQC Research"])
async def server_info() -> dict[str, Any]:
    """Full server profile including OS, runtime, and crypto details."""
    cert_details = _load_certificate_details(CERT_PATH)
    return {
        "hostname": socket.gethostname(),
        "os": _get_os_info(),
        "python_version": _get_python_version(),
        "open_ports": [{"port": 8443, "protocol": "tcp", "service": "https", "tls": True}],
        "tls_certificate": cert_details,
        "cipher_suites_tls13": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
        ],
    }


# ---------------------------------------------------------------------------
# Crypto demo endpoints
# ---------------------------------------------------------------------------

@app.get("/crypto/generate-keypair", tags=["Crypto Demo"])
async def generate_ecdsa_keypair() -> dict[str, Any]:
    """Generates a fresh ECDSA P-256 keypair and returns public key info."""
    from cryptography.hazmat.primitives.asymmetric import ec

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key  = private_key.public_key()

    pub_pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()

    return {
        "algorithm": "ECDSA",
        "curve": "P-256",
        "key_size_bits": 256,
        "public_key_pem": pub_pem,
        "quantum_note": "This keypair is vulnerable to Shor's algorithm on a CRQC.",
        "pqc_replacement": "CRYSTALS-Dilithium3 (NIST Level 3)",
    }


@app.get("/crypto/cipher-info", tags=["Crypto Demo"])
async def cipher_info() -> dict[str, Any]:
    """Returns information about available OpenSSL ciphers."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return {
        "openssl_version": ssl.OPENSSL_VERSION,
        "tls13_ciphers": [
            {
                "name": "TLS_AES_256_GCM_SHA384",
                "key_exchange": "None (TLS 1.3 uses separate KEM)",
                "auth": "ECDSA",
                "encryption": "AES-256-GCM",
                "mac": "SHA-384",
                "quantum_risk_symmetric": "MEDIUM (Grover weakens to 128-bit)",
                "quantum_risk_auth": "CRITICAL (ECDSA broken by Shor)",
            },
        ],
        "minimum_tls_version": "TLSv1.3",
        "pqc_readiness": "NOT READY — requires PQC KEM integration",
    }


# ---------------------------------------------------------------------------
# Database proxy endpoint (demonstrates inter-service TLS)
# ---------------------------------------------------------------------------

@app.get("/db-status", tags=["Infrastructure"])
async def db_status() -> dict[str, Any]:
    """
    Shows the TLS configuration used to connect to PostgreSQL.
    Demonstrates AES-256 encrypted channel + mutual TLS.
    """
    return {
        "database": "PostgreSQL 16",
        "host": "postgres.pqc-lab.local",
        "port": 5432,
        "tls": {
            "enabled": True,
            "mode": "verify-full",
            "server_cert": "RSA-4096",
            "client_cert": "RSA-2048",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "description": "Mutual TLS — both server and client present certificates.",
            "pqc_risk": "CRITICAL — RSA-4096 server cert still Shor-vulnerable",
        },
        "connection_string_template": "postgresql://user@postgres:5432/pqcdb?sslmode=verify-full&sslcert=client.crt&sslkey=client.key&sslrootcert=ca.crt",
    }


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _load_certificate_details(cert_path: str) -> dict[str, Any]:
    """Parse the local TLS certificate and return key details."""
    try:
        with open(cert_path, "rb") as f:
            cert = load_pem_x509_certificate(f.read())

        pub_key = cert.public_key()
        from cryptography.hazmat.primitives.asymmetric import ec
        if isinstance(pub_key, ec.EllipticCurvePublicKey):
            algo = "ECDSA"
            key_size = pub_key.key_size
            curve = pub_key.curve.name
        else:
            algo = type(pub_key).__name__
            key_size = getattr(pub_key, "key_size", None)
            curve = None

        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(n) for n in san_ext.value]
        except x509.ExtensionNotFound:
            sans = []

        now = datetime.now(timezone.utc)
        days_left = (cert.not_valid_after_utc - now).days

        return {
            "subject": {a.oid._name: a.value for a in cert.subject},
            "issuer": {a.oid._name: a.value for a in cert.issuer},
            "key_algorithm": algo,
            "key_size_bits": key_size,
            "curve": curve,
            "serial_number": str(cert.serial_number),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "days_until_expiry": days_left,
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(":"),
            "san_entries": sans,
            "is_self_signed": False,
            "signature_algorithm": cert.signature_algorithm_oid.dotted_string,
        }
    except Exception as exc:
        return {"error": str(exc)}


def _get_os_info() -> dict[str, str]:
    try:
        import platform
        return {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        }
    except Exception:
        return {"system": "unknown"}


def _get_python_version() -> str:
    import sys
    return sys.version
