"""
migration_engine.py
--------------------
Migration Recommendation Engine for the PQC Migration Toolkit.

Consumes risk scores and crypto profiles to generate a prioritised,
actionable migration roadmap from classical → post-quantum cryptography.

Outputs:
  - Per-host migration steps (what to replace, with what, in what order)
  - Config snippet diffs (nginx / openssl.cnf patches)
  - LOE (Level-of-Effort) estimates
  - Hybrid-mode transitional config (classical + PQC simultaneously)
"""

from dataclasses import dataclass, field
from typing import Any
import textwrap

from modules.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# PQC replacement catalogue (NIST-standardised algorithms)
# ---------------------------------------------------------------------------

#: Key Encapsulation Mechanism (KEM) replacements by classical algorithm family
KEM_REPLACEMENTS: dict[str, list[dict[str, Any]]] = {
    "RSA": [
        {"algorithm": "CRYSTALS-Kyber1024", "nist_level": 5,
         "hybrid_group": "X25519Kyber1024Draft00",
         "reason": "Kyber-1024 provides NIST Level 5 security — equivalent to AES-256."},
        {"algorithm": "CRYSTALS-Kyber768", "nist_level": 3,
         "hybrid_group": "X25519Kyber768Draft00",
         "reason": "Kyber-768 provides NIST Level 3 — acceptable for most enterprise use."},
    ],
    "EC": [
        {"algorithm": "CRYSTALS-Kyber768", "nist_level": 3,
         "hybrid_group": "X25519Kyber768Draft00",
         "reason": "Kyber-768 maps to EC-P256 security class."},
    ],
    "ECDH": [
        {"algorithm": "CRYSTALS-Kyber768", "nist_level": 3,
         "hybrid_group": "X25519Kyber768Draft00",
         "reason": "Direct KEM replacement for ECDH key exchange."},
    ],
    "DH": [
        {"algorithm": "CRYSTALS-Kyber512", "nist_level": 1,
         "hybrid_group": "X25519Kyber512",
         "reason": "Kyber-512 replaces finite-field DH."},
    ],
    "DEFAULT": [
        {"algorithm": "CRYSTALS-Kyber768", "nist_level": 3,
         "hybrid_group": "X25519Kyber768Draft00",
         "reason": "General-purpose KEM replacement."},
    ],
}

#: Signature replacements by classical algorithm family
SIG_REPLACEMENTS: dict[str, list[dict[str, Any]]] = {
    "RSA": [
        {"algorithm": "CRYSTALS-Dilithium3", "nist_level": 3,
         "reason": "Dilithium3 is a drop-in signature replacement for RSA-PSS/PKCS1v15."},
        {"algorithm": "Falcon-1024", "nist_level": 5,
         "reason": "Falcon produces smaller signatures than Dilithium at Level 5."},
    ],
    "EC": [
        {"algorithm": "CRYSTALS-Dilithium3", "nist_level": 3,
         "reason": "Dilithium3 replaces ECDSA-P256 in signing contexts."},
        {"algorithm": "Falcon-512", "nist_level": 1,
         "reason": "Falcon-512 produces compact signatures; good for bandwidth-limited scenarios."},
    ],
    "ECDSA": [
        {"algorithm": "CRYSTALS-Dilithium3", "nist_level": 3,
         "reason": "Primary ECDSA replacement."},
    ],
    "DEFAULT": [
        {"algorithm": "CRYSTALS-Dilithium3", "nist_level": 3,
         "reason": "General-purpose digital signature replacement."},
    ],
}

#: LOE (Level-of-Effort) in days by risk level
LOE_BY_RISK_LEVEL: dict[str, int] = {
    "CRITICAL": 5,
    "HIGH":     3,
    "MEDIUM":   2,
    "LOW":      1,
    "MINIMAL":  1,
}

#: Urgency description per risk level
URGENCY_MESSAGES: dict[str, str] = {
    "CRITICAL": "Immediate action required — replace before next maintenance window.",
    "HIGH":     "Migrate within the next quarter.",
    "MEDIUM":   "Plan migration in the next 6–12 months.",
    "LOW":      "Include in next annual security review.",
    "MINIMAL":  "Monitor; no immediate action required.",
}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class ConfigSnippet:
    """A ready-to-apply configuration change."""
    file_target: str            # e.g. "/etc/nginx/nginx.conf"
    before: str                 # existing configuration (redacted)
    after: str                  # proposed replacement configuration
    instructions: str           # human-readable apply instructions


@dataclass
class MigrationStep:
    """One actionable migration step for a single crypto asset."""
    host: str
    port: int
    risk_level: str
    composite_score: float

    # What to replace
    current_key_algorithm: str
    current_tls_version: str | None

    # What to replace it with
    recommended_kem: dict[str, Any]
    recommended_sig: dict[str, Any]
    hybrid_mode: bool              # True = deploy classical + PQC simultaneously

    # Effort + urgency
    loe_days: int
    urgency_message: str
    priority_rank: int             # 1 = highest priority

    # Config snippets
    config_snippets: list[ConfigSnippet] = field(default_factory=list)

    # Migration phase (NIST Cybersecurity Framework phases)
    phase: str = "PLAN"           # PLAN | PREPARE | MIGRATE | VERIFY


@dataclass
class MigrationPlan:
    """Top-level migration plan for an entire network."""
    plan_id: str
    total_steps: int
    total_loe_days: int
    hybrid_mode_enabled: bool
    phases: list[str]
    steps: list[MigrationStep] = field(default_factory=list)
    executive_summary: str = ""


# ---------------------------------------------------------------------------
# Migration Recommendation Engine
# ---------------------------------------------------------------------------

class MigrationRecommendationEngine:
    """
    Generates a prioritised migration plan from a list of risk scores.

    Input:  list of risk score dicts (from risk_engine.calculate_risk())
    Output: MigrationPlan with per-host steps and config snippets
    """

    def generate_plan(
        self,
        risk_scores: list[dict[str, Any]],
        hybrid_mode: bool = True,
        plan_id: str = "plan-001",
    ) -> MigrationPlan:
        """
        Build a complete migration plan.

        Args:
            risk_scores: list of scored crypto assets
            hybrid_mode: if True, include hybrid (classical+PQC) transitional config
            plan_id:     identifier for this plan

        Returns:
            MigrationPlan with prioritised steps
        """
        logger.info("migration.generate", assets=len(risk_scores), hybrid=hybrid_mode)

        # Sort by composite score descending (highest risk first)
        sorted_scores = sorted(
            risk_scores,
            key=lambda s: s.get("composite_score", 0),
            reverse=True,
        )

        steps: list[MigrationStep] = []

        for rank, score in enumerate(sorted_scores, start=1):
            step = self._build_step(score, rank, hybrid_mode)
            steps.append(step)

        total_loe = sum(s.loe_days for s in steps)
        summary = self._executive_summary(steps, total_loe, hybrid_mode)

        return MigrationPlan(
            plan_id=plan_id,
            total_steps=len(steps),
            total_loe_days=total_loe,
            hybrid_mode_enabled=hybrid_mode,
            phases=["PLAN", "PREPARE", "MIGRATE", "VERIFY"],
            steps=steps,
            executive_summary=summary,
        )

    # ------------------------------------------------------------------
    # Step builder
    # ------------------------------------------------------------------

    def _build_step(
        self, score: dict[str, Any], rank: int, hybrid_mode: bool
    ) -> MigrationStep:
        key_algo = score.get("asset_description", "UNKNOWN").split()[0].upper()
        risk_level = score.get("risk_level", "MEDIUM")
        tls_version = None  # enriched later if available

        kem_options = KEM_REPLACEMENTS.get(key_algo, KEM_REPLACEMENTS["DEFAULT"])
        sig_options = SIG_REPLACEMENTS.get(key_algo, SIG_REPLACEMENTS["DEFAULT"])

        # Pick primary recommendation (first = highest security)
        kem = kem_options[0]
        sig = sig_options[0]

        # Generate config snippets
        snippets = self._generate_snippets(
            host=score.get("host", ""),
            port=int(score.get("port", 443)),
            kem=kem,
            sig=sig,
            hybrid_mode=hybrid_mode,
        )

        return MigrationStep(
            host=score.get("host", ""),
            port=int(score.get("port", 443)),
            risk_level=risk_level,
            composite_score=float(score.get("composite_score", 0)),
            current_key_algorithm=key_algo,
            current_tls_version=tls_version,
            recommended_kem=kem,
            recommended_sig=sig,
            hybrid_mode=hybrid_mode,
            loe_days=LOE_BY_RISK_LEVEL.get(risk_level, 2),
            urgency_message=URGENCY_MESSAGES.get(risk_level, ""),
            priority_rank=rank,
            config_snippets=snippets,
            phase=_risk_to_phase(risk_level),
        )

    # ------------------------------------------------------------------
    # Config snippet generators
    # ------------------------------------------------------------------

    def _generate_snippets(
        self,
        host: str,
        port: int,
        kem: dict[str, Any],
        sig: dict[str, Any],
        hybrid_mode: bool,
    ) -> list[ConfigSnippet]:
        snippets: list[ConfigSnippet] = []

        # ── nginx TLS snippet ─────────────────────────────────────────
        if port in (443, 8443):
            snippets.append(self._nginx_snippet(kem, hybrid_mode))

        # ── OpenSSL config snippet ────────────────────────────────────
        snippets.append(self._openssl_snippet(sig))

        # ── Python / application-level snippet ───────────────────────
        snippets.append(self._python_snippet(kem["algorithm"], sig["algorithm"]))

        return snippets

    @staticmethod
    def _nginx_snippet(kem: dict[str, Any], hybrid: bool) -> ConfigSnippet:
        hybrid_group = kem.get("hybrid_group", "X25519Kyber768Draft00")
        group = hybrid_group if hybrid else kem["algorithm"].replace("CRYSTALS-", "")
        before = textwrap.dedent("""\
            # Current nginx TLS config (classical only)
            ssl_protocols TLSv1.2 TLSv1.3;
            ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;
            ssl_prefer_server_ciphers on;
        """)
        after = textwrap.dedent(f"""\
            # Post-quantum hybrid nginx TLS config
            ssl_protocols TLSv1.3;
            ssl_ecdh_curve {group}:X25519:P-256;
            ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
            ssl_prefer_server_ciphers off;  # TLS 1.3 ignores this
            # PQC hybrid key exchange: {kem['algorithm']} + X25519
        """)
        return ConfigSnippet(
            file_target="/etc/nginx/nginx.conf",
            before=before,
            after=after,
            instructions=(
                "1. Install nginx with oqs-provider support (nginx-oqs build).\n"
                "2. Replace the ssl_ecdh_curve and ssl_ciphers directives.\n"
                "3. nginx -t && nginx -s reload"
            ),
        )

    @staticmethod
    def _openssl_snippet(sig: dict[str, Any]) -> ConfigSnippet:
        sig_algo = sig["algorithm"].replace("CRYSTALS-", "").lower()
        before = textwrap.dedent("""\
            # openssl.cnf — current (classical)
            [ req ]
            default_bits = 2048
            default_md = sha256
            default_keyfile = privkey.pem
        """)
        after = textwrap.dedent(f"""\
            # openssl.cnf — post-quantum (with oqs-provider)
            [ req ]
            default_md = sha512
            default_keyfile = privkey.pem

            [ openssl_init ]
            providers = provider_sect

            [ provider_sect ]
            default = default_sect
            oqsprovider = oqs_sect

            [ oqs_sect ]
            activate = 1
            # Key type: {sig['algorithm']}
            # Generate: openssl genpkey -algorithm {sig_algo} -out privkey.pem
        """)
        return ConfigSnippet(
            file_target="/etc/ssl/openssl.cnf",
            before=before,
            after=after,
            instructions=(
                "1. Build OpenSSL 3.x with oqs-provider.\n"
                f"2. openssl genpkey -algorithm {sig_algo} -out server.key\n"
                "3. openssl req -new -key server.key -out server.csr\n"
                "4. Submit CSR to a PQC-capable CA (or self-sign for testing)."
            ),
        )

    @staticmethod
    def _python_snippet(kem_algo: str, sig_algo: str) -> ConfigSnippet:
        kem_id = kem_algo.replace("CRYSTALS-", "")
        sig_id = sig_algo.replace("CRYSTALS-", "")
        before = textwrap.dedent("""\
            # Classical Python TLS (before)
            import ssl
            ctx = ssl.create_default_context()
        """)
        after = textwrap.dedent(f"""\
            # Post-quantum Python TLS via liboqs-python (after)
            import oqs

            # Key Encapsulation (replace ECDH)
            with oqs.KeyEncapsulation("{kem_id}") as kem:
                public_key = kem.generate_keypair()
                # Share public_key with peer...
                ciphertext, shared_secret = kem.encap_secret(peer_public_key)

            # Digital Signatures (replace RSA/ECDSA)
            with oqs.Signature("{sig_id}") as signer:
                public_key = signer.generate_keypair()
                signature = signer.sign(message)
                is_valid = signer.verify(message, signature, public_key)
        """)
        return ConfigSnippet(
            file_target="app/crypto_layer.py",
            before=before,
            after=after,
            instructions=(
                "1. pip install liboqs-python\n"
                "2. Replace ssl.create_default_context() usages with oqs KEM/Sig.\n"
                "3. For hybrid TLS: use aiohttp/httpx with oqs-provider-enabled OpenSSL."
            ),
        )

    # ------------------------------------------------------------------
    # Executive summary
    # ------------------------------------------------------------------

    @staticmethod
    def _executive_summary(
        steps: list[MigrationStep], total_loe: int, hybrid: bool
    ) -> str:
        critical = sum(1 for s in steps if s.risk_level == "CRITICAL")
        high = sum(1 for s in steps if s.risk_level == "HIGH")
        mode = "hybrid (classical + PQC simultaneously)" if hybrid else "direct replacement"
        return (
            f"Migration plan contains {len(steps)} steps across {total_loe} estimated engineer-days. "
            f"{critical} assets are CRITICAL and {high} are HIGH priority. "
            f"Migration mode: {mode}. "
            "Recommended sequence: CRITICAL → HIGH → MEDIUM → LOW. "
            "Deploy hybrid mode first to ensure backward compatibility during transition. "
            "Target completion: CRITICAL assets within 90 days, all assets within 18 months."
        )


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _risk_to_phase(risk_level: str) -> str:
    if risk_level in ("CRITICAL", "HIGH"):
        return "MIGRATE"     # Execute immediately
    if risk_level == "MEDIUM":
        return "PREPARE"     # Ready to execute
    return "PLAN"            # Schedule for later


# ---------------------------------------------------------------------------
# Convenience function for the API layer
# ---------------------------------------------------------------------------

def recommend_migration(
    risk_scores: list[dict[str, Any]],
    hybrid_mode: bool = True,
    plan_id: str = "plan-001",
) -> dict[str, Any]:
    """
    Entry point for the FastAPI /recommend-migration endpoint.

    Args:
        risk_scores:  list of scored assets from calculate_risk()
        hybrid_mode:  deploy classical + PQC simultaneously during transition
        plan_id:      identifier for this plan

    Returns:
        JSON-serialisable migration plan dict
    """
    engine = MigrationRecommendationEngine()
    plan = engine.generate_plan(risk_scores, hybrid_mode, plan_id)

    return {
        "plan_id": plan.plan_id,
        "total_steps": plan.total_steps,
        "total_loe_days": plan.total_loe_days,
        "hybrid_mode_enabled": plan.hybrid_mode_enabled,
        "phases": plan.phases,
        "executive_summary": plan.executive_summary,
        "steps": [
            {
                "priority_rank": s.priority_rank,
                "host": s.host,
                "port": s.port,
                "risk_level": s.risk_level,
                "composite_score": s.composite_score,
                "current_algorithm": s.current_key_algorithm,
                "phase": s.phase,
                "loe_days": s.loe_days,
                "urgency": s.urgency_message,
                "recommended_kem": s.recommended_kem,
                "recommended_signature": s.recommended_sig,
                "hybrid_mode": s.hybrid_mode,
                "config_snippets": [
                    {
                        "file": c.file_target,
                        "before": c.before,
                        "after": c.after,
                        "instructions": c.instructions,
                    }
                    for c in s.config_snippets
                ],
            }
            for s in plan.steps
        ],
    }
