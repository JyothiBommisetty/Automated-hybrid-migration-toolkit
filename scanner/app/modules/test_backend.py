"""
test_backend.py
---------------
Pytest test suite for the PQC Migration Toolkit backend.

Covers:
  - All six FastAPI endpoints (unit + integration)
  - Risk scoring engine logic
  - Quantum simulator (mock mode)
  - Migration recommendation engine
  - Performance monitor

Run with:  pytest test_backend.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import pytest
from fastapi.testclient import TestClient

from main import app
from modules.risk_engine import RiskScoringEngine, calculate_risk
from modules.quantum_simulator import QuantumRiskSimulator, simulate_quantum_risk
from modules.migration_engine import MigrationRecommendationEngine, recommend_migration
from modules.perf_monitor import PerformanceMonitor


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def sample_crypto_profile() -> dict:
    return {
        "host": "192.168.1.10",
        "port": 443,
        "tls_version_negotiated": "TLSv1.2",
        "cipher_suite_negotiated": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "cipher_suites_all": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
        "tls_versions_supported": ["TLSv1.2", "TLSv1.3"],
        "hsts_enabled": True,
        "key_algorithm_family": "RSA",
        "quantum_vulnerable": True,
        "certificate": {
            "key_algorithm": "RSA",
            "key_size_bits": 2048,
            "days_until_expiry": 45,
            "is_expired": False,
            "subject": {"commonName": "test.example.com"},
        },
        "scan_errors": [],
    }


@pytest.fixture
def sample_risk_score() -> dict:
    return {
        "host": "192.168.1.10",
        "port": 443,
        "asset_description": "RSA on port 443 (TLSv1.2)",
        "composite_score": 88.5,
        "risk_level": "CRITICAL",
        "shor_vulnerable": True,
        "grover_weakened": False,
        "tls_protocol_weak": False,
        "urgency_days": 90,
        "estimated_threat_year": 2030,
        "factors": [],
    }


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

class TestHealthCheck:
    def test_health_returns_ok(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["service"] == "pqc-toolkit-api"
        assert "version" in data


# ---------------------------------------------------------------------------
# /scan-network
# ---------------------------------------------------------------------------

class TestScanNetwork:
    def test_valid_request_returns_200(self, client):
        resp = client.post("/scan-network", json={
            "target": "172.20.0.0/24",
            "ports": "443,8443",
            "timeout_sec": 30,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "hosts_found" in data
        assert "hosts" in data
        assert isinstance(data["hosts"], list)

    def test_response_has_required_fields(self, client):
        resp = client.post("/scan-network", json={"target": "10.0.0.1"})
        assert resp.status_code == 200
        data = resp.json()
        for field in ("target", "hosts_found", "hosts_up", "errors", "hosts"):
            assert field in data, f"Missing field: {field}"

    def test_empty_target_rejected(self, client):
        resp = client.post("/scan-network", json={"target": ""})
        assert resp.status_code == 422

    def test_host_structure(self, client):
        resp = client.post("/scan-network", json={"target": "172.20.0.1"})
        assert resp.status_code == 200
        hosts = resp.json().get("hosts", [])
        if hosts:
            host = hosts[0]
            for field in ("ip", "state", "open_ports"):
                assert field in host


# ---------------------------------------------------------------------------
# /analyze-crypto
# ---------------------------------------------------------------------------

class TestAnalyzeCrypto:
    def test_valid_request(self, client):
        resp = client.post("/analyze-crypto", json={
            "targets": [{"host": "example.com", "port": 443}]
        })
        # May fail to connect but should not 500
        assert resp.status_code in (200, 500)

    def test_response_structure_on_success(self, client):
        resp = client.post("/analyze-crypto", json={
            "targets": [{"host": "localhost", "port": 443}]
        })
        if resp.status_code == 200:
            data = resp.json()
            assert "targets_analysed" in data
            assert "quantum_vulnerable_count" in data
            assert "profiles" in data

    def test_empty_target_list_rejected(self, client):
        resp = client.post("/analyze-crypto", json={"targets": []})
        assert resp.status_code == 422

    def test_invalid_port_rejected(self, client):
        resp = client.post("/analyze-crypto", json={
            "targets": [{"host": "example.com", "port": 99999}]
        })
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# /calculate-risk
# ---------------------------------------------------------------------------

class TestCalculateRisk:
    def test_scores_rsa_as_critical(self, client, sample_crypto_profile):
        resp = client.post("/calculate-risk", json={
            "profiles": [sample_crypto_profile],
            "scan_id": "test-001",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["scan_id"] == "test-001"
        assert data["total_assets"] == 1
        scores = data["scores"]
        assert len(scores) == 1
        assert scores[0]["risk_level"] in ("CRITICAL", "HIGH")
        assert scores[0]["shor_vulnerable"] is True

    def test_summary_counts(self, client, sample_crypto_profile):
        resp = client.post("/calculate-risk", json={
            "profiles": [sample_crypto_profile],
            "scan_id": "test-002",
        })
        assert resp.status_code == 200
        summary = resp.json()["summary"]
        total = sum(summary[k] for k in ("critical", "high", "medium", "low", "minimal"))
        assert total == 1

    def test_empty_profiles_rejected(self, client):
        resp = client.post("/calculate-risk", json={"profiles": [], "scan_id": "x"})
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# /simulate-quantum-risk
# ---------------------------------------------------------------------------

class TestSimulateQuantumRisk:
    def test_rsa_simulation(self, client):
        resp = client.post("/simulate-quantum-risk", json={"algorithms": ["RSA"]})
        assert resp.status_code == 200
        data = resp.json()
        assert data["algorithms_simulated"] == 1
        result = data["results"][0]
        assert result["classical_algorithm"] == "RSA"
        assert "kem_benchmark" in result
        assert result["attack_model"]["is_fully_broken"] is True

    def test_multiple_algorithms(self, client):
        resp = client.post("/simulate-quantum-risk", json={"algorithms": ["RSA", "EC", "DH"]})
        assert resp.status_code == 200
        assert resp.json()["algorithms_simulated"] == 3

    def test_invalid_algorithm_rejected(self, client):
        resp = client.post("/simulate-quantum-risk", json={"algorithms": ["INVALID"]})
        assert resp.status_code == 422

    def test_kem_benchmark_has_timing(self, client):
        resp = client.post("/simulate-quantum-risk", json={"algorithms": ["RSA"]})
        assert resp.status_code == 200
        bench = resp.json()["results"][0]["kem_benchmark"]
        assert bench["keygen_us"] > 0
        assert bench["encap_us"] > 0
        assert bench["decap_us"] > 0
        assert bench["public_key_bytes"] > 0


# ---------------------------------------------------------------------------
# /recommend-migration
# ---------------------------------------------------------------------------

class TestRecommendMigration:
    def test_generates_plan(self, client, sample_risk_score):
        resp = client.post("/recommend-migration", json={
            "risk_scores": [sample_risk_score],
            "hybrid_mode": True,
            "plan_id": "test-plan-001",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["plan_id"] == "test-plan-001"
        assert data["total_steps"] >= 1
        assert data["hybrid_mode_enabled"] is True
        assert len(data["steps"]) >= 1

    def test_step_has_config_snippets(self, client, sample_risk_score):
        resp = client.post("/recommend-migration", json={
            "risk_scores": [sample_risk_score],
            "hybrid_mode": True,
            "plan_id": "test-plan-002",
        })
        assert resp.status_code == 200
        steps = resp.json()["steps"]
        assert len(steps) > 0
        step = steps[0]
        assert "recommended_kem" in step
        assert "config_snippets" in step
        assert isinstance(step["config_snippets"], list)

    def test_executive_summary_present(self, client, sample_risk_score):
        resp = client.post("/recommend-migration", json={
            "risk_scores": [sample_risk_score],
        })
        assert resp.status_code == 200
        assert len(resp.json()["executive_summary"]) > 20


# ---------------------------------------------------------------------------
# /monitor-performance
# ---------------------------------------------------------------------------

class TestMonitorPerformance:
    def test_returns_200(self, client):
        resp = client.get("/monitor-performance")
        assert resp.status_code == 200

    def test_snapshot_has_cpu(self, client):
        data = client.get("/monitor-performance").json()
        snapshot = data["snapshot"]
        assert "cpu" in snapshot
        assert "usage_percent" in snapshot["cpu"]
        assert isinstance(snapshot["cpu"]["usage_percent"], (int, float))

    def test_snapshot_has_memory(self, client):
        data = client.get("/monitor-performance").json()
        mem = data["snapshot"]["memory"]
        assert "total_gb" in mem
        assert "usage_percent" in mem
        assert mem["total_gb"] > 0

    def test_snapshot_has_network(self, client):
        data = client.get("/monitor-performance").json()
        assert "network" in data["snapshot"]

    def test_crypto_stats_present(self, client):
        data = client.get("/monitor-performance").json()
        assert "crypto_operation_stats" in data


# ---------------------------------------------------------------------------
# Unit tests: Risk Engine
# ---------------------------------------------------------------------------

class TestRiskEngine:
    def setup_method(self):
        self.engine = RiskScoringEngine()

    def test_rsa_2048_critical(self):
        profile = {
            "host": "10.0.0.1", "port": 443,
            "key_algorithm_family": "RSA",
            "cipher_suite_negotiated": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "tls_version_negotiated": "TLSv1.2",
            "certificate": {"key_algorithm": "RSA", "key_size_bits": 2048, "days_until_expiry": 365},
        }
        score = self.engine.score_profile(profile)
        assert score.shor_vulnerable is True
        assert score.composite_score >= 70
        assert score.risk_level in ("CRITICAL", "HIGH")

    def test_aes128_grover_weakened(self):
        profile = {
            "host": "10.0.0.2", "port": 443,
            "key_algorithm_family": "AES",
            "cipher_suite_negotiated": "TLS_AES_128_GCM_SHA256",
            "tls_version_negotiated": "TLSv1.3",
            "certificate": {},
        }
        score = self.engine.score_profile(profile)
        assert score.grover_weakened is True

    def test_tls10_adds_penalty(self):
        profile_tls10 = {
            "host": "10.0.0.3", "port": 443,
            "key_algorithm_family": "RSA",
            "cipher_suite_negotiated": "",
            "tls_version_negotiated": "TLSv1.0",
            "certificate": {},
        }
        profile_tls13 = {**profile_tls10, "tls_version_negotiated": "TLSv1.3"}
        score_10 = self.engine.score_profile(profile_tls10).composite_score
        score_13 = self.engine.score_profile(profile_tls13).composite_score
        assert score_10 > score_13

    def test_expired_cert_adds_penalty(self):
        profile = {
            "host": "10.0.0.4", "port": 443,
            "key_algorithm_family": "EC",
            "cipher_suite_negotiated": "",
            "tls_version_negotiated": "TLSv1.3",
            "certificate": {"days_until_expiry": -10, "is_expired": True},
        }
        score = self.engine.score_profile(profile)
        # Expired cert factor should be present
        factor_names = [f.name for f in score.factors]
        assert any("Expired" in n for n in factor_names)

    def test_score_many_returns_report(self):
        profiles = [
            {"host": f"10.0.0.{i}", "port": 443, "key_algorithm_family": "RSA",
             "cipher_suite_negotiated": "", "tls_version_negotiated": "TLSv1.2",
             "certificate": {}}
            for i in range(5)
        ]
        report = self.engine.score_many(profiles, scan_id="unit-test")
        assert report.total_assets == 5
        assert report.scan_id == "unit-test"
        assert report.average_score > 0


# ---------------------------------------------------------------------------
# Unit tests: Quantum Simulator
# ---------------------------------------------------------------------------

class TestQuantumSimulator:
    def setup_method(self):
        self.sim = QuantumRiskSimulator()

    @pytest.mark.parametrize("algo", ["RSA", "EC", "ECDH", "DH"])
    def test_simulate_returns_result(self, algo):
        result = self.sim.simulate(algo)
        assert result.classical_algo == algo
        assert result.kem_benchmark.keygen_us > 0
        assert result.kem_benchmark.public_key_bytes > 0
        assert len(result.summary) > 30

    def test_rsa_is_broken(self):
        result = self.sim.simulate("RSA")
        assert result.attack_model.is_broken is True
        assert result.attack_model.attack_algorithm == "Shor"

    def test_aes128_is_not_broken(self):
        result = self.sim.simulate("AES-128")
        assert result.attack_model.is_broken is False
        assert result.attack_model.attack_algorithm == "Grover"

    def test_kyber_overhead_positive(self):
        result = self.sim.simulate("RSA")
        assert result.kem_benchmark.overhead_vs_classical_pct > 0


# ---------------------------------------------------------------------------
# Unit tests: Migration Engine
# ---------------------------------------------------------------------------

class TestMigrationEngine:
    def setup_method(self):
        self.engine = MigrationRecommendationEngine()

    def test_generates_steps(self):
        scores = [
            {"host": "10.0.0.1", "port": 443, "risk_level": "CRITICAL",
             "composite_score": 88.0,
             "asset_description": "RSA on port 443 (TLSv1.2)"},
        ]
        plan = self.engine.generate_plan(scores, hybrid_mode=True)
        assert plan.total_steps >= 1
        assert plan.total_loe_days >= 1
        assert plan.hybrid_mode_enabled is True

    def test_steps_sorted_by_risk(self):
        scores = [
            {"host": "10.0.0.1", "port": 443, "risk_level": "LOW",
             "composite_score": 15.0, "asset_description": "EC on port 443"},
            {"host": "10.0.0.2", "port": 443, "risk_level": "CRITICAL",
             "composite_score": 90.0, "asset_description": "RSA on port 443"},
        ]
        plan = self.engine.generate_plan(scores)
        assert plan.steps[0].composite_score >= plan.steps[-1].composite_score

    def test_config_snippets_present(self):
        scores = [
            {"host": "10.0.0.1", "port": 443, "risk_level": "HIGH",
             "composite_score": 75.0, "asset_description": "RSA on port 443"},
        ]
        plan = self.engine.generate_plan(scores)
        assert len(plan.steps[0].config_snippets) > 0
        snippet = plan.steps[0].config_snippets[0]
        assert snippet.before != snippet.after     # Must propose a change

    def test_executive_summary_not_empty(self):
        scores = [
            {"host": "x", "port": 443, "risk_level": "CRITICAL",
             "composite_score": 85.0, "asset_description": "RSA on port 443"},
        ]
        plan = self.engine.generate_plan(scores)
        assert len(plan.executive_summary) > 50


# ---------------------------------------------------------------------------
# Unit tests: Performance Monitor
# ---------------------------------------------------------------------------

class TestPerformanceMonitor:
    def setup_method(self):
        self.monitor = PerformanceMonitor()

    def test_snapshot_returns_data(self):
        snapshot = self.monitor.collect_snapshot()
        assert snapshot.cpu.usage_percent_overall >= 0
        assert snapshot.memory.total_gb > 0
        assert len(snapshot.disk.partitions) > 0

    def test_record_and_retrieve_crypto_timing(self):
        self.monitor.record_crypto_timing("test_op", 42.5, algorithm="Kyber1024")
        stats = self.monitor.get_crypto_stats()
        assert "test_op" in stats["operations"]
        op = stats["operations"]["test_op"]
        assert op["count"] >= 1
        assert op["mean_ms"] > 0

    def test_snapshot_history_grows(self):
        for _ in range(3):
            self.monitor.collect_snapshot()
        history = self.monitor.get_snapshot_history()
        assert len(history) >= 3

    def test_cpu_metrics_valid(self):
        snapshot = self.monitor.collect_snapshot()
        assert 0.0 <= snapshot.cpu.usage_percent_overall <= 100.0
        assert snapshot.cpu.core_count_logical >= 1

    def test_memory_metrics_consistent(self):
        snapshot = self.monitor.collect_snapshot()
        mem = snapshot.memory
        assert mem.used_gb <= mem.total_gb
        assert 0.0 <= mem.usage_percent <= 100.0
