"""
modules/perf_monitor/monitor.py
---------------------------------
System-level metrics via psutil + per-module crypto operation timing.
Exposes a /metrics endpoint for Prometheus scraping.
"""
import time
from dataclasses import dataclass, field
from typing import Any
import psutil
from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST
from backend.core.logging import get_logger

logger = get_logger(__name__)

# ── Prometheus metrics ─────────────────────────────────────
SCAN_JOBS_TOTAL     = Counter("pqc_scan_jobs_total",      "Total scan jobs started")
RISK_SCORE_GAUGE    = Gauge("pqc_risk_score",              "Current max quantum risk score", ["host"])
CRYPTO_OP_LATENCY   = Histogram("pqc_crypto_op_latency_us",
                                "Crypto operation latency in microseconds",
                                ["operation", "algorithm"],
                                buckets=[10, 25, 50, 100, 250, 500, 1000, 5000])
CPU_USAGE_GAUGE     = Gauge("pqc_cpu_usage_pct",           "CPU usage percent")
MEM_USAGE_GAUGE     = Gauge("pqc_mem_usage_pct",           "Memory usage percent")


@dataclass
class SystemSnapshot:
    cpu_pct: float
    mem_pct: float
    mem_used_mb: float
    net_bytes_sent: int
    net_bytes_recv: int
    disk_read_bytes: int
    disk_write_bytes: int
    process_count: int
    timestamp: float = field(default_factory=time.time)


class PerformanceMonitor:

    def collect_system_snapshot(self) -> SystemSnapshot:
        cpu = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory()
        net = psutil.net_io_counters()
        disk = psutil.disk_io_counters() or psutil.disk_io_counters.__self__  # type: ignore

        CPU_USAGE_GAUGE.set(cpu)
        MEM_USAGE_GAUGE.set(mem.percent)

        return SystemSnapshot(
            cpu_pct=cpu,
            mem_pct=mem.percent,
            mem_used_mb=round(mem.used / 1024 / 1024, 1),
            net_bytes_sent=net.bytes_sent,
            net_bytes_recv=net.bytes_recv,
            disk_read_bytes=getattr(disk, "read_bytes", 0),
            disk_write_bytes=getattr(disk, "write_bytes", 0),
            process_count=len(psutil.pids()),
        )

    def record_crypto_latency(self, operation: str, algorithm: str, latency_us: float) -> None:
        CRYPTO_OP_LATENCY.labels(operation=operation, algorithm=algorithm).observe(latency_us)
        logger.debug("perf.crypto_latency", op=operation, algo=algorithm, us=latency_us)

    def record_scan_start(self) -> None:
        SCAN_JOBS_TOTAL.inc()

    def update_risk_score(self, host: str, score: float) -> None:
        RISK_SCORE_GAUGE.labels(host=host).set(score)

    def prometheus_metrics(self) -> tuple[bytes, str]:
        """Return (payload, content_type) for the /metrics endpoint."""
        return generate_latest(), CONTENT_TYPE_LATEST

    def get_per_process_stats(self) -> list[dict[str, Any]]:
        results = []
        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
            try:
                info = proc.info
                results.append({
                    "pid": info["pid"],
                    "name": info["name"],
                    "cpu_pct": info["cpu_percent"],
                    "mem_mb": round(info["memory_info"].rss / 1024 / 1024, 1),
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return sorted(results, key=lambda x: x["mem_mb"], reverse=True)[:20]
