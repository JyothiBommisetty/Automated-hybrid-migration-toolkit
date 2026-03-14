"""
perf_monitor.py
---------------
Performance Monitoring Module for the PQC Migration Toolkit.

Collects system-level metrics (CPU, memory, disk, network, processes)
via psutil and optionally tracks per-operation crypto timing.

Provides a rolling snapshot cache so the API can serve fresh metrics
without re-polling psutil on every request.
"""

import os
import time
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import psutil

from modules.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class CPUMetrics:
    """CPU utilisation snapshot."""
    usage_percent_overall: float
    usage_percent_per_core: list[float]
    core_count_logical: int
    core_count_physical: int
    frequency_mhz_current: float | None
    frequency_mhz_max: float | None
    load_avg_1m: float | None     # Unix only
    load_avg_5m: float | None
    load_avg_15m: float | None
    ctx_switches_total: int
    interrupts_total: int


@dataclass
class MemoryMetrics:
    """Memory utilisation snapshot."""
    total_gb: float
    available_gb: float
    used_gb: float
    usage_percent: float
    swap_total_gb: float
    swap_used_gb: float
    swap_percent: float


@dataclass
class DiskMetrics:
    """Disk I/O and space snapshot."""
    partitions: list[dict[str, Any]]    # [{mountpoint, total_gb, used_gb, pct}]
    read_bytes_sec: float               # rolling rate
    write_bytes_sec: float
    read_ops_sec: float
    write_ops_sec: float


@dataclass
class NetworkMetrics:
    """Network I/O snapshot."""
    bytes_sent_total: int
    bytes_recv_total: int
    packets_sent_total: int
    packets_recv_total: int
    bytes_sent_sec: float              # rolling rate
    bytes_recv_sec: float
    connections_count: int
    interfaces: list[dict[str, Any]]   # per-interface stats


@dataclass
class TopProcess:
    """High-resource process summary."""
    pid: int
    name: str
    cpu_percent: float
    mem_percent: float
    mem_rss_mb: float
    status: str
    create_time: float


@dataclass
class SystemSnapshot:
    """Complete system metrics snapshot at a point in time."""
    timestamp: float
    uptime_sec: float
    cpu: CPUMetrics
    memory: MemoryMetrics
    disk: DiskMetrics
    network: NetworkMetrics
    top_processes: list[TopProcess]
    service_health: dict[str, str]      # {"api": "ok", "scanner": "ok"}


@dataclass
class CryptoOperationMetric:
    """Timing record for a single crypto operation."""
    operation: str          # scan | analyse | risk_score | simulate | migrate
    algorithm: str | None   # e.g. Kyber1024
    duration_ms: float
    success: bool
    timestamp: float = field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Disk I/O rate calculator
# ---------------------------------------------------------------------------

class _RateCalculator:
    """Tracks deltas between consecutive psutil I/O counter snapshots."""

    def __init__(self) -> None:
        self._prev: dict[str, float] = {}
        self._prev_time: float = time.monotonic()

    def update(self, current: dict[str, float]) -> dict[str, float]:
        now = time.monotonic()
        elapsed = now - self._prev_time
        rates: dict[str, float] = {}

        for key, value in current.items():
            prev_val = self._prev.get(key, value)
            rates[key] = round((value - prev_val) / elapsed, 2) if elapsed > 0 else 0.0

        self._prev = dict(current)
        self._prev_time = now
        return rates


# ---------------------------------------------------------------------------
# Performance Monitor
# ---------------------------------------------------------------------------

class PerformanceMonitor:
    """
    Collects system metrics via psutil.

    Optionally runs a background thread that caches a snapshot every
    `poll_interval_sec` seconds for zero-latency API responses.
    """

    SNAPSHOT_HISTORY_SIZE = 60      # keep last 60 snapshots (~1 min at 1 Hz)
    CRYPTO_LOG_MAX = 500            # keep last 500 crypto timing records

    def __init__(self, poll_interval_sec: float = 5.0) -> None:
        self.poll_interval_sec = poll_interval_sec
        self._disk_rate = _RateCalculator()
        self._net_rate  = _RateCalculator()
        self._snapshot_history: deque[SystemSnapshot] = deque(maxlen=self.SNAPSHOT_HISTORY_SIZE)
        self._crypto_log: deque[CryptoOperationMetric] = deque(maxlen=self.CRYPTO_LOG_MAX)
        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def collect_snapshot(self) -> SystemSnapshot:
        """Collect and return a fresh SystemSnapshot immediately."""
        snapshot = SystemSnapshot(
            timestamp=time.time(),
            uptime_sec=time.time() - psutil.boot_time(),
            cpu=self._collect_cpu(),
            memory=self._collect_memory(),
            disk=self._collect_disk(),
            network=self._collect_network(),
            top_processes=self._collect_top_processes(),
            service_health=self._check_service_health(),
        )
        with self._lock:
            self._snapshot_history.append(snapshot)
        return snapshot

    def record_crypto_timing(
        self,
        operation: str,
        duration_ms: float,
        algorithm: str | None = None,
        success: bool = True,
    ) -> None:
        """Record a crypto operation timing for performance analysis."""
        metric = CryptoOperationMetric(
            operation=operation,
            algorithm=algorithm,
            duration_ms=round(duration_ms, 3),
            success=success,
        )
        with self._lock:
            self._crypto_log.append(metric)
        logger.debug("perf.crypto_op", operation=operation, ms=duration_ms, success=success)

    def get_crypto_stats(self) -> dict[str, Any]:
        """Return aggregated statistics over logged crypto operations."""
        with self._lock:
            entries = list(self._crypto_log)

        if not entries:
            return {"message": "No crypto operations logged yet.", "operations": {}}

        by_op: dict[str, list[float]] = {}
        for entry in entries:
            by_op.setdefault(entry.operation, []).append(entry.duration_ms)

        stats: dict[str, Any] = {}
        for op, times in by_op.items():
            stats[op] = {
                "count": len(times),
                "mean_ms": round(sum(times) / len(times), 3),
                "min_ms":  round(min(times), 3),
                "max_ms":  round(max(times), 3),
                "p95_ms":  round(sorted(times)[int(len(times) * 0.95)], 3),
            }

        return {"total_operations": len(entries), "operations": stats}

    def get_snapshot_history(self) -> list[dict[str, Any]]:
        """Return the cached snapshot history as serialisable dicts."""
        with self._lock:
            return [_snapshot_to_dict(s) for s in self._snapshot_history]

    # ------------------------------------------------------------------
    # Background polling (optional)
    # ------------------------------------------------------------------

    def start_background_polling(self) -> None:
        """Start a daemon thread that polls metrics every poll_interval_sec."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="perf-monitor"
        )
        self._thread.start()
        logger.info("perf.polling_started", interval_sec=self.poll_interval_sec)

    def stop_background_polling(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=10)

    def _poll_loop(self) -> None:
        while self._running:
            try:
                self.collect_snapshot()
            except Exception as exc:
                logger.error("perf.poll_error", error=str(exc))
            time.sleep(self.poll_interval_sec)

    # ------------------------------------------------------------------
    # CPU
    # ------------------------------------------------------------------

    def _collect_cpu(self) -> CPUMetrics:
        usage_all = psutil.cpu_percent(interval=0.1)
        usage_per = psutil.cpu_percent(interval=None, percpu=True)
        freq = psutil.cpu_freq()
        load = os.getloadavg() if hasattr(os, "getloadavg") else (None, None, None)
        stats = psutil.cpu_stats()

        return CPUMetrics(
            usage_percent_overall=usage_all,
            usage_percent_per_core=list(usage_per),
            core_count_logical=psutil.cpu_count(logical=True) or 0,
            core_count_physical=psutil.cpu_count(logical=False) or 0,
            frequency_mhz_current=round(freq.current, 1) if freq else None,
            frequency_mhz_max=round(freq.max, 1) if freq and freq.max else None,
            load_avg_1m=round(load[0], 2) if load[0] is not None else None,
            load_avg_5m=round(load[1], 2) if load[1] is not None else None,
            load_avg_15m=round(load[2], 2) if load[2] is not None else None,
            ctx_switches_total=stats.ctx_switches,
            interrupts_total=stats.interrupts,
        )

    # ------------------------------------------------------------------
    # Memory
    # ------------------------------------------------------------------

    @staticmethod
    def _collect_memory() -> MemoryMetrics:
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        gb = 1024 ** 3
        return MemoryMetrics(
            total_gb=round(mem.total / gb, 2),
            available_gb=round(mem.available / gb, 2),
            used_gb=round(mem.used / gb, 2),
            usage_percent=mem.percent,
            swap_total_gb=round(swap.total / gb, 2),
            swap_used_gb=round(swap.used / gb, 2),
            swap_percent=swap.percent,
        )

    # ------------------------------------------------------------------
    # Disk
    # ------------------------------------------------------------------

    def _collect_disk(self) -> DiskMetrics:
        gb = 1024 ** 3
        partitions: list[dict[str, Any]] = []
        for part in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(part.mountpoint)
                partitions.append({
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(usage.total / gb, 2),
                    "used_gb": round(usage.used / gb, 2),
                    "free_gb": round(usage.free / gb, 2),
                    "percent": usage.percent,
                })
            except PermissionError:
                continue

        # I/O rates
        io = psutil.disk_io_counters()
        rates: dict[str, float] = {}
        if io:
            rates = self._disk_rate.update({
                "read_bytes": io.read_bytes,
                "write_bytes": io.write_bytes,
                "read_count": io.read_count,
                "write_count": io.write_count,
            })

        return DiskMetrics(
            partitions=partitions,
            read_bytes_sec=rates.get("read_bytes", 0.0),
            write_bytes_sec=rates.get("write_bytes", 0.0),
            read_ops_sec=rates.get("read_count", 0.0),
            write_ops_sec=rates.get("write_count", 0.0),
        )

    # ------------------------------------------------------------------
    # Network
    # ------------------------------------------------------------------

    def _collect_network(self) -> NetworkMetrics:
        net = psutil.net_io_counters()
        rates = self._net_rate.update({
            "bytes_sent": net.bytes_sent,
            "bytes_recv": net.bytes_recv,
        })

        # Per-interface stats
        iface_stats = psutil.net_if_stats()
        iface_addrs = psutil.net_if_addrs()
        interfaces: list[dict] = []
        for name, stats in iface_stats.items():
            addrs = [
                {"family": str(a.family.name), "address": a.address}
                for a in iface_addrs.get(name, [])
            ]
            interfaces.append({
                "name": name,
                "is_up": stats.isup,
                "speed_mbps": stats.speed,
                "mtu": stats.mtu,
                "addresses": addrs,
            })

        # Active connections count
        try:
            conn_count = len(psutil.net_connections(kind="inet"))
        except psutil.AccessDenied:
            conn_count = -1

        return NetworkMetrics(
            bytes_sent_total=net.bytes_sent,
            bytes_recv_total=net.bytes_recv,
            packets_sent_total=net.packets_sent,
            packets_recv_total=net.packets_recv,
            bytes_sent_sec=rates.get("bytes_sent", 0.0),
            bytes_recv_sec=rates.get("bytes_recv", 0.0),
            connections_count=conn_count,
            interfaces=interfaces,
        )

    # ------------------------------------------------------------------
    # Top processes
    # ------------------------------------------------------------------

    @staticmethod
    def _collect_top_processes(top_n: int = 10) -> list[TopProcess]:
        processes: list[TopProcess] = []
        for proc in psutil.process_iter(
            ["pid", "name", "cpu_percent", "memory_percent",
             "memory_info", "status", "create_time"]
        ):
            try:
                info = proc.info
                processes.append(TopProcess(
                    pid=info["pid"],
                    name=info["name"] or "?",
                    cpu_percent=info["cpu_percent"] or 0.0,
                    mem_percent=round(info["memory_percent"] or 0.0, 2),
                    mem_rss_mb=round((info["memory_info"].rss if info["memory_info"] else 0) / (1024**2), 1),
                    status=info["status"] or "",
                    create_time=info["create_time"] or 0.0,
                ))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Sort by CPU first, then by memory
        processes.sort(key=lambda p: (p.cpu_percent, p.mem_percent), reverse=True)
        return processes[:top_n]

    # ------------------------------------------------------------------
    # Service health check
    # ------------------------------------------------------------------

    @staticmethod
    def _check_service_health() -> dict[str, str]:
        """
        Quick self-check of key processes by name.
        In production, replace with actual health-check calls.
        """
        known_services = {"nmap": "scanner", "openssl": "crypto", "sslscan": "crypto"}
        health: dict[str, str] = {"api": "ok"}

        running_names = {p.name().lower() for p in psutil.process_iter(["name"])}
        for binary, service in known_services.items():
            health[service] = "ok" if binary in running_names else "not_running"

        return health


# ---------------------------------------------------------------------------
# Helper: snapshot → dict
# ---------------------------------------------------------------------------

def _snapshot_to_dict(s: SystemSnapshot) -> dict[str, Any]:
    return {
        "timestamp": s.timestamp,
        "uptime_sec": round(s.uptime_sec, 1),
        "cpu": {
            "usage_percent": s.cpu.usage_percent_overall,
            "per_core": s.cpu.usage_percent_per_core,
            "logical_cores": s.cpu.core_count_logical,
            "physical_cores": s.cpu.core_count_physical,
            "freq_mhz": s.cpu.frequency_mhz_current,
            "load_avg_1m": s.cpu.load_avg_1m,
            "load_avg_5m": s.cpu.load_avg_5m,
            "load_avg_15m": s.cpu.load_avg_15m,
        },
        "memory": {
            "total_gb": s.memory.total_gb,
            "available_gb": s.memory.available_gb,
            "used_gb": s.memory.used_gb,
            "usage_percent": s.memory.usage_percent,
            "swap_used_gb": s.memory.swap_used_gb,
            "swap_percent": s.memory.swap_percent,
        },
        "disk": {
            "partitions": s.disk.partitions,
            "read_bytes_sec": s.disk.read_bytes_sec,
            "write_bytes_sec": s.disk.write_bytes_sec,
        },
        "network": {
            "bytes_sent_sec": s.network.bytes_sent_sec,
            "bytes_recv_sec": s.network.bytes_recv_sec,
            "connections": s.network.connections_count,
            "interfaces": [
                {"name": i["name"], "is_up": i["is_up"], "speed_mbps": i["speed_mbps"]}
                for i in s.network.interfaces
            ],
        },
        "top_processes": [
            {"pid": p.pid, "name": p.name, "cpu_pct": p.cpu_percent,
             "mem_pct": p.mem_percent, "mem_rss_mb": p.mem_rss_mb}
            for p in s.top_processes
        ],
        "service_health": s.service_health,
    }


# ---------------------------------------------------------------------------
# Module-level singleton for use across the application
# ---------------------------------------------------------------------------

_monitor_instance: PerformanceMonitor | None = None


def get_monitor() -> PerformanceMonitor:
    """Return (or create) the application-wide PerformanceMonitor singleton."""
    global _monitor_instance
    if _monitor_instance is None:
        _monitor_instance = PerformanceMonitor(poll_interval_sec=5.0)
        _monitor_instance.start_background_polling()
    return _monitor_instance


# ---------------------------------------------------------------------------
# Convenience function for the API layer
# ---------------------------------------------------------------------------

def monitor_performance() -> dict[str, Any]:
    """
    Entry point for the FastAPI /monitor-performance endpoint.
    Returns a fresh snapshot plus crypto operation stats.
    """
    monitor = get_monitor()
    snapshot = monitor.collect_snapshot()
    crypto_stats = monitor.get_crypto_stats()

    return {
        "snapshot": _snapshot_to_dict(snapshot),
        "crypto_operation_stats": crypto_stats,
        "snapshot_history_size": len(monitor.get_snapshot_history()),
    }
