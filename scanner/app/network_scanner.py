"""
network_scanner.py
------------------
Network Scanner Module for the PQC Migration Toolkit.

Uses python-nmap to discover live hosts, open ports, running services,
and TLS/SSL configurations on a target network range.

Dependencies: python-nmap (pip install python-nmap), nmap binary installed on host.
"""

import subprocess
import shutil
from dataclasses import dataclass, field
from typing import Any

# Graceful import: nmap may not be installed in all environments
try:
    import nmap  # type: ignore
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

from modules.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class OpenPort:
    """Represents a single open port discovered on a host."""
    port: int
    protocol: str           # tcp | udp
    state: str              # open | filtered | closed
    service: str            # http, https, ssh, smtp …
    product: str            # e.g. "OpenSSH"
    version: str            # e.g. "8.9p1"
    tls_enabled: bool = False
    ssl_ciphers: list[str] = field(default_factory=list)


@dataclass
class HostResult:
    """Full scan result for a single discovered host."""
    ip: str
    hostname: str | None
    os_guess: str | None
    state: str              # up | down
    open_ports: list[OpenPort] = field(default_factory=list)
    scan_duration_sec: float = 0.0


@dataclass
class ScanResult:
    """Top-level result returned by NetworkScanner.scan()."""
    target: str
    hosts_found: int
    hosts_up: int
    results: list[HostResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    nmap_version: str = ""


# ---------------------------------------------------------------------------
# TLS-aware service ports
# ---------------------------------------------------------------------------

TLS_PORTS: set[int] = {
    443,    # HTTPS
    465,    # SMTPS
    636,    # LDAPS
    993,    # IMAPS
    995,    # POP3S
    8443,   # Alt HTTPS
    5061,   # SIPS
}


# ---------------------------------------------------------------------------
# Scanner class
# ---------------------------------------------------------------------------

class NetworkScanner:
    """
    Wraps python-nmap to scan a CIDR range or individual host.

    Performs:
    - Host discovery (ping sweep)
    - Port/service version detection (-sV)
    - SSL cipher enumeration via nmap ssl-enum-ciphers script
    - OS fingerprinting (best-effort)
    """

    # Default nmap arguments – version scan + ssl cipher script
    DEFAULT_ARGS = (
        "-sV "                          # service/version detection
        "--script ssl-enum-ciphers "    # TLS cipher enumeration
        "-O "                           # OS detection (requires root)
        "--open "                       # only show open ports
        "-T4"                           # aggressive timing
    )

    def __init__(self, timeout_sec: int = 120) -> None:
        self.timeout_sec = timeout_sec
        self._check_nmap_binary()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(
        self,
        target: str,
        ports: str = "21-25,53,80,110,143,389,443,465,636,993,995,3306,5432,8080,8443",
        extra_args: str = "",
    ) -> ScanResult:
        """
        Scan *target* (IP, CIDR, or hostname) and return a ScanResult.

        Args:
            target:     e.g. "192.168.1.0/24" or "10.0.0.1"
            ports:      Comma-separated port list / ranges
            extra_args: Any additional nmap flags

        Returns:
            ScanResult with per-host breakdown
        """
        logger.info("scanner.start", target=target, ports=ports)

        if not NMAP_AVAILABLE:
            logger.warning("scanner.nmap_unavailable", reason="python-nmap not installed")
            return self._mock_scan(target)

        result = ScanResult(target=target, hosts_found=0, hosts_up=0)

        try:
            nm = nmap.PortScanner()
            arguments = f"{self.DEFAULT_ARGS} -p {ports} {extra_args}".strip()
            nm.scan(hosts=target, arguments=arguments, timeout=self.timeout_sec)
            result.nmap_version = nm.nmap_version()

            for host_ip in nm.all_hosts():
                host_info = nm[host_ip]
                host_result = self._parse_host(host_ip, host_info)
                result.results.append(host_result)
                result.hosts_found += 1
                if host_result.state == "up":
                    result.hosts_up += 1

            logger.info(
                "scanner.done",
                target=target,
                hosts_found=result.hosts_found,
                hosts_up=result.hosts_up,
            )

        except nmap.PortScannerError as exc:
            msg = f"Nmap error: {exc}"
            logger.error("scanner.nmap_error", error=msg)
            result.errors.append(msg)
        except Exception as exc:
            msg = f"Unexpected scan error: {exc}"
            logger.error("scanner.unexpected_error", error=msg)
            result.errors.append(msg)

        return result

    def quick_check(self, host: str, port: int) -> bool:
        """Return True if *host*:*port* is reachable (fast TCP connect check)."""
        try:
            result = subprocess.run(
                ["nmap", "-p", str(port), "--open", "-oG", "-", host],
                capture_output=True, text=True, timeout=10,
            )
            return "open" in result.stdout
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _parse_host(self, ip: str, host_info: Any) -> HostResult:
        """Convert raw nmap host dict to a HostResult dataclass."""
        hostname = host_info.hostname() or None
        state = host_info.state()
        os_guess = self._extract_os(host_info)
        open_ports: list[OpenPort] = []

        for proto in host_info.all_protocols():
            for port_num, port_data in host_info[proto].items():
                if port_data.get("state") != "open":
                    continue

                tls_enabled = port_num in TLS_PORTS or port_data.get("name", "").startswith("ssl")
                ciphers = self._extract_ciphers(port_data)

                open_ports.append(OpenPort(
                    port=port_num,
                    protocol=proto,
                    state=port_data.get("state", ""),
                    service=port_data.get("name", ""),
                    product=port_data.get("product", ""),
                    version=port_data.get("version", ""),
                    tls_enabled=tls_enabled,
                    ssl_ciphers=ciphers,
                ))

        return HostResult(
            ip=ip,
            hostname=hostname,
            os_guess=os_guess,
            state=state,
            open_ports=open_ports,
        )

    @staticmethod
    def _extract_os(host_info: Any) -> str | None:
        """Pull the best OS guess from nmap osmatch data."""
        try:
            matches = host_info.get("osmatch", [])
            if matches:
                best = max(matches, key=lambda m: int(m.get("accuracy", 0)))
                return best.get("name")
        except Exception:
            pass
        return None

    @staticmethod
    def _extract_ciphers(port_data: dict) -> list[str]:
        """Extract cipher suite names from nmap ssl-enum-ciphers script output."""
        ciphers: list[str] = []
        try:
            script_output = port_data.get("script", {})
            ssl_data = script_output.get("ssl-enum-ciphers", "")
            # The script embeds cipher names as lines starting with spaces
            for line in ssl_data.splitlines():
                stripped = line.strip()
                if stripped.startswith("TLS_") or stripped.startswith("SSL_"):
                    # Take just the cipher name (first token)
                    ciphers.append(stripped.split()[0])
        except Exception:
            pass
        return ciphers

    @staticmethod
    def _check_nmap_binary() -> None:
        """Warn if the nmap binary is not found on PATH."""
        if not shutil.which("nmap"):
            logger.warning(
                "scanner.nmap_binary_missing",
                hint="Install nmap: apt-get install nmap  or  brew install nmap",
            )

    # ------------------------------------------------------------------
    # Mock / fallback for environments without nmap
    # ------------------------------------------------------------------

    @staticmethod
    def _mock_scan(target: str) -> ScanResult:
        """Return realistic mock data when nmap is unavailable."""
        logger.info("scanner.using_mock_data", target=target)
        return ScanResult(
            target=target,
            hosts_found=3,
            hosts_up=3,
            nmap_version="mock",
            results=[
                HostResult(
                    ip="172.20.0.10",
                    hostname="web-server.local",
                    os_guess="Linux 5.15",
                    state="up",
                    open_ports=[
                        OpenPort(443, "tcp", "open", "https", "nginx", "1.24.0",
                                 tls_enabled=True,
                                 ssl_ciphers=["TLS_RSA_WITH_AES_128_CBC_SHA",
                                              "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]),
                        OpenPort(80, "tcp", "open", "http", "nginx", "1.24.0"),
                    ],
                ),
                HostResult(
                    ip="172.20.0.11",
                    hostname="mail.local",
                    os_guess="Linux 5.10",
                    state="up",
                    open_ports=[
                        OpenPort(465, "tcp", "open", "smtps", "Postfix", "3.6",
                                 tls_enabled=True,
                                 ssl_ciphers=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]),
                    ],
                ),
                HostResult(
                    ip="172.20.0.12",
                    hostname="legacy-api.local",
                    os_guess="Windows Server 2019",
                    state="up",
                    open_ports=[
                        OpenPort(443, "tcp", "open", "https", "IIS", "10.0",
                                 tls_enabled=True,
                                 ssl_ciphers=["TLS_RSA_WITH_AES_128_CBC_SHA256"]),
                        OpenPort(3389, "tcp", "open", "ms-wbt-server", "Microsoft", ""),
                    ],
                ),
            ],
        )


# ---------------------------------------------------------------------------
# Convenience function for the API layer
# ---------------------------------------------------------------------------

def run_network_scan(
    target: str,
    ports: str = "21-25,53,80,443,465,636,993,995,8080,8443",
    timeout_sec: int = 120,
) -> dict[str, Any]:
    """
    Entry point called by the FastAPI endpoint.
    Returns a plain dict suitable for JSON serialisation.
    """
    scanner = NetworkScanner(timeout_sec=timeout_sec)
    result = scanner.scan(target, ports)

    return {
        "target": result.target,
        "hosts_found": result.hosts_found,
        "hosts_up": result.hosts_up,
        "nmap_version": result.nmap_version,
        "errors": result.errors,
        "hosts": [
            {
                "ip": h.ip,
                "hostname": h.hostname,
                "os_guess": h.os_guess,
                "state": h.state,
                "open_ports": [
                    {
                        "port": p.port,
                        "protocol": p.protocol,
                        "service": p.service,
                        "product": p.product,
                        "version": p.version,
                        "tls_enabled": p.tls_enabled,
                        "ssl_ciphers": p.ssl_ciphers,
                    }
                    for p in h.open_ports
                ],
            }
            for h in result.results
        ],
    }
