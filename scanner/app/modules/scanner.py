"""
modules/network_scanner/scanner.py
------------------------------------
Wraps python-nmap to discover hosts, open ports, and running services
on a given subnet. Results are normalised into HostDiscovery dicts.
"""
import subprocess
from typing import Any
import nmap  # type: ignore

from backend.core.config import get_settings
from backend.core.logging import get_logger

logger = get_logger(__name__)
settings = get_settings()


class NetworkScanner:
    """Async-friendly wrapper around python-nmap."""

    def __init__(self) -> None:
        self._nm = nmap.PortScanner()

    def scan_subnet(self, target: str, arguments: str = "-sV -sC --script ssl-enum-ciphers") -> list[dict[str, Any]]:
        """
        Scan *target* (CIDR or single IP) and return a list of host dicts.

        Each dict contains:
            ip, hostname, os_guess, open_ports[{port, proto, service, version}]
        """
        logger.info("scanner.start", target=target, arguments=arguments)
        try:
            self._nm.scan(hosts=target, arguments=arguments, timeout=settings.nmap_timeout_sec)
        except nmap.PortScannerError as exc:
            logger.error("scanner.error", error=str(exc))
            raise

        results: list[dict[str, Any]] = []
        for host in self._nm.all_hosts():
            host_info = self._nm[host]
            open_ports: list[dict] = []
            for proto in host_info.all_protocols():
                for port, port_data in host_info[proto].items():
                    if port_data.get("state") == "open":
                        open_ports.append({
                            "port": port,
                            "proto": proto,
                            "service": port_data.get("name", ""),
                            "version": port_data.get("version", ""),
                            "product": port_data.get("product", ""),
                        })

            results.append({
                "ip": host,
                "hostname": host_info.hostname() or None,
                "os_guess": _extract_os_guess(host_info),
                "open_ports": open_ports,
                "state": host_info.state(),
            })

        logger.info("scanner.done", hosts_found=len(results))
        return results

    def check_port_open(self, host: str, port: int) -> bool:
        """Quick single-port liveness check."""
        result = subprocess.run(
            ["nmap", "-p", str(port), "--open", "-oG", "-", host],
            capture_output=True, text=True, timeout=10,
        )
        return "open" in result.stdout


def _extract_os_guess(host_info) -> str | None:
    try:
        matches = host_info["osmatch"]
        if matches:
            return matches[0].get("name")
    except (KeyError, IndexError):
        pass
    return None
