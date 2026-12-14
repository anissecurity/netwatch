from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import csv
import ipaddress
import json
from pathlib import Path
import socket
import threading
import time
from typing import Any, Callable


COMMON_TCP_PORTS = {
    22: "SSH",
    53: "DNS over TCP",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
}
PRIVATE_RANGES = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
MAX_NETWORK_ADDRESSES = 256
MAX_WORKERS = 8
PROBES_PER_SECOND = 10
CONNECT_TIMEOUT_SECONDS = 0.35


class ScopeError(ValueError):
    """Raised when a requested network is outside the configured safe scope."""


class ConfigError(ValueError):
    """Raised for invalid or missing local configuration."""


class _RateLimiter:
    def __init__(self, probes_per_second: int) -> None:
        self._interval = 1 / probes_per_second
        self._next_probe = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next_probe)
            self._next_probe = scheduled + self._interval
        delay = scheduled - now
        if delay > 0:
            time.sleep(delay)


def _private_ipv4_network(value: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ScopeError(f"Invalid CIDR {value!r}; use a network address such as 192.168.1.0/24.") from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ScopeError("Only IPv4 private lab networks are supported.")
    if not any(network.subnet_of(private_range) for private_range in PRIVATE_RANGES):
        raise ScopeError("Only RFC1918 private ranges (10/8, 172.16/12, 192.168/16) are allowed.")
    if network.num_addresses > MAX_NETWORK_ADDRESSES:
        raise ScopeError("A scan scope may contain at most 256 addresses; use an explicit /24 or smaller subnet.")
    return network


def load_allowlist(config_path: Path) -> list[ipaddress.IPv4Network]:
    if not config_path.is_file():
        raise ConfigError(
            f"Missing {config_path}. Run `netwatch init`, then add your authorized private CIDR."
        )
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Could not read configuration {config_path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("authorized_cidrs"), list):
        raise ConfigError("Configuration must contain an `authorized_cidrs` array.")

    networks: list[ipaddress.IPv4Network] = []
    for value in data["authorized_cidrs"]:
        if not isinstance(value, str):
            raise ConfigError("Every entry in `authorized_cidrs` must be a CIDR string.")
        networks.append(_private_ipv4_network(value))
    return networks


def authorize_scope(
    requested_cidr: str,
    allowlist: list[ipaddress.IPv4Network],
    *,
    confirmed: bool,
) -> ipaddress.IPv4Network:
    if not confirmed:
        raise ScopeError("Confirm that you own or administer the network with --confirm-authorized.")
    requested = _private_ipv4_network(requested_cidr)
    if not any(requested.subnet_of(allowed) for allowed in allowlist):
        raise ScopeError(
            f"{requested} is not inside an authorized CIDR in netwatch.json. "
            "Add only a private network you own or administer."
        )
    return requested


def _probe_host(address: ipaddress.IPv4Address, limiter: _RateLimiter) -> dict[str, Any]:
    open_ports: list[dict[str, int | str]] = []
    for port, service in COMMON_TCP_PORTS.items():
        limiter.wait()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.settimeout(CONNECT_TIMEOUT_SECONDS)
                if connection.connect_ex((str(address), port)) == 0:
                    open_ports.append({"port": port, "service": service})
        except OSError:
            continue
    return {
        "address": str(address),
        "status": "responded" if open_ports else "no_checked_tcp_ports_responded",
        "open_ports": open_ports,
    }


def scan_authorized_network(
    requested_cidr: str,
    allowlist: list[ipaddress.IPv4Network],
    *,
    confirmed: bool,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    network = authorize_scope(requested_cidr, allowlist, confirmed=confirmed)
    started = time.monotonic()
    limiter = _RateLimiter(PROBES_PER_SECOND)
    addresses = list(network.hosts())
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(_probe_host, address, limiter): address for address in addresses}
        hosts = []
        for completed, future in enumerate(as_completed(futures), start=1):
            hosts.append(future.result())
            if progress is not None:
                progress(completed, len(addresses))
    hosts.sort(key=lambda host: ipaddress.ip_address(host["address"]))
    responsive = [host for host in hosts if host["open_ports"]]
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "network": str(network),
        "addresses_checked": len(addresses),
        "responsive_hosts": len(responsive),
        "ports_checked": [
            {"port": port, "service": service} for port, service in COMMON_TCP_PORTS.items()
        ],
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "hosts": hosts,
        "scope_notice": "Private, allow-listed IPv4 only; TCP connect checks; no banners or payloads.",
    }


def save_report(report: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    temporary_path.replace(output_path)


def save_csv_report(report: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_suffix(output_path.suffix + ".tmp")
    checked_ports = "; ".join(
        f"{item['port']}/{item['service']}" for item in report["ports_checked"]
    )
    with temporary_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=("network", "created_at", "address", "status", "checked_ports", "open_ports"),
        )
        writer.writeheader()
        for host in report["hosts"]:
            writer.writerow(
                {
                    "network": report["network"],
                    "created_at": report["created_at"],
                    "address": host["address"],
                    "status": host["status"],
                    "checked_ports": checked_ports,
                    "open_ports": "; ".join(
                        f"{item['port']}/{item['service']}" for item in host["open_ports"]
                    ),
                }
            )
    temporary_path.replace(output_path)
