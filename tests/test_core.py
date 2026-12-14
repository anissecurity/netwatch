import csv
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from netwatch.core import (
    ConfigError,
    ScopeError,
    authorize_scope,
    load_allowlist,
    save_csv_report,
    save_report,
    scan_authorized_network,
)


class ScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.allowed = [ipaddress.ip_network("192.168.10.0/24")]

    def test_allows_only_explicit_private_subnets(self) -> None:
        result = authorize_scope("192.168.10.0/25", self.allowed, confirmed=True)
        self.assertEqual(str(result), "192.168.10.0/25")

    def test_requires_explicit_confirmation(self) -> None:
        with self.assertRaisesRegex(ScopeError, "Confirm"):
            authorize_scope("192.168.10.0/24", self.allowed, confirmed=False)

    def test_rejects_public_or_unlisted_scope(self) -> None:
        for cidr in ("8.8.8.0/24", "192.168.11.0/24"):
            with self.subTest(cidr=cidr), self.assertRaises(ScopeError):
                authorize_scope(cidr, self.allowed, confirmed=True)

    def test_rejects_large_or_noncanonical_scope(self) -> None:
        for cidr in ("10.0.0.0/16", "192.168.10.1/24"):
            with self.subTest(cidr=cidr), self.assertRaises(ScopeError):
                authorize_scope(cidr, self.allowed, confirmed=True)

    def test_load_allowlist_requires_private_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "netwatch.json"
            config.write_text(json.dumps({"authorized_cidrs": ["192.168.10.0/24"]}))
            self.assertEqual(str(load_allowlist(config)[0]), "192.168.10.0/24")
            config.write_text(json.dumps({"authorized_cidrs": ["203.0.113.0/24"]}))
            with self.assertRaises(ScopeError):
                load_allowlist(config)

    def test_missing_config_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ConfigError):
                load_allowlist(Path(directory) / "missing.json")

    def test_report_write_is_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reports" / "latest.json"
            save_report({"network": "192.168.10.0/24"}, path)
            self.assertEqual(json.loads(path.read_text()), {"network": "192.168.10.0/24"})

    def test_csv_report_includes_open_port_details(self) -> None:
        report = {
            "network": "192.168.10.0/24",
            "created_at": "2026-01-01T00:00:00+00:00",
            "ports_checked": [{"port": 443, "service": "HTTPS"}],
            "hosts": [{
                "address": "192.168.10.2",
                "status": "responded",
                "open_ports": [{"port": 443, "service": "HTTPS"}],
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reports" / "latest.csv"
            save_csv_report(report, path)
            with path.open(encoding="utf-8", newline="") as file:
                row = next(csv.DictReader(file))
            self.assertEqual(row["address"], "192.168.10.2")
            self.assertEqual(row["checked_ports"], "443/HTTPS")
            self.assertEqual(row["open_ports"], "443/HTTPS")

    def test_scan_uses_only_hosts_in_the_confirmed_subnet(self) -> None:
        progress = []

        def fake_probe(address, limiter):
            return {
                "address": str(address),
                "status": "responded",
                "open_ports": [{"port": 443, "service": "HTTPS"}],
            }

        with patch("netwatch.core._probe_host", side_effect=fake_probe):
            report = scan_authorized_network(
                "192.168.10.0/30",
                self.allowed,
                confirmed=True,
                progress=lambda completed, total: progress.append((completed, total)),
            )
        self.assertEqual(report["addresses_checked"], 2)
        self.assertEqual(report["responsive_hosts"], 2)
        self.assertEqual([host["address"] for host in report["hosts"]], ["192.168.10.1", "192.168.10.2"])
        self.assertEqual(sorted(progress), [(1, 2), (2, 2)])


if __name__ == "__main__":
    unittest.main()
