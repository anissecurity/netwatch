import ipaddress
import unittest
from unittest.mock import patch

from netwatch.cli import _choose_network, _confirm_scan
from netwatch.core import ScopeError


class InteractiveScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.allowlist = [
            ipaddress.ip_network("192.168.10.0/24"),
            ipaddress.ip_network("10.20.30.0/24"),
        ]

    def test_selects_configured_network_by_number(self) -> None:
        with patch("netwatch.cli.sys.stdin") as stdin, patch(
            "builtins.input", return_value="2"
        ):
            stdin.isatty.return_value = True
            self.assertEqual(_choose_network(self.allowlist), "10.20.30.0/24")

    def test_rejects_noninteractive_network_selection(self) -> None:
        with patch("netwatch.cli.sys.stdin") as stdin:
            stdin.isatty.return_value = False
            with self.assertRaisesRegex(ScopeError, "--network"):
                _choose_network(self.allowlist)

    def test_confirmation_accepts_case_and_surrounding_whitespace(self) -> None:
        with patch("netwatch.cli.sys.stdin") as stdin, patch(
            "builtins.input", return_value=" scan "
        ):
            stdin.isatty.return_value = True
            self.assertTrue(_confirm_scan("192.168.10.0/24"))

    def test_confirmation_still_rejects_non_confirmation(self) -> None:
        with patch("netwatch.cli.sys.stdin") as stdin, patch(
            "builtins.input", return_value="yes"
        ):
            stdin.isatty.return_value = True
            with self.assertRaisesRegex(ScopeError, "enter SCAN"):
                _confirm_scan("192.168.10.0/24")


if __name__ == "__main__":
    unittest.main()
