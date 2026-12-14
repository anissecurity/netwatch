from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .core import ConfigError, ScopeError, load_allowlist, save_report, scan_authorized_network
from .pcap import PcapError, analyze_pcap


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netwatch",
        description="A cautious inventory tool for explicitly allow-listed private networks.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", type=Path, default=Path("netwatch.json"))
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="create an empty local allowlist configuration")

    scan = commands.add_parser("scan", help="check common TCP ports on an authorized private subnet")
    scan.add_argument("--network", required=True, help="an allow-listed private IPv4 CIDR, e.g. 192.168.1.0/24")
    scan.add_argument("--confirm-authorized", action="store_true", help="confirm you own or administer this network")
    scan.add_argument("--output", type=Path, default=Path("reports/latest.json"))

    tui = commands.add_parser("tui", help="run the terminal interface")
    tui.add_argument("--network", required=True)
    tui.add_argument("--confirm-authorized", action="store_true")

    web = commands.add_parser("serve", help="run the local-only web dashboard")
    web.add_argument("--port", type=int, default=8765)

    pcap = commands.add_parser("pcap", help="analyze offline classic Ethernet PCAP metadata")
    pcap.add_argument("file", type=Path)
    return parser


def _init_config(config_path: Path) -> None:
    if config_path.exists():
        raise ConfigError(f"{config_path} already exists; it was not overwritten.")
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(
        json.dumps({"authorized_cidrs": []}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Created {config_path}. Add only a private CIDR you own or administer.")


def _scan(network: str, allowlist: list[ipaddress.IPv4Network], confirmed: bool, output: Path) -> None:
    report = scan_authorized_network(network, allowlist, confirmed=confirmed)
    save_report(report, output)
    print(
        f"Scope {report['network']}: checked {report['addresses_checked']} addresses; "
        f"{report['responsive_hosts']} responded on the checked TCP ports "
        f"({report['elapsed_seconds']}s)."
    )
    for host in report["hosts"]:
        if host["open_ports"]:
            ports = ", ".join(f"{item['port']}/{item['service']}" for item in host["open_ports"])
            print(f"  {host['address']}: {ports}")
    print(f"JSON report: {output}")


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            _init_config(args.config)
        elif args.command == "pcap":
            print(json.dumps(analyze_pcap(args.file), indent=2))
        elif args.command == "serve":
            if not 1024 <= args.port <= 65535:
                raise ValueError("Choose a local dashboard port between 1024 and 65535.")
            from .web import serve

            serve(args.config, args.port)
        elif args.command in ("scan", "tui"):
            allowlist = load_allowlist(args.config)
            if args.command == "scan":
                _scan(args.network, allowlist, args.confirm_authorized, args.output)
            else:
                from .tui import run_tui

                report = run_tui(args.network, allowlist, confirmed=args.confirm_authorized)
                report_path = Path("reports/latest.json")
                save_report(report, report_path)
                print(f"JSON report: {report_path}")
        return 0
    except (ConfigError, ScopeError, PcapError, OSError, ValueError) as exc:
        print(f"netwatch: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
