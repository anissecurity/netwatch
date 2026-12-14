from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .core import (
    ConfigError,
    ScopeError,
    load_allowlist,
    save_csv_report,
    save_report,
    scan_authorized_network,
)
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
    commands.add_parser("doctor", help="validate local configuration without scanning")

    scan = commands.add_parser("scan", help="check common TCP ports on an authorized private subnet")
    scan.add_argument("--network", help="an allow-listed private IPv4 CIDR; omit to choose from your allowlist")
    scan.add_argument("--confirm-authorized", action="store_true", help="confirm you own or administer this network")
    scan.add_argument("--output", type=Path, default=Path("reports/latest.json"))

    tui = commands.add_parser("tui", help="run the terminal interface")
    tui.add_argument("--network", help="an allow-listed private IPv4 CIDR; omit to choose from your allowlist")
    tui.add_argument("--confirm-authorized", action="store_true")

    web = commands.add_parser("serve", help="run the local-only web dashboard")
    web.add_argument("--port", type=int, default=8765)

    pcap = commands.add_parser("pcap", help="analyze offline classic Ethernet PCAP metadata")
    pcap.add_argument("file", type=Path)
    return parser


def _choose_network(allowlist: list[ipaddress.IPv4Network]) -> str:
    if not allowlist:
        raise ConfigError("Your allowlist is empty. Add an authorized private CIDR to netwatch.json.")
    if len(allowlist) == 1:
        selected = str(allowlist[0])
        print(f"Configured private scope: {selected}")
        return selected
    if not sys.stdin.isatty():
        raise ScopeError("Choose a scope with --network when running non-interactively.")
    print("Configured private scopes:")
    for index, network in enumerate(allowlist, start=1):
        print(f"  {index}. {network}")
    try:
        choice = int(input("Select a scope number: "))
    except (EOFError, ValueError) as exc:
        raise ScopeError("Enter a valid scope number.") from exc
    if not 1 <= choice <= len(allowlist):
        raise ScopeError("That scope number is not in the allowlist.")
    return str(allowlist[choice - 1])


def _confirm_scan(network: str) -> bool:
    if not sys.stdin.isatty():
        raise ScopeError(
            "Confirm authorization with --confirm-authorized when running non-interactively."
        )
    print(f"NetWatch will check six fixed TCP ports in {network} at a limited rate.")
    print("Only continue if you own or administer this private network.")
    try:
        answer = input("Type SCAN to continue: ")
    except EOFError as exc:
        raise ScopeError("Scan confirmation was not received.") from exc
    if answer.strip().upper() != "SCAN":
        raise ScopeError("Scan cancelled; enter SCAN to confirm authorization.")
    return True


def _doctor(config_path: Path) -> None:
    allowlist = load_allowlist(config_path)
    print(f"NetWatch {__version__}")
    print(f"Configuration: {config_path.resolve()}")
    print("Configuration syntax and private-scope checks passed.")
    if allowlist:
        print("Authorized scopes: " + ", ".join(str(network) for network in allowlist))
    else:
        print("No authorized scopes configured; add a private CIDR you own or administer.")
    print("No network traffic was sent.")


def _init_config(config_path: Path) -> None:
    if config_path.exists():
        raise ConfigError(f"{config_path} already exists; it was not overwritten.")
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(
        json.dumps({"authorized_cidrs": []}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Created {config_path}. Add only a private CIDR you own or administer.")


def _scan(network: str, allowlist: list[ipaddress.IPv4Network], output: Path) -> None:
    def show_progress(completed: int, total: int) -> None:
        if not sys.stderr.isatty():
            return
        percent = completed * 100 // total
        sys.stderr.write(f"\rNetWatch  {percent:3d}%  checked {completed}/{total} private addresses")
        sys.stderr.flush()

    report = scan_authorized_network(
        network,
        allowlist,
        confirmed=True,
        progress=show_progress,
    )
    if sys.stderr.isatty():
        sys.stderr.write("\n")
    save_report(report, output)
    csv_output = output.with_suffix(".csv")
    save_csv_report(report, csv_output)
    print(
        f"Scope {report['network']}: checked {report['addresses_checked']} addresses; "
        f"{report['responsive_hosts']} responded on the checked TCP ports "
        f"({report['elapsed_seconds']}s)."
    )
    for host in report["hosts"]:
        if host["open_ports"]:
            ports = ", ".join(f"{item['port']}/{item['service']}" for item in host["open_ports"])
            print(f"  {host['address']}: {ports}")
    print(f"Reports: {output} and {csv_output}")


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            _init_config(args.config)
        elif args.command == "doctor":
            _doctor(args.config)
        elif args.command == "pcap":
            print(json.dumps(analyze_pcap(args.file), indent=2))
        elif args.command == "serve":
            if not 1024 <= args.port <= 65535:
                raise ValueError("Choose a local dashboard port between 1024 and 65535.")
            from .web import serve

            serve(args.config, args.port)
        elif args.command in ("scan", "tui"):
            allowlist = load_allowlist(args.config)
            network = args.network or _choose_network(allowlist)
            if not args.confirm_authorized:
                _confirm_scan(network)
            if args.command == "scan":
                _scan(network, allowlist, args.output)
            else:
                from .tui import run_tui

                report = run_tui(network, allowlist, confirmed=True)
                report_path = Path("reports/latest.json")
                save_report(report, report_path)
                csv_path = report_path.with_suffix(".csv")
                save_csv_report(report, csv_path)
                print(f"Reports: {report_path} and {csv_path}")
        return 0
    except (ConfigError, ScopeError, PcapError, OSError, ValueError) as exc:
        print(f"netwatch: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
