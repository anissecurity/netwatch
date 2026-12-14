from __future__ import annotations

import curses
import ipaddress
from typing import Any

from .core import scan_authorized_network


def run_tui(
    requested_cidr: str,
    allowlist: list[ipaddress.IPv4Network],
    *,
    confirmed: bool,
) -> dict[str, Any]:
    return curses.wrapper(_draw, requested_cidr, allowlist, confirmed)


def _draw(
    screen: Any,
    requested_cidr: str,
    allowlist: list[ipaddress.IPv4Network],
    confirmed: bool,
) -> dict[str, Any]:
    curses.curs_set(0)
    screen.erase()
    screen.addstr(0, 0, "ANISSECURITY / NETWATCH", curses.A_BOLD)
    screen.addstr(2, 0, f"Authorized private scope: {requested_cidr}")
    screen.addstr(4, 0, "Checking only six common TCP ports. No banners, payloads, or public targets.")
    screen.addstr(6, 0, "Scanning the allow-listed subnet; this may take a little while...")
    screen.refresh()
    report = scan_authorized_network(requested_cidr, allowlist, confirmed=confirmed)

    screen.erase()
    screen.addstr(0, 0, "NETWATCH / PRIVATE NETWORK INVENTORY", curses.A_BOLD)
    screen.addstr(2, 0, f"Scope: {report['network']}    Hosts checked: {report['addresses_checked']}")
    screen.addstr(3, 0, f"Hosts with a checked port open: {report['responsive_hosts']}    Time: {report['elapsed_seconds']}s")
    row = 5
    for host in report["hosts"]:
        if not host["open_ports"]:
            continue
        ports = ", ".join(f"{item['port']} {item['service']}" for item in host["open_ports"])
        if row >= curses.LINES - 3:
            screen.addstr(row, 0, "...more results are in reports/latest.json")
            break
        screen.addnstr(row, 0, f"{host['address']:<16} {ports}", max(1, curses.COLS - 1))
        row += 1
    if row == 5:
        screen.addstr(row, 0, "No hosts responded on the selected common TCP ports.")
    screen.addstr(curses.LINES - 2, 0, "Press any key to save the JSON report and exit.")
    screen.refresh()
    screen.getch()
    return report
