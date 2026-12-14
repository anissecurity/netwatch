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
    screen.addstr(0, 0, "NETWATCH  /  ANISSECURITY", curses.A_BOLD)
    screen.addstr(1, 0, "PRIVATE INVENTORY / FIXED COMMON TCP CHECKS / LOOPBACK WEB")
    screen.addstr(3, 0, f"AUTHORIZED SCOPE   {requested_cidr}")
    screen.addstr(5, 0, "Progress")
    screen.addstr(6, 0, "Preparing a rate-limited scan. Press Ctrl+C to cancel.")
    screen.refresh()

    def show_progress(completed: int, total: int) -> None:
        width = max(1, min(32, curses.COLS - 22))
        filled = completed * width // total
        bar = "[" + "#" * filled + "-" * (width - filled) + "]"
        line = f"{bar} {completed:>3}/{total:<3} addresses"
        screen.addnstr(7, 0, line, max(1, curses.COLS - 1))
        screen.refresh()

    report = scan_authorized_network(
        requested_cidr,
        allowlist,
        confirmed=confirmed,
        progress=show_progress,
    )

    screen.erase()
    screen.addstr(0, 0, "NETWATCH  /  INVENTORY REPORT", curses.A_BOLD)
    screen.addstr(2, 0, f"SCOPE  {report['network']}    CHECKED  {report['addresses_checked']}")
    screen.addstr(3, 0, f"RESPONDED  {report['responsive_hosts']}    TIME  {report['elapsed_seconds']}s")
    screen.addstr(4, 0, "JSON + CSV reports are saved under reports/.")
    screen.addstr(6, 0, "ADDRESS          OPEN COMMON TCP PORTS")
    row = 7
    for host in report["hosts"]:
        if not host["open_ports"]:
            continue
        ports = ", ".join(f"{item['port']} {item['service']}" for item in host["open_ports"])
        if row >= curses.LINES - 3:
            screen.addnstr(row, 0, "...more results are in reports/latest.json", max(1, curses.COLS - 1))
            break
        screen.addnstr(row, 0, f"{host['address']:<16} {ports}", max(1, curses.COLS - 1))
        row += 1
    if row == 7:
        screen.addstr(row, 0, "No hosts responded on the selected common TCP ports.")
    screen.addnstr(curses.LINES - 2, 0, "Press any key to return.", max(1, curses.COLS - 1))
    screen.refresh()
    screen.getch()
    return report
