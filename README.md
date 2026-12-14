# NetWatch

**AnisSecurity NetWatch** is a defensive inventory tool for a private home or lab network. It provides a command-line interface, a terminal UI, a loopback-only web dashboard, and offline PCAP metadata summaries.

![AnisSecurity NetWatch: a server-room photo with a private network overlay and CLI, TUI, local web, and offline PCAP labels](assets/netwatch-hero.jpg)

Server-room photo: [Unsplash](https://images.unsplash.com/photo-1558494949-ef010cbdcc31); original NetWatch overlay by AnisSecurity. See [`assets/IMAGE-CREDITS.md`](assets/IMAGE-CREDITS.md).

> **Scope by design:** NetWatch only accepts an explicitly configured RFC1918 IPv4 subnet of at most 256 addresses. It checks six fixed TCP ports at a limited rate. It does not scan public IPs, run UDP probes, grab banners, exploit services, hide activity, or capture live traffic.

## Features

- **CLI:** choose an allow-listed network interactively, see scan progress, and save JSON and CSV reports.
- **TUI:** view the same safe scan with a live progress bar and keyboard-driven results screen.
- **Local web dashboard:** review configured scope, start a scan from `127.0.0.1` only, and explore responding hosts in an interactive 3D view.
- **Offline PCAP metadata:** summarize Ethernet IPv4/IPv6 endpoints, protocols, ports, packet counts, and byte counts. Packet payloads are never decoded, displayed, or saved.
- **No runtime dependencies:** Python 3.11+ standard library only.

## How it works

1. **Set the boundary.** `netwatch init` creates a local `netwatch.json`. Add only the exact RFC1918 CIDR you own or administer; NetWatch rejects public ranges, unlisted subnets, and networks larger than 256 addresses.
2. **Choose and confirm.** If one network is configured, the CLI selects it; if there are several, it offers a numbered menu. It then asks you to type `SCAN` (case-insensitive). You can instead pass `--network` and `--confirm-authorized` for an explicit, non-interactive run. The web dashboard lists only configured CIDRs and requires consent in its checkbox.
3. **Run bounded checks.** All three interfaces call the same scanner. It makes rate-limited TCP connection attempts to six fixed common ports, with a short timeout. It does not inspect service banners, send exploit payloads, or scan beyond the chosen range.
4. **Review the report.** CLI and TUI scans save `reports/latest.json` and `reports/latest.csv`; the dashboard writes both reports and displays responding hosts in a pointer-rotatable 3D map. The map uses only the local scan report and shows at most 12 host labels; it is not a continuous live monitor. The server binds to `127.0.0.1`, not your LAN or the public internet.
5. **Analyze a capture separately.** `netwatch pcap` reads an offline classic Ethernet PCAP and reports header metadata only. It never captures live traffic or decodes packet contents.

The web graphic below is illustrative—not a live topology or scan result:

![Illustration of a router and private lab hosts](assets/network-map.svg)

## Install

```bash
git clone https://github.com/anissecurity/netwatch.git
cd netwatch
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
netwatch init
```

Edit `netwatch.json` and add only a private CIDR you own or administer. Example format:

```json
{
  "authorized_cidrs": ["192.168.10.0/24"]
}
```

Use the actual private subnet for your authorized lab; the example address may not match your network. NetWatch refuses public ranges, unlisted subnets, non-canonical CIDRs, and scopes larger than `/24`.

If your shell reports `netwatch: command not found`, activate the virtual environment from the repository directory and install the project there:

```bash
source .venv/bin/activate
python -m pip install -e .
```

You can also run the CLI from the repository directory with `python -m netwatch.cli scan`.

## Use the tools

### CLI

Check your installation and configuration without sending any network traffic:

```bash
netwatch doctor
```

Then start an interactive, allow-listed scan:

```bash
netwatch scan
```

With one configured scope, NetWatch shows the CIDR and prompts you to type `SCAN`. With multiple scopes, it first asks you to choose one. The confirmation accepts any capitalization. For automation, specify both options:

```bash
netwatch scan --network 192.168.10.0/24 --confirm-authorized
```

`--network` must be a network address such as `192.168.100.0/24`, not your device address `192.168.100.2/24`. The latter is a host address and is intentionally rejected as non-canonical. `127.0.0.1` is loopback and is not an allowed scan scope. A typical scan checks at most 256 addresses and may take a few minutes due to its fixed rate limit.

The fixed TCP checks are SSH (22), DNS over TCP (53), HTTP (80), HTTPS (443), SMB (445), and RDP (3389). The connection timeout and probe rate are intentionally conservative and not user-configurable. Reports are written to `reports/latest.json` and `reports/latest.csv`.

### TUI

```bash
netwatch tui
```

Use it in a real terminal. It follows the same scope selection and confirmation flow as the CLI, shows scan progress and responsive hosts, and saves JSON and CSV reports under `reports/`.

### Web dashboard

```bash
netwatch serve
```

Open <http://127.0.0.1:8765/>. The dashboard binds to loopback only, lists only configured scopes, and requires an authorization checkbox before scanning. Stop it with `Ctrl+C`. Do not expose this service through a reverse proxy or bind it to a LAN/public interface.

### Offline PCAP metadata

```bash
netwatch pcap /path/to/your-own-capture.pcap
```

NetWatch accepts classic Ethernet PCAP files up to 100 MiB. It reports endpoint and flow metadata; it does not support live capture, PCAPNG, application payload decoding, credential extraction, or content reconstruction.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests use synthetic offline inputs and do not scan a network.

## Safety and privacy

Only run scans on private systems and networks you own or have explicit permission to administer. A `/24` cap, exact local allowlist, explicit typed or checkbox confirmation, fixed common-port list, short connect timeout, and shared rate limiter constrain active checks. NetWatch does not provide an all-port scanner, service-version detection, or unrestricted Nmap replacement. No target is scanned automatically on install or dashboard startup.

PCAP analysis is local and offline. Only header-derived metadata is retained in the report. Capture files are ignored by Git via `.gitignore`; do not commit private captures or reports.

## License

MIT. Copyright © 2026 AnisSecurity.
