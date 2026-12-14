from __future__ import annotations

from collections import Counter
from pathlib import Path
import socket
import struct
from typing import Any, BinaryIO


MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_CAPTURED_FRAME_BYTES = 262_144
PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}


class PcapError(ValueError):
    """Raised for unsupported or malformed PCAP files."""


def _packet_metadata(frame: bytes) -> tuple[str, str, str, int | None, int | None] | None:
    if len(frame) < 14:
        return None

    ether_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    vlan_depth = 0
    while ether_type in (0x8100, 0x88A8) and vlan_depth < 2:
        if len(frame) < offset + 4:
            return None
        ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
        vlan_depth += 1

    if ether_type == 0x0800:
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
            return None
        header_length = (frame[offset] & 0x0F) * 4
        if header_length < 20 or len(frame) < offset + header_length:
            return None
        protocol_number = frame[offset + 9]
        source = socket.inet_ntop(socket.AF_INET, frame[offset + 12:offset + 16])
        destination = socket.inet_ntop(socket.AF_INET, frame[offset + 16:offset + 20])
        fragment = struct.unpack_from("!H", frame, offset + 6)[0] & 0x1FFF
        transport_offset = offset + header_length
    elif ether_type == 0x86DD:
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            return None
        protocol_number = frame[offset + 6]
        source = socket.inet_ntop(socket.AF_INET6, frame[offset + 8:offset + 24])
        destination = socket.inet_ntop(socket.AF_INET6, frame[offset + 24:offset + 40])
        fragment = 0
        transport_offset = offset + 40
    else:
        return None

    protocol = PROTOCOL_NAMES.get(protocol_number, f"IP-{protocol_number}")
    source_port: int | None = None
    destination_port: int | None = None
    if protocol_number in (6, 17) and fragment == 0 and len(frame) >= transport_offset + 4:
        source_port, destination_port = struct.unpack_from("!HH", frame, transport_offset)
    return source, destination, protocol, source_port, destination_port


def _read_global_header(file: BinaryIO) -> tuple[str, int]:
    header = file.read(24)
    if len(header) != 24 or header[:4] not in PCAP_MAGICS:
        raise PcapError("Unsupported capture. Provide a classic PCAP file (Ethernet link type).")
    endian = PCAP_MAGICS[header[:4]]
    _, _, _, _, _, link_type = struct.unpack(endian + "HHIIII", header[4:])
    if link_type != 1:
        raise PcapError("Only Ethernet PCAP captures are supported.")
    return endian, link_type


def analyze_pcap(path: Path) -> dict[str, Any]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise PcapError("Capture exceeds the 100 MiB analysis limit.")
        with path.open("rb") as file:
            endian, _ = _read_global_header(file)
            protocols: Counter[str] = Counter()
            endpoints: Counter[str] = Counter()
            endpoint_bytes: Counter[str] = Counter()
            flows: Counter[tuple[str, str, str, int | None, int | None]] = Counter()
            flow_bytes: Counter[tuple[str, str, str, int | None, int | None]] = Counter()
            packet_count = 0
            ignored_count = 0

            while record_header := file.read(16):
                if len(record_header) != 16:
                    raise PcapError("Capture ends in a truncated packet header.")
                _, _, captured_length, original_length = struct.unpack(endian + "IIII", record_header)
                if captured_length > MAX_CAPTURED_FRAME_BYTES or captured_length > original_length:
                    raise PcapError("Capture contains an invalid or oversized frame.")
                frame = file.read(captured_length)
                if len(frame) != captured_length:
                    raise PcapError("Capture ends in a truncated packet.")
                metadata = _packet_metadata(frame)
                if metadata is None:
                    ignored_count += 1
                    continue
                source, destination, protocol, source_port, destination_port = metadata
                packet_count += 1
                protocols[protocol] += 1
                endpoints[source] += 1
                endpoints[destination] += 1
                endpoint_bytes[source] += original_length
                endpoint_bytes[destination] += original_length
                flow = (source, destination, protocol, source_port, destination_port)
                flows[flow] += 1
                flow_bytes[flow] += original_length
    except OSError as exc:
        raise PcapError(f"Could not read capture {path}: {exc}") from exc

    top_flows = sorted(
        flows,
        key=lambda flow: (
            -flows[flow],
            flow[0],
            flow[1],
            flow[2],
            flow[3] if flow[3] is not None else -1,
            flow[4] if flow[4] is not None else -1,
        ),
    )[:20]
    return {
        "file": path.name,
        "packets_analyzed": packet_count,
        "frames_ignored": ignored_count,
        "protocols": dict(sorted(protocols.items())),
        "top_endpoints": [
            {"address": address, "packets": count, "bytes": endpoint_bytes[address]}
            for address, count in endpoints.most_common(20)
        ],
        "top_flows": [
            {
                "source": flow[0],
                "destination": flow[1],
                "protocol": flow[2],
                "source_port": flow[3],
                "destination_port": flow[4],
                "packets": flows[flow],
                "bytes": flow_bytes[flow],
            }
            for flow in top_flows
        ],
        "privacy_notice": "Metadata only; packet payloads are not decoded, displayed, or saved.",
    }
