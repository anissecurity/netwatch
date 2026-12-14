from pathlib import Path
import socket
import struct
import tempfile
import unittest

from netwatch.pcap import PcapError, analyze_pcap


def _sample_ethernet_tcp_frame() -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    source = socket.inet_aton("192.168.10.5")
    destination = socket.inet_aton("192.168.10.1")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        0,
        64,
        6,
        0,
        source,
        destination,
    )
    tcp = struct.pack("!HHIIHHHH", 51514, 443, 0, 0, 0x5002, 8192, 0, 0)
    return ethernet + ipv4 + tcp


def _sample_ipv4_fragment() -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    source = socket.inet_aton("192.168.10.5")
    destination = socket.inet_aton("192.168.10.1")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        28,
        2,
        1,
        64,
        6,
        0,
        source,
        destination,
    )
    return ethernet + ipv4 + bytes(8)


class PcapTests(unittest.TestCase):
    def create_capture(self, directory: str, frames: list[bytes] | None = None) -> Path:
        frames = frames or [_sample_ethernet_tcp_frame()]
        path = Path(directory) / "sample.pcap"
        with path.open("wb") as file:
            file.write(b"\xd4\xc3\xb2\xa1")
            file.write(struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
            for index, frame in enumerate(frames, start=1):
                file.write(struct.pack("<IIII", index, 0, len(frame), len(frame)))
                file.write(frame)
        return path

    def test_reports_headers_without_payload_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = analyze_pcap(self.create_capture(directory))
        self.assertEqual(report["packets_analyzed"], 1)
        self.assertEqual(report["protocols"], {"TCP": 1})
        self.assertEqual(report["top_flows"][0]["destination_port"], 443)
        self.assertIn("payloads are not decoded", report["privacy_notice"])
        self.assertNotIn("payload", report)

    def test_fragment_metadata_sorts_without_transport_ports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.create_capture(directory, [_sample_ethernet_tcp_frame(), _sample_ipv4_fragment()])
            report = analyze_pcap(path)
        self.assertEqual(report["packets_analyzed"], 2)
        self.assertEqual(len(report["top_flows"]), 2)

    def test_rejects_non_pcap_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.pcap"
            path.write_bytes(b"not a pcap")
            with self.assertRaises(PcapError):
                analyze_pcap(path)


if __name__ == "__main__":
    unittest.main()
