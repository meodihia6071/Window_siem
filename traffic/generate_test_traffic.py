"""Create offline-only Suricata test PCAPs; this script never sends packets."""

from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Iterable

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap


SRC_IP = "198.51.100.10"  # RFC 5737 TEST-NET-2, used only in offline PCAPs.
DST_IP = "198.51.100.20"
SRC_MAC = "02:00:00:00:00:10"
DST_MAC = "02:00:00:00:00:20"


def _tcp_packet(
    src_port: int,
    dst_port: int,
    flags: str,
    seq: int,
    ack: int = 0,
    payload: bytes = b"",
):
    packet = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP)
        / TCP(sport=src_port, dport=dst_port, flags=flags, seq=seq, ack=ack)
    )
    if payload:
        packet = packet / Raw(load=payload)
    return packet


def _tcp_handshake(src_port: int, dst_port: int, request: bytes, start: float):
    client_seq = 100_000 + src_port
    server_seq = 200_000 + dst_port
    packets = [
        _tcp_packet(src_port, dst_port, "S", client_seq),
        Ether(src=DST_MAC, dst=SRC_MAC)
        / IP(src=DST_IP, dst=SRC_IP)
        / TCP(sport=dst_port, dport=src_port, flags="SA", seq=server_seq, ack=client_seq + 1),
        _tcp_packet(src_port, dst_port, "A", client_seq + 1, server_seq + 1),
        _tcp_packet(src_port, dst_port, "PA", client_seq + 1, server_seq + 1, request),
        Ether(src=DST_MAC, dst=SRC_MAC)
        / IP(src=DST_IP, dst=SRC_IP)
        / TCP(
            sport=dst_port,
            dport=src_port,
            flags="A",
            seq=server_seq + 1,
            ack=client_seq + 1 + len(request),
        ),
    ]
    for index, packet in enumerate(packets):
        packet.time = start + index * 0.01
    return packets


def _syn_burst(start: float, count: int = 20) -> list:
    packets = []
    for index in range(count):
        packet = _tcp_packet(30_000 + index, 1_000 + index, "S", 300_000 + index)
        packet.time = start + index * 0.01
        packets.append(packet)
    return packets


def _repeated_syn(dst_port: int, start: float, count: int = 5) -> list:
    packets = []
    for index in range(count):
        packet = _tcp_packet(40_000 + index, dst_port, "S", 400_000 + index)
        packet.time = start + index * 0.1
        packets.append(packet)
    return packets


def _http_request(
    path: str,
    start: float,
    source_port: int,
    user_agent: str = "LabClient/1.0",
    method: str = "GET",
    body: str = "",
):
    body_bytes = body.encode("ascii")
    headers = [
        f"{method} {path} HTTP/1.1",
        "Host: demo.invalid",
        f"User-Agent: {user_agent}",
        "Connection: close",
    ]
    if method == "POST":
        headers.append("Content-Type: application/x-www-form-urlencoded")
        headers.append(f"Content-Length: {len(body_bytes)}")
    request = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body_bytes
    return _tcp_handshake(source_port, 8080, request, start)


def _dns_query(qname: str, start: float, source_port: int = 53_000):
    packet = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=SRC_IP, dst=DST_IP)
        / UDP(sport=source_port, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname, qtype="A"))
    )
    packet.time = start
    return [packet]


def generate_packets(scenario: str) -> list:
    """Return packets for one scenario or an aggregate positive/negative PCAP."""
    start = time.time()
    if scenario in {"positive", "syn_burst"}:
        packets = _syn_burst(start, 20)
        if scenario == "syn_burst":
            return packets
        packets += _repeated_syn(22, start + 1, 5)
        packets += _repeated_syn(3389, start + 2, 5)
        packets += _http_request("/../../demo.txt", start + 3, 50_001)
        packets += _http_request("/index.html", start + 4, 50_002, "sqlmap-lab-test")
        packets += _dns_query("0123456789abcdef0123456789abcdef.test.invalid", start + 5)
        packets += _http_request("/.env", start + 6, 50_003)
        packets += _http_request(
            "/login",
            start + 7,
            50_004,
            method="POST",
            body="username=lab&password=not-a-real-secret",
        )
        return sorted(packets, key=lambda packet: float(packet.time))

    if scenario == "negative":
        packets = _tcp_packet(45_000, 8081, "S", 500_000)
        packets.time = start
        result = [packets]
        result += _repeated_syn(22, start + 1, 1)
        result += _repeated_syn(3389, start + 2, 1)
        result += _http_request("/index.html", start + 3, 50_101, "Mozilla/5.0")
        result += _dns_query("www.example.com", start + 4, 53_001)
        result += _http_request(
            "/contact",
            start + 5,
            50_102,
            method="POST",
            body="username=lab&message=hello",
        )
        return sorted(result, key=lambda packet: float(packet.time))

    if scenario == "ssh_attempts":
        return _repeated_syn(22, start, 5)
    if scenario == "rdp_attempts":
        return _repeated_syn(3389, start, 5)
    if scenario == "http_traversal":
        return _http_request("/../../demo.txt", start, 50_201)
    if scenario == "suspicious_user_agent":
        return _http_request("/index.html", start, 50_202, "sqlmap-lab-test")
    if scenario == "dns_hex_label":
        return _dns_query("0123456789abcdef0123456789abcdef.test.invalid", start)
    if scenario == "env_path":
        return _http_request("/.env", start, 50_203)
    if scenario == "cleartext_password":
        return _http_request(
            "/login",
            start,
            50_204,
            method="POST",
            body="username=lab&password=not-a-real-secret",
        )
    raise ValueError(f"Unknown scenario: {scenario}")


def parse_args() -> argparse.Namespace:
    scenarios = (
        "positive",
        "negative",
        "syn_burst",
        "ssh_attempts",
        "rdp_attempts",
        "http_traversal",
        "suspicious_user_agent",
        "dns_hex_label",
        "env_path",
        "cleartext_password",
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=scenarios, default="positive")
    parser.add_argument("--output", type=Path, help="PCAP output path")
    parser.add_argument("--force", action="store_true", help="replace an existing PCAP")
    args = parser.parse_args()
    if args.output is None:
        args.output = Path(__file__).resolve().parent / "pcaps" / f"{args.scenario}.pcap"
    return args


def main() -> None:
    args = parse_args()
    if args.output.exists() and not args.force:
        raise SystemExit(f"Refusing to overwrite {args.output}; choose another --output or pass --force.")
    packets = generate_packets(args.scenario)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(args.output), packets)
    print(f"Wrote {len(packets)} packets to offline PCAP: {args.output}")
    print(f"Scenario: {args.scenario}. No packets were sent to a network interface.")


if __name__ == "__main__":
    main()
