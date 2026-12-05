#!/usr/bin/env python3
"""Generate clearly-labelled TEST PCAP fixtures for detector validation.

These files contain synthetic packets built with Scapy. They exist so
the five detectors can be validated repeatably (positive and negative
cases) and so the offline PCAP analysis path can be exercised. They
are test data: importing them labels every packet and alert as PCAP
data in the UI, never as live traffic.

Usage: python scripts/generate_test_pcap.py [output-dir]
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

from scapy.utils import wrpcap  # noqa: E402

from conftest import BASE_TS, arp_packet, dns_query, syn, tcp_data  # noqa: E402

ATTACKER = "192.168.1.50"
VICTIM = "192.168.1.10"
GATEWAY = "192.168.1.1"


def normal_traffic():
    packets = []
    ts = BASE_TS
    for i, name in enumerate(["www.google.com", "mail.example.com",
                              "api.github.com", "en.wikipedia.org",
                              "cdn.example.net"]):
        packets.append(dns_query(name, ts=ts + i, sport=53100 + i))
    for i in range(6):
        packets.append(syn(dst="93.184.216.34", dport=443,
                           sport=44000 + i, seq=5000 + i, ts=ts + 10 + i))
        packets.append(tcp_data(
            "93.184.216.34", ATTACKER, 443, 44000 + i,
            b"x" * 1200, ts=ts + 10.5 + i))
    packets.append(tcp_data(
        ATTACKER, "93.184.216.34", 44100, 80,
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        b"User-Agent: Mozilla/5.0\r\n\r\n", ts=ts + 20))
    packets.append(arp_packet(1, ATTACKER, "aa:bb:cc:00:00:50", GATEWAY,
                              ts=ts + 21))
    packets.append(arp_packet(2, GATEWAY, "aa:bb:cc:00:00:01", ATTACKER,
                              ts=ts + 21.1))
    return packets


def attack_traffic():
    packets = []
    ts = BASE_TS + 3600
    # Baseline gateway mapping, then a conflicting claimant (ARP spoof).
    packets.append(arp_packet(2, GATEWAY, "aa:bb:cc:00:00:01", ATTACKER,
                              ts=ts))
    packets.append(arp_packet(2, GATEWAY, "de:ad:be:ef:00:99", ATTACKER,
                              ts=ts + 2))
    # Vertical port scan.
    for i, port in enumerate(range(1, 25)):
        packets.append(syn(dst=VICTIM, dport=port, sport=40000 + port,
                           seq=1000 + port, ts=ts + 10 + i * 0.2))
    # DNS tunnelling pattern: long high-entropy TXT queries.
    for i in range(25):
        label = f"aGVsbG9Xb3JsZA{i:04d}encodeddata"
        packets.append(dns_query(f"{label}.tunnel.example.net", qtype=16,
                                 ts=ts + 30 + i * 0.2, sport=53200 + i))
    # Suspicious outbound transfer (payload volume, little return).
    for i in range(4000):  # 4000 x 1400 B payload = 5.6 MB, over the 5 MB default
        packets.append(tcp_data(ATTACKER, "203.0.113.9", 45000, 443,
                                b"y" * 1400, ts=ts + 60 + i * 0.01))
    # Repeated SSH connection attempts (brute-force pattern).
    for i in range(12):
        packets.append(syn(dst=VICTIM, dport=22, sport=46000 + i,
                           seq=7000 + i, ts=ts + 120 + i))
    packets.sort(key=lambda p: float(p.time))
    return packets


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        Path(__file__).resolve().parent.parent / "evidence" / "capture-results"
    out_dir.mkdir(parents=True, exist_ok=True)
    normal = normal_traffic()
    attacks = attack_traffic()
    # Shift fixture timestamps to end near generation time so imported
    # data falls inside the dashboard's recent time ranges.
    shift = time.time() - 600 - max(float(p.time) for p in attacks)
    for packet in normal + attacks:
        packet.time = float(packet.time) + shift
    wrpcap(str(out_dir / "test-fixture-normal.pcap"), normal)
    wrpcap(str(out_dir / "test-fixture-attacks.pcap"), attacks)
    print(f"test-fixture-normal.pcap: {len(normal)} packets")
    print(f"test-fixture-attacks.pcap: {len(attacks)} packets")
    print("These are synthetic test fixtures, not live captures.")


if __name__ == "__main__":
    main()
