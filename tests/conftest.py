"""Shared fixtures and packet builders.

Packets built here are controlled test fixtures. They are fed to the
parser/detectors directly or written to temporary PCAP files that are
imported through the offline path, labelled as PCAP data. They are
never presented as live traffic.
"""
import sys
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nta.context import AppContext          # noqa: E402
from nta.app import create_app              # noqa: E402
from nta.parsers import parse_packet        # noqa: E402

BASE_TS = 1_700_000_000.0


def syn(src="192.168.1.50", dst="192.168.1.10", dport=80, sport=40000,
        seq=1000, ts=BASE_TS, flags="S"):
    packet = (Ether(src="aa:bb:cc:00:00:50", dst="aa:bb:cc:00:00:10")
              / IP(src=src, dst=dst)
              / TCP(sport=sport, dport=dport, flags=flags, seq=seq))
    packet.time = ts
    return packet


def tcp_data(src, dst, sport, dport, payload, ts=BASE_TS, flags="PA"):
    packet = (Ether(src="aa:bb:cc:00:00:50", dst="aa:bb:cc:00:00:10")
              / IP(src=src, dst=dst)
              / TCP(sport=sport, dport=dport, flags=flags, seq=2000)
              / Raw(payload))
    packet.time = ts
    return packet


def dns_query(qname, src="192.168.1.50", dst="8.8.8.8", qtype=1,
              ts=BASE_TS, sport=53000):
    packet = (Ether(src="aa:bb:cc:00:00:50", dst="aa:bb:cc:00:00:01")
              / IP(src=src, dst=dst)
              / UDP(sport=sport, dport=53)
              / DNS(rd=1, qd=DNSQR(qname=qname, qtype=qtype)))
    packet.time = ts
    return packet


def dns_response(rcode=3, src="8.8.8.8", dst="192.168.1.50", ts=BASE_TS):
    packet = (Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:50")
              / IP(src=src, dst=dst)
              / UDP(sport=53, dport=53000)
              / DNS(qr=1, rcode=rcode, qd=DNSQR(qname="missing.example.com")))
    packet.time = ts
    return packet


def arp_packet(op, sender_ip, sender_mac, target_ip, ts=BASE_TS):
    packet = (Ether(src=sender_mac, dst="ff:ff:ff:ff:ff:ff")
              / ARP(op=op, psrc=sender_ip, hwsrc=sender_mac,
                    pdst=target_ip, hwdst="00:00:00:00:00:00"))
    packet.time = ts
    return packet


def record(packet, direction="internal", source="pcap"):
    parsed = parse_packet(packet, source=source)
    parsed["direction"] = direction
    return parsed


@pytest.fixture()
def context(tmp_path):
    ctx = AppContext(data_dir=tmp_path)
    yield ctx
    ctx.shutdown()


@pytest.fixture()
def client(context):
    app = create_app(context)
    app.config["TESTING"] = True
    test_client = app.test_client()
    # Establish a session + CSRF token like a browser would.
    test_client.get("/")
    with test_client.session_transaction() as session:
        token = session["csrf_token"]
    test_client.environ_base["HTTP_X_CSRF_TOKEN"] = token
    return test_client
