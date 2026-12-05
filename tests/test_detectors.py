import pytest

from conftest import (BASE_TS, arp_packet, dns_query, dns_response, record,
                      syn, tcp_data)
from nta.detectors.arp_spoof import ArpSpoofDetector
from nta.detectors.base import ConfigError
from nta.detectors.brute_force import BruteForceDetector
from nta.detectors.dns_tunnel import DnsTunnelDetector
from nta.detectors.exfiltration import ExfiltrationDetector
from nta.detectors.port_scan import PortScanDetector


def feed(detector, packets, direction="internal"):
    alerts = []
    for packet in packets:
        alerts.extend(detector.check(record(packet, direction=direction)))
    return alerts


# -- port scan ---------------------------------------------------------------
def test_port_scan_vertical_positive():
    detector = PortScanDetector()
    packets = [syn(dport=port, sport=40000 + port, seq=1000 + port,
                   ts=BASE_TS + i) for i, port in enumerate(range(1, 20))]
    alerts = feed(detector, packets)
    assert len(alerts) == 1
    assert alerts[0]["detector"] == "port_scan"
    assert alerts[0]["evidence"]["scan_type"] == "vertical"


def test_port_scan_normal_browsing_negative():
    detector = PortScanDetector()
    packets = [syn(dport=port, sport=40000 + i, seq=1000 + i,
                   ts=BASE_TS + i) for i, port in enumerate([80, 443, 53])]
    assert feed(detector, packets) == []


def test_port_scan_retransmissions_not_counted():
    detector = PortScanDetector()
    # Same attempt (same sport + seq) retransmitted 30 times.
    packets = [syn(dport=80, sport=40000, seq=777, ts=BASE_TS + i * 0.1)
               for i in range(30)]
    assert feed(detector, packets) == []


def test_port_scan_horizontal():
    detector = PortScanDetector()
    packets = [syn(dst=f"192.168.1.{host}", dport=445, sport=41000 + host,
                   seq=2000 + host, ts=BASE_TS + host)
               for host in range(10, 30)]
    alerts = feed(detector, packets)
    assert alerts and alerts[0]["evidence"]["scan_type"] == "horizontal"


def test_port_scan_window_expiry():
    detector = PortScanDetector()
    packets = [syn(dport=port, sport=40000 + port, seq=port,
                   ts=BASE_TS + port * 30) for port in range(1, 20)]
    assert feed(detector, packets) == []  # spread over >9 minutes


# -- ARP spoofing --------------------------------------------------------------
def test_arp_conflict_positive():
    detector = ArpSpoofDetector(gateway_ip="192.168.1.1")
    feed(detector, [arp_packet(2, "192.168.1.1", "aa:bb:cc:00:00:01",
                               "192.168.1.50", ts=BASE_TS)])
    alerts = feed(detector, [arp_packet(2, "192.168.1.1", "de:ad:be:ef:00:99",
                                        "192.168.1.50", ts=BASE_TS + 5)])
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "critical"  # gateway
    assert alerts[0]["evidence"]["previous_mac"] == "aa:bb:cc:00:00:01"


def test_arp_single_gratuitous_negative():
    detector = ArpSpoofDetector()
    alerts = feed(detector, [arp_packet(2, "192.168.1.20", "aa:bb:cc:00:00:20",
                                        "192.168.1.20", ts=BASE_TS)])
    assert alerts == []


def test_arp_repeated_gratuitous_positive():
    detector = ArpSpoofDetector()
    packets = [arp_packet(2, "192.168.1.20", "aa:bb:cc:00:00:20",
                          "192.168.1.20", ts=BASE_TS + i) for i in range(6)]
    alerts = feed(detector, packets)
    assert len(alerts) == 1
    assert "gratuitous" in alerts[0]["title"].lower()


def test_arp_trusted_mapping():
    detector = ArpSpoofDetector(
        trusted_mappings={"192.168.1.1": "aa:bb:cc:00:00:01"})
    alerts = feed(detector, [arp_packet(2, "192.168.1.1", "de:ad:be:ef:00:99",
                                        "192.168.1.50", ts=BASE_TS)])
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["trusted_mapping"] is True


# -- DNS tunnelling --------------------------------------------------------------
def test_dns_tunnel_positive_combined_indicators():
    detector = DnsTunnelDetector()
    packets = []
    for i in range(25):
        label = f"aGVsbG9Xb3JsZA{i:04d}encodeddata"
        packets.append(dns_query(f"{label}.tunnel.example.net",
                                 qtype=16, ts=BASE_TS + i,
                                 sport=53000 + i))
    alerts = feed(detector, packets)
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["score"] >= 4


def test_dns_normal_queries_negative():
    detector = DnsTunnelDetector()
    packets = [dns_query(name, ts=BASE_TS + i, sport=53100 + i)
               for i, name in enumerate(
                   ["www.google.com", "mail.example.com", "api.github.com",
                    "en.wikipedia.org"])]
    assert feed(detector, packets) == []


def test_dns_long_query_alone_negative():
    detector = DnsTunnelDetector()
    # One long but low-entropy CDN-style name must not alert alone.
    packet = dns_query("a-very-long-but-ordinary-cdn-hostname.example.com")
    assert feed(detector, [packet]) == []


def test_dns_nxdomain_tracking():
    detector = DnsTunnelDetector()
    feed(detector, [dns_response(ts=BASE_TS + i) for i in range(12)])
    assert len(detector._nxdomain["192.168.1.50"]) == 12


# -- exfiltration ------------------------------------------------------------------
def test_exfiltration_positive():
    detector = ExfiltrationDetector({"bytes_threshold": 100_000})
    payload = b"x" * 1400
    packets = [tcp_data("192.168.1.50", "203.0.113.9", 40000, 443, payload,
                        ts=BASE_TS + i * 0.1) for i in range(80)]
    alerts = feed(detector, packets, direction="outbound")
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["outbound_bytes"] >= 100_000


def test_exfiltration_download_heavy_negative():
    detector = ExfiltrationDetector({"bytes_threshold": 100_000})
    payload = b"x" * 1400
    inbound = [tcp_data("203.0.113.9", "192.168.1.50", 443, 40000, payload,
                        ts=BASE_TS + i * 0.1) for i in range(200)]
    assert feed(detector, inbound, direction="inbound") == []
    outbound = [tcp_data("192.168.1.50", "203.0.113.9", 40000, 443, payload,
                         ts=BASE_TS + 30 + i * 0.1) for i in range(80)]
    # Ratio is below the minimum because far more came back down.
    assert feed(detector, outbound, direction="outbound") == []


def test_exfiltration_internal_traffic_ignored():
    detector = ExfiltrationDetector({"bytes_threshold": 10_000})
    payload = b"x" * 1400
    packets = [tcp_data("192.168.1.50", "192.168.1.60", 40000, 445, payload,
                        ts=BASE_TS + i * 0.1) for i in range(50)]
    assert feed(detector, packets, direction="internal") == []


# -- brute force ---------------------------------------------------------------------
def test_brute_force_ssh_attempts_positive():
    detector = BruteForceDetector()
    packets = [syn(dst="192.168.1.10", dport=22, sport=42000 + i,
                   seq=3000 + i, ts=BASE_TS + i) for i in range(12)]
    alerts = feed(detector, packets)
    assert len(alerts) == 1
    assert "not" in alerts[0]["reason"]  # honest wording for encrypted SSH
    assert alerts[0]["evidence"]["service"] == "SSH"


def test_brute_force_few_connections_negative():
    detector = BruteForceDetector()
    packets = [syn(dst="192.168.1.10", dport=22, sport=42000 + i,
                   seq=3000 + i, ts=BASE_TS + i) for i in range(3)]
    assert feed(detector, packets) == []


def test_brute_force_http_401_positive():
    detector = BruteForceDetector()
    payload = b"HTTP/1.1 401 Unauthorized\r\n\r\n"
    packets = [tcp_data("192.168.1.10", "192.168.1.50", 80, 43000 + i,
                        payload, ts=BASE_TS + i) for i in range(11)]
    alerts = feed(detector, packets)
    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "192.168.1.50"  # the client, not server


# -- configuration ---------------------------------------------------------------------
def test_detector_config_validation():
    with pytest.raises(ConfigError):
        PortScanDetector({"distinct_ports": 1})       # below minimum
    with pytest.raises(ConfigError):
        PortScanDetector({"nonsense": 5})             # unknown key
    detector = PortScanDetector({"enabled": False})
    assert detector.enabled is False
