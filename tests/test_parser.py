from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from conftest import BASE_TS, arp_packet, dns_query, record, syn, tcp_data
from nta.parsers import parse_packet, shannon_entropy
from nta.parsers.packet_parser import parse_tls_client_hello


def test_tcp_syn_fields():
    parsed = record(syn(dport=443, sport=51000, seq=42))
    assert parsed["protocol"] == "TCP"
    assert parsed["src_ip"] == "192.168.1.50"
    assert parsed["dst_port"] == 443
    assert parsed["tcp_seq"] == 42
    assert parsed["details"]["tcp"]["is_syn"] is True
    assert parsed["ttl"] == 64
    assert parsed["src_mac"] == "aa:bb:cc:00:00:50"


def test_http_request_redacts_secrets():
    payload = (b"GET /login?user=ahmed&password=hunter2 HTTP/1.1\r\n"
               b"Host: example.local\r\n"
               b"Authorization: Bearer secrettoken\r\n"
               b"Cookie:session=abc123\r\n"
               b"User-Agent: test-agent\r\n\r\n")
    parsed = record(tcp_data("192.168.1.50", "93.184.216.34", 40000, 80,
                             payload))
    assert parsed["protocol"] == "HTTP"
    http = parsed["details"]["http"]
    assert http["method"] == "GET"
    assert http["host"] == "example.local"
    assert "hunter2" not in http["path"]
    assert http["headers"]["authorization"] == "[redacted]"
    assert http["headers"]["cookie"] == "[redacted]"
    # Payload is not stored by default.
    assert parsed["ascii_preview"] == ""
    assert parsed["hex_scope"] == "headers"

    preview = parse_packet(
        tcp_data("192.0.2.1", "192.0.2.2", 40000, 80, payload),
        store_payload_preview=True)
    hex_bytes = b"".join(bytes.fromhex(line[8:55])
                         for line in preview["hex_preview"].splitlines())
    assert b"[redacted]" in hex_bytes
    for secret in (b"hunter2", b"secrettoken", b"abc123"):
        assert secret not in hex_bytes
        assert secret.decode() not in preview["ascii_preview"]


def test_http_401_response():
    payload = b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\n\r\n"
    parsed = record(tcp_data("192.168.1.10", "192.168.1.50", 80, 40000,
                             payload))
    assert parsed["details"]["http"]["status_code"] == 401


def test_dns_query_metadata():
    parsed = record(dns_query("www.example.com"))
    assert parsed["protocol"] == "DNS"
    dns = parsed["details"]["dns"]
    assert dns["qname"] == "www.example.com"
    assert dns["qtype_name"] == "A"
    assert dns["is_response"] is False
    assert dns["entropy"] > 0


def test_arp_fields():
    parsed = record(arp_packet(2, "192.168.1.1", "aa:bb:cc:00:00:01",
                               "192.168.1.1"))
    assert parsed["protocol"] == "ARP"
    assert parsed["details"]["arp"]["op_name"] == "is-at"
    assert parsed["src_ip"] == "192.168.1.1"


def test_icmp_and_ipv6():
    packet = Ether() / IP(src="192.168.1.50", dst="192.168.1.1") / ICMP()
    packet.time = BASE_TS
    assert record(packet)["protocol"] == "ICMP"

    packet6 = (Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2")
               / UDP(sport=1234, dport=53))
    packet6.time = BASE_TS
    parsed = record(packet6)
    assert parsed["src_ip"] == "2001:db8::1"
    assert parsed["details"]["ip"]["version"] == 6
    assert parsed["ttl"] == 64  # hop limit


def test_tls_client_hello_sni():
    # Minimal ClientHello carrying one SNI extension for example.com.
    server_name = b"example.com"
    sni_entry = b"\x00" + len(server_name).to_bytes(2, "big") + server_name
    sni_ext_data = len(sni_entry).to_bytes(2, "big") + sni_entry
    extension = b"\x00\x00" + len(sni_ext_data).to_bytes(2, "big") + sni_ext_data
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(extension).to_bytes(2, "big") + extension)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record_bytes = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    info = parse_tls_client_hello(record_bytes)
    assert info["sni"] == "example.com"
    assert info["handshake_type"] == "client_hello"
    assert parse_tls_client_hello(b"GET / HTTP/1.1\r\n\r\n") is None


def test_malformed_packet_does_not_raise():
    packet = Ether() / Raw(b"\x00\x01\x02not a real packet")
    packet.time = BASE_TS
    parsed = parse_packet(packet)
    assert parsed["length"] > 0
    assert parsed["protocol"] in ("OTHER", "TCP", "UDP")


def test_entropy_orders_random_above_words():
    assert shannon_entropy("aGVsbG9Xb3JsZA") > shannon_entropy("www")
    assert shannon_entropy("") == 0.0
