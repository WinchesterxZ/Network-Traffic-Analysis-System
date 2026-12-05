"""Protocol decoding and metadata extraction.

Turns one Scapy packet into a plain, JSON-serialisable dict used by the
detectors, the database and the web UI:

    Ethernet / ARP / IPv4 / IPv6 / TCP / UDP / ICMP / DNS / HTTP / TLS

Design rules:
  * Never raise on a malformed packet. Unknown or broken layers still
    produce a record with length, timestamp and whatever could be read.
  * Captured content is untrusted. HTTP credentials, cookies and tokens
    are redacted here, before anything is stored or displayed.
  * Payloads are not stored by default. The hex view covers the link,
    network and transport headers; a bounded, redacted payload preview
    is only included when the operator enables it in Settings.
  * TLS handling is metadata only (record type, version, SNI from the
    ClientHello when visible). Nothing here decrypts TLS or SSH.
"""
from __future__ import annotations

import math
import re
import time
import uuid
from datetime import datetime, timezone

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, ICMPv6EchoReply, ICMPv6EchoRequest
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                b"OPTIONS ", b"PATCH ")
HTTP_RESPONSE_RE = re.compile(rb"HTTP/1\.[01] (\d{3})")
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key",
                     "proxy-authorization"}
SENSITIVE_HEADER_LINE = re.compile(
    r"^(?:" + "|".join(sorted(SENSITIVE_HEADERS)) + r")[ \t]*:.*$",
    re.IGNORECASE | re.MULTILINE)
SENSITIVE_PARAMS = re.compile(
    r"([?&](?:password|passwd|token|api[_-]?key|secret|session|auth)=)[^&\s#]*",
    re.IGNORECASE)
DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT",
              28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY", 10: "NULL"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
                0x0304: "TLS 1.3"}


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits/character. Random-looking (encoded) text
    scores high; ordinary hostnames score lower."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def redact_path(path: str) -> str:
    return SENSITIVE_PARAMS.sub(r"\1[redacted]", path)[:512]


def _http_headers(lines):
    headers = {}
    for line in lines:
        key, colon, value = line.partition(":")
        if colon:
            key = key.strip().lower()
            headers[key] = ("[redacted]" if key in SENSITIVE_HEADERS
                            else redact_path(value.strip())[:256])
    return headers


def parse_http(payload: bytes) -> dict | None:
    """Best-effort HTTP request/response metadata from one TCP payload.

    Only the start line and a small set of headers are read. A request
    split across TCP segments may not parse; that is a documented
    limitation of packet-level (non-stream) inspection.
    """
    if not payload:
        return None
    try:
        if payload.startswith(HTTP_METHODS):
            head = payload.split(b"\r\n\r\n", 1)[0]
            lines = head.decode("utf-8", errors="ignore").split("\r\n")
            method, path, _version = lines[0].split(" ", 2)
            headers = _http_headers(lines[1:])
            return {
                "type": "request",
                "method": method,
                "path": redact_path(path),
                "host": headers.get("host", ""),
                "user_agent": headers.get("user-agent", ""),
                "content_type": headers.get("content-type", ""),
                "content_length": headers.get("content-length", ""),
                "headers": headers,
            }
        match = HTTP_RESPONSE_RE.match(payload[:16])
        if match:
            head = payload.split(b"\r\n\r\n", 1)[0]
            lines = head.decode("utf-8", errors="ignore").split("\r\n")
            headers = _http_headers(lines[1:])
            return {
                "type": "response",
                "status_code": int(match.group(1)),
                "server": headers.get("server", ""),
                "content_type": headers.get("content-type", ""),
                "content_length": headers.get("content-length", ""),
                "headers": headers,
            }
    except Exception:
        return None
    return None


def parse_tls_client_hello(payload: bytes) -> dict | None:
    """Extract observable TLS handshake metadata (SNI, version).

    Parses the TLS record layer and the ClientHello extensions by hand.
    Returns None when the payload is not a TLS handshake. Encrypted
    application data is never inspected.
    """
    try:
        if len(payload) < 6 or payload[0] != 0x16:  # handshake record
            return None
        record_version = (payload[1] << 8) | payload[2]
        if record_version not in TLS_VERSIONS and payload[1] != 0x03:
            return None
        info = {"record_type": "handshake",
                "record_version": TLS_VERSIONS.get(record_version,
                                                   hex(record_version)),
                "sni": ""}
        body = payload[5:]
        if len(body) < 4 or body[0] != 0x01:  # not a ClientHello
            info["handshake_type"] = body[0] if body else None
            return info
        info["handshake_type"] = "client_hello"
        # ClientHello: type(1) length(3) version(2) random(32)
        # session_id(len+data) cipher_suites(len+data)
        # compression(len+data) extensions(len+data)
        pos = 4 + 2 + 32
        if pos >= len(body):
            return info
        pos += 1 + body[pos]                       # session id
        if pos + 2 > len(body):
            return info
        pos += 2 + ((body[pos] << 8) | body[pos + 1])   # cipher suites
        if pos >= len(body):
            return info
        pos += 1 + body[pos]                       # compression methods
        if pos + 2 > len(body):
            return info
        ext_end = min(len(body), pos + 2 + ((body[pos] << 8) | body[pos + 1]))
        pos += 2
        while pos + 4 <= ext_end:
            ext_type = (body[pos] << 8) | body[pos + 1]
            ext_len = (body[pos + 2] << 8) | body[pos + 3]
            ext_data = body[pos + 4: pos + 4 + ext_len]
            if ext_type == 0x0000 and len(ext_data) > 5:  # server_name
                name_len = (ext_data[3] << 8) | ext_data[4]
                info["sni"] = ext_data[5:5 + name_len].decode(
                    "utf-8", errors="ignore")[:253]
            pos += 4 + ext_len
        return info
    except Exception:
        return None


def parse_dns(packet, payload: bytes = b"") -> dict | None:
    dns = None
    if packet.haslayer(DNS):
        dns = packet[DNS]
    elif payload:
        # Packets constructed in memory (tests, some capture paths) may
        # carry DNS as an undecoded UDP payload; decode it explicitly.
        try:
            dns = DNS(payload)
        except Exception:
            return None
    if dns is None:
        return None
    try:
        qname, qtype = "", None
        if dns.qd is not None:
            qd = dns.qd[0] if isinstance(dns.qd, (list, tuple)) else dns.qd
            raw = qd.qname
            qname = (raw.decode("utf-8", errors="ignore")
                     if isinstance(raw, bytes) else str(raw)).rstrip(".")
            qtype = _int(qd.qtype)
        labels = qname.split(".") if qname else []
        return {
            "id": _int(dns.id),
            "is_response": bool(dns.qr),
            "opcode": _int(dns.opcode),
            "rcode": _int(dns.rcode),
            "qname": qname[:253],
            "qtype": qtype,
            "qtype_name": DNS_QTYPES.get(qtype, str(qtype)),
            "query_length": len(qname),
            "longest_label": max((len(x) for x in labels), default=0),
            "entropy": shannon_entropy(qname),
            "answer_count": _int(dns.ancount),
        }
    except Exception:
        return None


def _hex_dump(data: bytes, limit: int = 256) -> str:
    """Classic offset/hex/ASCII dump, bounded to `limit` bytes."""
    data = data[:limit]
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)


def parse_packet(packet, source: str = "live", interface: str = "",
                 session_id: int | None = None,
                 store_payload_preview: bool = False) -> dict:
    """Decode one Scapy packet into the record dict used everywhere else.

    `source` is "live" for interface capture or "pcap" for offline file
    analysis. The two are labelled distinctly end to end and are never
    mixed up in the UI or statistics.
    """
    try:
        ts = float(packet.time)
    except Exception:
        ts = time.time()
    try:
        # Captured packets carry their original wire bytes; rebuilding
        # them with bytes() would recompute checksums for no benefit.
        raw = getattr(packet, "original", None) or bytes(packet)
    except Exception:
        raw = b""
    record: dict = {
        "uid": uuid.uuid4().hex[:16],
        "session_id": session_id,
        "source": source,
        "interface": interface or "",
        "ts": ts,
        "timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
        "length": len(raw),
        "payload_length": 0,
        "protocol": "OTHER",
        "transport": "",
        "src_ip": None, "dst_ip": None,
        "src_mac": None, "dst_mac": None,
        "src_port": None, "dst_port": None,
        "ttl": None,
        "tcp_flags": "",
        "tcp_seq": None, "tcp_ack": None,
        "direction": "unknown",
        "summary": "",
        "details": {},
        "layers": [],
    }
    header_len = min(len(raw), 14)

    try:
        if packet.haslayer(Ether):
            eth = packet[Ether]
            record["src_mac"], record["dst_mac"] = eth.src, eth.dst
            record["layers"].append({"name": "Ethernet", "fields": {
                "src": eth.src, "dst": eth.dst, "type": hex(int(eth.type))}})

        if packet.haslayer(ARP):
            arp = packet[ARP]
            record.update(protocol="ARP", src_ip=arp.psrc, dst_ip=arp.pdst,
                          src_mac=arp.hwsrc, dst_mac=arp.hwdst)
            record["details"]["arp"] = {
                "op": int(arp.op),
                "op_name": {1: "who-has", 2: "is-at"}.get(int(arp.op),
                                                          str(arp.op)),
                "sender_ip": arp.psrc, "sender_mac": arp.hwsrc,
                "target_ip": arp.pdst, "target_mac": arp.hwdst,
            }
            record["layers"].append({"name": "ARP", "fields":
                                     dict(record["details"]["arp"])})
            header_len = min(len(raw), 42)
            return _finish(record, raw, header_len, b"",
                           store_payload_preview)

        ip_layer = None
        if packet.haslayer(IP):
            ip = packet[IP]
            ip_layer = ip
            record.update(src_ip=ip.src, dst_ip=ip.dst, ttl=_int(ip.ttl))
            record["details"]["ip"] = {
                "version": 4, "src": ip.src, "dst": ip.dst,
                "ttl": _int(ip.ttl), "protocol_number": _int(ip.proto),
                "id": _int(ip.id), "flags": str(ip.flags),
                "fragment_offset": _int(ip.frag),
            }
            record["layers"].append({"name": "IPv4", "fields":
                                     dict(record["details"]["ip"])})
        elif packet.haslayer(IPv6):
            ip6 = packet[IPv6]
            ip_layer = ip6
            record.update(src_ip=ip6.src, dst_ip=ip6.dst, ttl=_int(ip6.hlim))
            record["details"]["ip"] = {
                "version": 6, "src": ip6.src, "dst": ip6.dst,
                "hop_limit": _int(ip6.hlim),
                "next_header": _int(ip6.nh),
            }
            record["layers"].append({"name": "IPv6", "fields":
                                     dict(record["details"]["ip"])})

        payload = b""
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            flags = str(tcp.flags)
            record.update(protocol="TCP", transport="TCP",
                          src_port=int(tcp.sport), dst_port=int(tcp.dport),
                          tcp_flags=flags, tcp_seq=int(tcp.seq),
                          tcp_ack=int(tcp.ack))
            record["details"]["tcp"] = {
                "src_port": int(tcp.sport), "dst_port": int(tcp.dport),
                "flags": flags, "seq": int(tcp.seq), "ack": int(tcp.ack),
                "window": _int(tcp.window),
                "is_syn": bool(tcp.flags & 0x02),
                "is_ack_flag": bool(tcp.flags & 0x10),
                "is_rst": bool(tcp.flags & 0x04),
                "is_fin": bool(tcp.flags & 0x01),
            }
            record["layers"].append({"name": "TCP", "fields": {
                k: record["details"]["tcp"][k] for k in
                ("src_port", "dst_port", "flags", "seq", "ack", "window")}})
            payload = bytes(tcp.payload)
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            record.update(protocol="UDP", transport="UDP",
                          src_port=int(udp.sport), dst_port=int(udp.dport))
            record["details"]["udp"] = {
                "src_port": int(udp.sport), "dst_port": int(udp.dport),
                "length": _int(udp.len),
            }
            record["layers"].append({"name": "UDP", "fields":
                                     dict(record["details"]["udp"])})
            payload = bytes(udp.payload)
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            record.update(protocol="ICMP", transport="ICMP")
            record["details"]["icmp"] = {"type": _int(icmp.type),
                                         "code": _int(icmp.code)}
            record["layers"].append({"name": "ICMP", "fields":
                                     dict(record["details"]["icmp"])})
            payload = bytes(icmp.payload)
        elif packet.haslayer(ICMPv6EchoRequest) or \
                packet.haslayer(ICMPv6EchoReply):
            record.update(protocol="ICMPv6", transport="ICMPv6")
            payload = bytes(ip_layer.payload) if ip_layer is not None else b""
        elif ip_layer is not None:
            payload = bytes(ip_layer.payload)
        elif packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)

        record["payload_length"] = len(payload)

        # Application-layer metadata (best effort, unencrypted only).
        dns = parse_dns(packet, payload if record["transport"] == "UDP"
                        and 53 in (record["src_port"], record["dst_port"])
                        else b"")
        if dns:
            record["protocol"] = "DNS"
            record["details"]["dns"] = dns
            record["layers"].append({"name": "DNS", "fields": {
                k: dns[k] for k in ("qname", "qtype_name", "is_response",
                                    "rcode", "entropy")}})
        elif record["transport"] == "TCP" and payload:
            http = parse_http(payload)
            if http:
                record["protocol"] = "HTTP"
                record["details"]["http"] = http
                record["layers"].append({"name": "HTTP", "fields": {
                    k: v for k, v in http.items() if k != "headers"}})
            else:
                tls = parse_tls_client_hello(payload)
                if tls:
                    record["protocol"] = "TLS"
                    record["details"]["tls"] = tls
                    record["layers"].append({"name": "TLS", "fields": tls})
        header_len = max(0, len(raw) - len(payload)) if payload else len(raw)
    except Exception as exc:  # malformed packet: keep the record, note why
        record["details"]["parse_error"] = f"{type(exc).__name__}: {exc}"[:200]
        payload = b""

    return _finish(record, raw, header_len, payload, store_payload_preview)


def _summary(record) -> str:
    src = record.get("src_ip") or record.get("src_mac") or "?"
    dst = record.get("dst_ip") or record.get("dst_mac") or "?"
    if record.get("src_port") is not None:
        src = f"{src}:{record['src_port']}"
    if record.get("dst_port") is not None:
        dst = f"{dst}:{record['dst_port']}"
    detail = ""
    dns = record["details"].get("dns")
    http = record["details"].get("http")
    tls = record["details"].get("tls")
    if dns and dns.get("qname"):
        detail = f" {dns['qtype_name']} {dns['qname']}"
    elif http and http.get("type") == "request":
        detail = f" {http['method']} {http.get('host', '')}{http.get('path', '')}"
    elif http and http.get("type") == "response":
        detail = f" HTTP {http.get('status_code')}"
    elif tls and tls.get("sni"):
        detail = f" SNI {tls['sni']}"
    elif record.get("tcp_flags"):
        detail = f" [{record['tcp_flags']}]"
    return f"{record['protocol']} {src} -> {dst}{detail}"[:256]


def _finish(record, raw, header_len, payload, store_payload_preview):
    record["summary"] = _summary(record)
    record["hex_preview"] = _hex_dump(raw[:header_len], limit=256)
    record["hex_scope"] = "headers"
    record["ascii_preview"] = ""
    if store_payload_preview and payload:
        if record["protocol"] == "HTTP":
            payload = payload.split(b"\r\n\r\n", 1)[0]
        text = SENSITIVE_HEADER_LINE.sub(
            lambda match: match[0].split(":", 1)[0] + ": [redacted]",
            payload.decode("latin-1"))
        preview = SENSITIVE_PARAMS.sub(r"\1[redacted]", text).encode("latin-1")[:128]
        record["hex_preview"] = _hex_dump(raw[:header_len] + preview,
                                          limit=384)
        record["hex_scope"] = "headers + redacted payload preview"
        record["ascii_preview"] = "".join(
            chr(b) if 32 <= b < 127 or b in (10, 13) else "." for b in preview)
    return record
