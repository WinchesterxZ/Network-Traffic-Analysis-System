"""Port scan detection (vertical, horizontal and fast SYN scans).

A normal host opens connections to a handful of ports on a handful of
servers. A scanner touches many ports (vertical scan), many hosts on
one port (horizontal scan), or fires SYNs at an unusual rate.

Only SYN-without-ACK packets count as new connection attempts.
Retransmissions of the same attempt (same source port and TCP
sequence number) are de-duplicated so a flaky link does not look like
a scan.
"""
from __future__ import annotations

from collections import defaultdict

from .base import BaseDetector, make_alert, prune_window


class PortScanDetector(BaseDetector):
    name = "port_scan"
    title = "Port scan"
    description = ("Detects one source probing many destination ports, "
                   "many hosts on one port, or sending SYNs at high rate.")
    how_it_works = (
        "Counts new TCP connection attempts (SYN without ACK) in a "
        "sliding window. Retransmissions with the same source port and "
        "sequence number count once. An alert fires when distinct "
        "destination ports, distinct destination hosts on one port, or "
        "the SYN rate crosses its threshold.")
    false_positives = (
        "Vulnerability scanners, asset-discovery tools, load-balancer "
        "health checks and some peer-to-peer software can look similar. "
        "Confirm whether the source is an authorised scanner.")
    mitre = {"id": "T1046", "name": "Network Service Discovery",
             "tactic": "Discovery"}
    CONFIG_SCHEMA = {
        "enabled": {"type": "bool", "default": True, "label": "Enabled"},
        "window_seconds": {"type": "int", "default": 60, "min": 5, "max": 3600,
                           "label": "Time window (seconds)"},
        "distinct_ports": {"type": "int", "default": 15, "min": 3, "max": 1000,
                           "label": "Distinct destination ports per host"},
        "distinct_hosts": {"type": "int", "default": 15, "min": 3, "max": 1000,
                           "label": "Distinct hosts on one port"},
        "syn_threshold": {"type": "int", "default": 30, "min": 5, "max": 10000,
                          "label": "SYN packets in rate window"},
        "syn_window_seconds": {"type": "int", "default": 10, "min": 1, "max": 600,
                               "label": "SYN rate window (seconds)"},
        "cooldown_seconds": {"type": "int", "default": 300, "min": 0, "max": 86400,
                             "label": "Alert cooldown (seconds)"},
    }

    def __init__(self, config=None):
        super().__init__(config)
        # (src, dst) -> [(ts, dst_port)]
        self._vertical: dict = defaultdict(list)
        # (src, dst_port) -> [(ts, dst)]
        self._horizontal: dict = defaultdict(list)
        # src -> [ts]
        self._syns: dict = defaultdict(list)
        # (src, sport, dst, dport, seq) -> ts, for retransmission dedup
        self._attempts: dict = {}
        self._last_alert: dict = {}

    def check(self, packet: dict) -> list[dict]:
        tcp = packet.get("details", {}).get("tcp")
        if not tcp or not tcp.get("is_syn") or tcp.get("is_ack_flag"):
            return []
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        dst_port = packet.get("dst_port")
        if not src or not dst or dst_port is None:
            return []
        now = float(packet["ts"])
        cfg = self.config

        attempt_key = (src, packet.get("src_port"), dst, dst_port,
                       packet.get("tcp_seq"))
        previous = self._attempts.get(attempt_key)
        if previous is not None and now - previous <= cfg["window_seconds"]:
            return []  # retransmission of an attempt already counted
        self._attempts[attempt_key] = now
        if len(self._attempts) > 20000:  # bound memory on busy links
            cutoff = now - cfg["window_seconds"]
            self._attempts = {k: v for k, v in self._attempts.items()
                              if v >= cutoff}

        window = cfg["window_seconds"]
        vertical = prune_window(self._vertical[(src, dst)], now, window)
        vertical.append((now, dst_port))
        self._vertical[(src, dst)] = vertical
        horizontal = prune_window(self._horizontal[(src, dst_port)], now, window)
        horizontal.append((now, dst))
        self._horizontal[(src, dst_port)] = horizontal
        syns = [t for t in self._syns[src]
                if t >= now - cfg["syn_window_seconds"]]
        syns.append(now)
        self._syns[src] = syns

        distinct_ports = sorted({p for _, p in vertical})
        distinct_hosts = sorted({h for _, h in horizontal})

        kind = observed = threshold = evidence = None
        if len(distinct_ports) >= cfg["distinct_ports"]:
            kind = "vertical"
            observed = f"{len(distinct_ports)} distinct ports on {dst}"
            threshold = f">= {cfg['distinct_ports']} ports in {window}s"
            evidence = {"scan_type": "vertical", "distinct_ports": distinct_ports,
                        "attempts": len(vertical)}
        elif len(distinct_hosts) >= cfg["distinct_hosts"]:
            kind = "horizontal"
            observed = (f"{len(distinct_hosts)} distinct hosts on "
                        f"port {dst_port}")
            threshold = f">= {cfg['distinct_hosts']} hosts in {window}s"
            evidence = {"scan_type": "horizontal", "port": dst_port,
                        "distinct_hosts": distinct_hosts[:50],
                        "attempts": len(horizontal)}
        elif len(syns) >= cfg["syn_threshold"]:
            kind = "syn_rate"
            observed = f"{len(syns)} SYN packets"
            threshold = (f">= {cfg['syn_threshold']} SYNs in "
                         f"{cfg['syn_window_seconds']}s")
            evidence = {"scan_type": "syn_rate", "syn_count": len(syns),
                        "distinct_ports": distinct_ports}
        if kind is None:
            return []

        dedup_key = f"port_scan:{src}:{dst if kind == 'vertical' else kind}"
        if now - self._last_alert.get(dedup_key, -1e18) < cfg["cooldown_seconds"]:
            return []
        self._last_alert[dedup_key] = now
        return [make_alert(
            self.name, f"Possible port scan from {src}", "high", 0.85, packet,
            reason=(f"{src} made connection attempts consistent with a "
                    f"{kind.replace('_', ' ')} scan ({observed})."),
            evidence=evidence, observed=observed, threshold=threshold,
            dedup_key=dedup_key, mitre=self.mitre,
            recommendations=[
                "Identify the source host and its owner; confirm whether an authorised scan was scheduled.",
                "Check which probed ports answered (SYN-ACK) and what services they expose.",
                "Review the source host for scanning tools or compromise indicators.",
            ])]
