"""Suspicious DNS / DNS tunnelling detection.

Tunnelling tools encode data in subdomain labels, producing long,
high-entropy query names, many unique subdomains under one domain,
unusual query types (TXT/NULL) and high query rates. No single signal
is proof: CDNs and anti-spam lookups also generate odd names. The
detector therefore scores several indicators and only alerts when the
combined score crosses a threshold.
"""
from __future__ import annotations

from collections import defaultdict

from .base import BaseDetector, make_alert, prune_window

UNUSUAL_QTYPES = {"TXT", "NULL"}


def registered_domain(qname: str) -> str:
    """Approximate registrable domain (last two labels).

    This ignores public suffixes such as co.uk; the limitation is
    documented and only affects grouping, not the per-query signals.
    """
    labels = [x for x in qname.split(".") if x]
    return ".".join(labels[-2:]) if len(labels) >= 2 else qname


class DnsTunnelDetector(BaseDetector):
    name = "dns_tunnel"
    title = "DNS tunnelling / suspicious DNS"
    description = ("Scores DNS queries on length, label length, entropy, "
                   "query type, unique subdomains, rate and NXDOMAINs.")
    how_it_works = (
        "Each query earns points: long name, long label, high entropy, "
        "TXT/NULL type, many unique subdomains under one domain, high "
        "query rate to that domain, and many NXDOMAIN responses. An "
        "alert fires at the configured score. A long query alone never "
        "alerts.")
    false_positives = (
        "CDNs, antivirus/cloud reputation lookups, DNS-over-HTTPS "
        "canary domains and some software-update services use long or "
        "encoded-looking names. Check the domain's owner first.")
    mitre = {"id": "T1071.004", "name": "Application Layer Protocol: DNS",
             "tactic": "Command and Control"}
    CONFIG_SCHEMA = {
        "enabled": {"type": "bool", "default": True, "label": "Enabled"},
        "window_seconds": {"type": "int", "default": 60, "min": 5, "max": 3600,
                           "label": "Time window (seconds)"},
        "min_score": {"type": "int", "default": 4, "min": 2, "max": 12,
                      "label": "Minimum indicator score"},
        "long_query_length": {"type": "int", "default": 50, "min": 20, "max": 253,
                              "label": "Long query name (characters)"},
        "long_label_length": {"type": "int", "default": 30, "min": 10, "max": 63,
                              "label": "Long single label (characters)"},
        "min_entropy": {"type": "float", "default": 4.0, "min": 1.0, "max": 6.0,
                        "label": "High entropy (bits/character)"},
        "unique_subdomains": {"type": "int", "default": 20, "min": 3, "max": 10000,
                              "label": "Unique subdomains per domain"},
        "queries_per_window": {"type": "int", "default": 50, "min": 5,
                               "max": 100000, "label": "Queries per window"},
        "nxdomain_threshold": {"type": "int", "default": 10, "min": 3,
                               "max": 10000, "label": "NXDOMAIN responses"},
        "cooldown_seconds": {"type": "int", "default": 300, "min": 0,
                             "max": 86400, "label": "Alert cooldown (seconds)"},
    }

    def __init__(self, config=None):
        super().__init__(config)
        # (src, domain) -> [(ts, qname)]
        self._queries: dict = defaultdict(list)
        # client ip -> [(ts,)] NXDOMAIN responses received
        self._nxdomain: dict = defaultdict(list)
        self._last_alert: dict = {}

    def check(self, packet: dict) -> list[dict]:
        dns = packet.get("details", {}).get("dns")
        if not dns:
            return []
        now = float(packet["ts"])
        cfg = self.config
        window = cfg["window_seconds"]

        if dns.get("is_response"):
            if dns.get("rcode") == 3 and packet.get("dst_ip"):
                events = prune_window(self._nxdomain[packet["dst_ip"]], now,
                                      window)
                events.append((now,))
                self._nxdomain[packet["dst_ip"]] = events
            return []

        qname = dns.get("qname") or ""
        src = packet.get("src_ip")
        if not qname or not src:
            return []
        domain = registered_domain(qname)
        events = prune_window(self._queries[(src, domain)], now, window)
        events.append((now, qname))
        self._queries[(src, domain)] = events
        unique = {name for _, name in events}
        nx_count = len(prune_window(self._nxdomain.get(src, []), now, window))

        indicators, score = [], 0
        if dns.get("query_length", 0) > cfg["long_query_length"]:
            score += 2
            indicators.append(f"query length {dns['query_length']} chars")
        if dns.get("longest_label", 0) > cfg["long_label_length"]:
            score += 1
            indicators.append(f"label length {dns['longest_label']} chars")
        if (dns.get("query_length", 0) >= 20
                and dns.get("entropy", 0) >= cfg["min_entropy"]):
            score += 2
            indicators.append(f"entropy {dns['entropy']}")
        if dns.get("qtype_name") in UNUSUAL_QTYPES:
            score += 1
            indicators.append(f"{dns['qtype_name']} query type")
        if len(unique) >= cfg["unique_subdomains"]:
            score += 2
            indicators.append(f"{len(unique)} unique subdomains")
        if len(events) > cfg["queries_per_window"]:
            score += 1
            indicators.append(f"{len(events)} queries in {window}s")
        if nx_count >= cfg["nxdomain_threshold"]:
            score += 1
            indicators.append(f"{nx_count} NXDOMAIN responses")

        if score < cfg["min_score"]:
            return []
        key = f"dns_tunnel:{src}:{domain}"
        if now - self._last_alert.get(key, -1e18) < cfg["cooldown_seconds"]:
            return []
        self._last_alert[key] = now
        return [make_alert(
            self.name, f"Suspicious DNS activity from {src} ({domain})",
            "high" if score >= 6 else "medium",
            min(0.5 + 0.07 * score, 0.9), packet,
            reason=(f"DNS queries to {domain} scored {score} "
                    f"({'; '.join(indicators)}), consistent with "
                    "tunnelling or encoded-data transfer."),
            evidence={"domain": domain, "example_query": qname,
                      "qtype": dns.get("qtype_name"),
                      "query_length": dns.get("query_length"),
                      "entropy": dns.get("entropy"),
                      "unique_subdomains": len(unique),
                      "queries_in_window": len(events),
                      "nxdomain_responses": nx_count,
                      "indicators": indicators, "score": score},
            observed=f"score {score}: {'; '.join(indicators)}",
            threshold=f"score >= {cfg['min_score']}",
            dedup_key=key, mitre=self.mitre,
            recommendations=[
                "Identify who owns the domain and whether it is a known CDN/security service.",
                "Inspect the source host process making the queries.",
                "Consider blocking the domain at the resolver while investigating.",
            ])]
