"""ARP spoofing detection.

ARP has no authentication: any host can claim "192.168.1.1 is at my
MAC" and intercept LAN traffic. The detector keeps the first observed
IP-to-MAC mapping (or an operator-configured trusted mapping) and
alerts when a different MAC later claims the same IP.

A single gratuitous ARP is normal (boot, failover, IP change) and is
not alerted on its own; repeated gratuitous announcements above a
rate threshold are.
"""
from __future__ import annotations

from collections import defaultdict

from .base import BaseDetector, make_alert, prune_window


class ArpSpoofDetector(BaseDetector):
    name = "arp_spoof"
    title = "ARP spoofing"
    description = ("Detects conflicting MAC addresses claiming the same "
                   "IP, gateway MAC changes, and repeated gratuitous ARP.")
    how_it_works = (
        "Builds an observed IP-to-MAC table from ARP packets. Trusted "
        "mappings from Settings seed the table. A new MAC claiming a "
        "known IP raises an alert (critical when it is the configured "
        "gateway). Gratuitous ARP only alerts above a rate threshold.")
    false_positives = (
        "NIC replacement, DHCP reassignment, virtual-machine migration, "
        "VRRP/HSRP gateway failover and clustered services can all "
        "legitimately change an IP-to-MAC mapping.")
    mitre = {"id": "T1557.002", "name": "ARP Cache Poisoning",
             "tactic": "Credential Access / Collection"}
    CONFIG_SCHEMA = {
        "enabled": {"type": "bool", "default": True, "label": "Enabled"},
        "gratuitous_threshold": {"type": "int", "default": 5, "min": 2,
                                 "max": 1000,
                                 "label": "Gratuitous ARP announcements"},
        "window_seconds": {"type": "int", "default": 60, "min": 5, "max": 3600,
                           "label": "Gratuitous ARP window (seconds)"},
        "cooldown_seconds": {"type": "int", "default": 300, "min": 0,
                             "max": 86400, "label": "Alert cooldown (seconds)"},
    }

    def __init__(self, config=None, trusted_mappings=None, gateway_ip=""):
        super().__init__(config)
        self.trusted = {ip: mac.lower()
                        for ip, mac in (trusted_mappings or {}).items()}
        self.gateway_ip = gateway_ip or ""
        self._ip_to_mac: dict = dict(self.trusted)
        self._gratuitous: dict = defaultdict(list)  # (ip, mac) -> [(ts,)]
        self._last_alert: dict = {}

    def check(self, packet: dict) -> list[dict]:
        arp = packet.get("details", {}).get("arp")
        if not arp:
            return []
        src_ip = arp.get("sender_ip")
        src_mac = (arp.get("sender_mac") or "").lower()
        if not src_ip or not src_mac or src_ip == "0.0.0.0":
            return []  # ARP probes (RFC 5227) claim no address yet
        now = float(packet["ts"])
        cfg = self.config
        alerts = []

        # Repeated gratuitous announcements (sender == target, is-at).
        if arp.get("op") == 2 and src_ip == arp.get("target_ip"):
            events = prune_window(self._gratuitous[(src_ip, src_mac)], now,
                                  cfg["window_seconds"])
            events.append((now,))
            self._gratuitous[(src_ip, src_mac)] = events
            if len(events) >= cfg["gratuitous_threshold"]:
                key = f"arp_spoof:gratuitous:{src_ip}:{src_mac}"
                if now - self._last_alert.get(key, -1e18) >= cfg["cooldown_seconds"]:
                    self._last_alert[key] = now
                    alerts.append(make_alert(
                        self.name,
                        f"Repeated gratuitous ARP for {src_ip}",
                        "medium", 0.6, packet,
                        reason=(f"{src_ip} ({src_mac}) sent {len(events)} "
                                "unsolicited ARP announcements in "
                                f"{cfg['window_seconds']}s."),
                        evidence={"ip": src_ip, "mac": src_mac,
                                  "announcements": len(events)},
                        observed=f"{len(events)} announcements",
                        threshold=(f">= {cfg['gratuitous_threshold']} in "
                                   f"{cfg['window_seconds']}s"),
                        dedup_key=key, mitre=self.mitre,
                        src_ip=src_ip, dst_ip=None,
                        recommendations=[
                            "Check whether the host recently booted, failed over, or changed IP.",
                            "Compare the announced MAC with the switch CAM table / DHCP leases.",
                        ]))

        known = self._ip_to_mac.get(src_ip)
        if known is None:
            self._ip_to_mac[src_ip] = src_mac
        elif known != src_mac:
            is_gateway = src_ip == self.gateway_ip
            key = f"arp_spoof:conflict:{src_ip}:{src_mac}"
            if now - self._last_alert.get(key, -1e18) >= cfg["cooldown_seconds"]:
                self._last_alert[key] = now
                alerts.append(make_alert(
                    self.name,
                    (f"Gateway {src_ip} changed MAC address" if is_gateway
                     else f"Possible ARP spoofing: {src_ip} changed MAC"),
                    "critical" if is_gateway else "high",
                    0.8 if is_gateway else 0.7, packet,
                    reason=(f"{src_ip} was previously observed at {known} "
                            f"and is now claimed by {src_mac}."),
                    evidence={"ip": src_ip, "previous_mac": known,
                              "new_mac": src_mac,
                              "trusted_mapping": src_ip in self.trusted,
                              "is_gateway": is_gateway},
                    observed=f"{known} -> {src_mac}",
                    threshold="one stable MAC per IP",
                    dedup_key=key, mitre=self.mitre,
                    src_ip=src_ip, dst_ip=None,
                    recommendations=[
                        "Locate both MAC addresses on the switch (CAM table) and identify the physical ports.",
                        "Verify against DHCP leases and the asset inventory before assuming an attack.",
                        "If unexplained, isolate the new claimant and inspect it for interception tools.",
                    ]))
            # Keep the original mapping: the first/trusted value stays the
            # baseline so flip-flopping keeps alerting after cooldown.
        return alerts
