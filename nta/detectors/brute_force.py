"""Brute-force attempt detection from network-visible signals.

What the network can honestly show:
  * repeated new connections (SYN) to an authentication service
    (SSH, FTP, Telnet, RDP, SMB, WinRM) from one source, and
  * repeated HTTP 401/403 responses to one client.

For encrypted protocols such as SSH this detects connection attempts
consistent with password guessing. It cannot confirm failed passwords
from encrypted packets, and the alert wording says so. Confirming
authentication failures requires host/authentication logs.
"""
from __future__ import annotations

from collections import defaultdict

from .base import BaseDetector, make_alert, prune_window

SERVICE_NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB",
                 3389: "RDP", 5985: "WinRM", 80: "HTTP", 443: "HTTPS"}


class BruteForceDetector(BaseDetector):
    name = "brute_force"
    title = "Brute-force attempts"
    description = ("Detects repeated connections to authentication "
                   "services and repeated HTTP 401/403 responses.")
    how_it_works = (
        "Counts distinct connection attempts (SYN without ACK, "
        "retransmissions de-duplicated) from one source to one "
        "authentication port, plus HTTP 401/403 responses per client, "
        "inside a sliding window.")
    false_positives = (
        "Misconfigured clients retrying with stale credentials, "
        "monitoring health checks, and users who forgot a password. "
        "Correlate with authentication logs on the target.")
    mitre = {"id": "T1110", "name": "Brute Force",
             "tactic": "Credential Access"}
    CONFIG_SCHEMA = {
        "enabled": {"type": "bool", "default": True, "label": "Enabled"},
        "window_seconds": {"type": "int", "default": 60, "min": 5, "max": 3600,
                           "label": "Time window (seconds)"},
        "attempts_threshold": {"type": "int", "default": 10, "min": 3,
                               "max": 10000,
                               "label": "Attempts in window"},
        "monitored_ports": {"type": "int_list",
                            "default": [21, 22, 23, 445, 3389, 5985],
                            "min": 1, "max": 65535,
                            "label": "Authentication service ports"},
        "cooldown_seconds": {"type": "int", "default": 300, "min": 0,
                             "max": 86400, "label": "Alert cooldown (seconds)"},
    }

    def __init__(self, config=None):
        super().__init__(config)
        # (src, dst, port, kind) -> [(ts,)]
        self._attempts: dict = defaultdict(list)
        self._seen_attempts: dict = {}
        self._last_alert: dict = {}

    def _record(self, packet, src, dst, port, kind, confidence):
        now = float(packet["ts"])
        cfg = self.config
        key = (src, dst, port, kind)
        events = prune_window(self._attempts[key], now, cfg["window_seconds"])
        events.append((now,))
        self._attempts[key] = events
        if len(events) < cfg["attempts_threshold"]:
            return []
        dedup_key = f"brute_force:{src}:{dst}:{port}:{kind}"
        if now - self._last_alert.get(dedup_key, -1e18) < cfg["cooldown_seconds"]:
            return []
        self._last_alert[dedup_key] = now
        service = SERVICE_NAMES.get(port, f"port {port}")
        if kind == "http_auth_failure":
            reason = (f"{src} received {len(events)} HTTP authentication "
                      f"failure responses (401/403) from {dst} in "
                      f"{cfg['window_seconds']}s.")
        else:
            reason = (f"{src} opened {len(events)} connections to "
                      f"{service} on {dst} in {cfg['window_seconds']}s. "
                      "For encrypted services this shows attempts, not "
                      "confirmed failed passwords.")
        return [make_alert(
            self.name, f"Possible brute-force attempts from {src}",
            "high", confidence, packet, reason=reason,
            evidence={"service": service, "port": port, "signal": kind,
                      "attempts": len(events),
                      "window_seconds": cfg["window_seconds"]},
            observed=f"{len(events)} attempts in {cfg['window_seconds']}s",
            threshold=f">= {cfg['attempts_threshold']} attempts",
            dedup_key=dedup_key, mitre=self.mitre,
            src_ip=src, dst_ip=dst, dst_port=port,
            recommendations=[
                "Check authentication logs on the target for the accounts targeted and any success.",
                "Confirm whether the source is an approved admin host or scanner.",
                "Consider rate limiting, MFA, or temporarily blocking the source.",
            ])]

    def check(self, packet: dict) -> list[dict]:
        details = packet.get("details", {})
        http = details.get("http")
        if http and http.get("type") == "response" \
                and http.get("status_code") in (401, 403):
            client = packet.get("dst_ip")  # response travels server->client
            if client:
                return self._record(packet, client, packet.get("src_ip"),
                                    packet.get("src_port") or 80,
                                    "http_auth_failure", 0.8)
            return []
        tcp = details.get("tcp")
        if not tcp or not tcp.get("is_syn") or tcp.get("is_ack_flag"):
            return []
        dst_port = packet.get("dst_port")
        if dst_port not in self.config["monitored_ports"]:
            return []
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if not src or not dst:
            return []
        now = float(packet["ts"])
        attempt_key = (src, packet.get("src_port"), dst, dst_port,
                       packet.get("tcp_seq"))
        previous = self._seen_attempts.get(attempt_key)
        if previous is not None and now - previous <= self.config["window_seconds"]:
            return []
        self._seen_attempts[attempt_key] = now
        if len(self._seen_attempts) > 20000:
            cutoff = now - self.config["window_seconds"]
            self._seen_attempts = {k: v for k, v in self._seen_attempts.items()
                                   if v >= cutoff}
        return self._record(packet, src, dst, dst_port,
                            "connection_attempts", 0.65)
