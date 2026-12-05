"""Suspicious outbound transfer (possible data exfiltration) detection.

Normal workstations download far more than they upload. A large
outbound volume to one external destination, with an upload/download
ratio far above 1, is what exfiltration looks like on the wire. It is
also what backups and cloud sync look like, so the alert describes
suspicious transfer behaviour, never confirmed data theft.

Direction comes from the configured internal network ranges; traffic
between two internal hosts is not counted.
"""
from __future__ import annotations

from collections import defaultdict, deque

from .base import BaseDetector, make_alert


class ExfiltrationDetector(BaseDetector):
    name = "exfiltration"
    title = "Possible data exfiltration"
    description = ("Detects abnormal outbound byte volume to an external "
                   "destination with a high upload/download ratio.")
    how_it_works = (
        "Sums payload bytes per internal-to-external (source, "
        "destination) pair in a sliding window and compares them with "
        "the return traffic. An alert fires when outbound bytes cross "
        "the threshold and the upload/download ratio is unusually high, "
        "or when one host's total outbound volume crosses twice the "
        "threshold across all destinations.")
    false_positives = (
        "Cloud backup, file synchronisation, software publishing, "
        "video uploads and legitimate large attachments. Verify the "
        "destination and the process before escalating.")
    mitre = {"id": "T1048", "name": "Exfiltration Over Alternative Protocol",
             "tactic": "Exfiltration"}
    CONFIG_SCHEMA = {
        "enabled": {"type": "bool", "default": True, "label": "Enabled"},
        "window_seconds": {"type": "int", "default": 60, "min": 5, "max": 86400,
                           "label": "Time window (seconds)"},
        "bytes_threshold": {"type": "int", "default": 5242880, "min": 1024,
                            "max": 107374182400,
                            "label": "Outbound bytes to one destination"},
        "min_upload_ratio": {"type": "float", "default": 3.0, "min": 0.0,
                             "max": 1000.0,
                             "label": "Minimum upload/download ratio"},
        "cooldown_seconds": {"type": "int", "default": 300, "min": 0,
                             "max": 86400, "label": "Alert cooldown (seconds)"},
    }

    def __init__(self, config=None):
        super().__init__(config)
        # Sliding windows as deques with running byte totals, so each
        # packet costs O(1) instead of rescanning the whole window:
        # key -> [deque[(ts, bytes)], total_bytes, packet_count]
        self._out: dict = {}
        self._in: dict = {}
        self._host_out: dict = {}
        self._last_alert: dict = {}

    @staticmethod
    def _add(store: dict, key, now: float, size: int, window: float):
        entry = store.get(key)
        if entry is None:
            entry = store[key] = [deque(), 0]
        events, total = entry
        cutoff = now - window
        while events and events[0][0] < cutoff:
            total -= events.popleft()[1]
        events.append((now, size))
        total += size
        entry[1] = total
        return total, len(events)

    @staticmethod
    def _total(store: dict, key, now: float, window: float) -> int:
        entry = store.get(key)
        if entry is None:
            return 0
        events, total = entry
        cutoff = now - window
        while events and events[0][0] < cutoff:
            total -= events.popleft()[1]
        entry[1] = total
        return total

    def check(self, packet: dict) -> list[dict]:
        size = int(packet.get("payload_length") or 0)
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if size == 0 or not src or not dst:
            return []
        now = float(packet["ts"])
        cfg = self.config
        window = cfg["window_seconds"]
        direction = packet.get("direction")

        if direction == "inbound":
            self._add(self._in, (dst, src), now, size, window)
            return []
        if direction != "outbound":
            return []

        outbound, packet_count = self._add(
            self._out, (src, dst), now, size, window)
        inbound = self._total(self._in, (src, dst), now, window)
        ratio = outbound / inbound if inbound else None
        # Per-host total across destinations (slow drip to many hosts).
        host_total, _ = self._add(self._host_out, src, now, size, window)

        pair_hit = (outbound >= cfg["bytes_threshold"]
                    and (ratio is None or ratio >= cfg["min_upload_ratio"]))
        host_hit = host_total >= 2 * cfg["bytes_threshold"]
        if not pair_hit and not host_hit:
            return []
        key = f"exfiltration:{src}:{dst if pair_hit else 'all'}"
        if now - self._last_alert.get(key, -1e18) < cfg["cooldown_seconds"]:
            return []
        self._last_alert[key] = now
        observed_bytes = outbound if pair_hit else host_total
        ratio_text = ("no return traffic observed" if ratio is None
                      else f"upload/download ratio {ratio:.1f}:1")
        return [make_alert(
            self.name,
            f"Suspicious outbound transfer: {src} -> {dst}",
            "high", 0.65, packet,
            reason=(f"{src} sent {observed_bytes / 1048576:.2f} MB of "
                    f"payload to external destinations in {window}s "
                    f"({ratio_text}). This is suspicious transfer "
                    "behaviour, not proof of theft."),
            evidence={"outbound_bytes": outbound,
                      "inbound_bytes": inbound,
                      "upload_download_ratio": (round(ratio, 2)
                                                if ratio is not None
                                                else None),
                      "packets": packet_count,
                      "host_total_outbound_bytes": host_total,
                      "dst_port": packet.get("dst_port"),
                      "protocol": packet.get("protocol")},
            observed=f"{observed_bytes} bytes out, {ratio_text}",
            threshold=(f">= {cfg['bytes_threshold']} bytes in {window}s "
                       f"and ratio >= {cfg['min_upload_ratio']}"),
            dedup_key=key, mitre=self.mitre,
            recommendations=[
                "Identify the destination (owner, reputation) and the process on the source host.",
                "Check for approved backup/sync jobs at that time.",
                "Preserve host logs and consider isolating the host if unexplained.",
            ])]
