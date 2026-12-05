"""Packet processing pipeline: parse -> classify -> detect -> store -> alert.

This is the single path every packet takes, whether it came from a
live interface or an imported PCAP file. The `source` label travels
with the record so offline traffic is never presented as live.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from .. import config as app_config
from ..parsers import parse_packet


class Pipeline:
    def __init__(self, db, detection_engine, alert_service,
                 settings_provider):
        self.db = db
        self.detectors = detection_engine
        self.alerts = alert_service
        self._settings = settings_provider
        self._lock = threading.Lock()
        self.processed_packets = 0
        self.processed_bytes = 0
        self.parse_errors = 0
        self.alerts_created = 0
        # (wall-clock second, packets, bytes) for rate calculation
        self._rate_buckets: deque = deque(maxlen=30)

    def process_batch(self, items: list[dict]) -> dict:
        """items: [{packet, source, interface, session_id}, ...]"""
        settings = self._settings()
        networks = app_config.internal_network_objects(settings)
        store_preview = settings["capture"].get("store_payload_preview", False)
        records, pending_alerts = [], []
        for item in items:
            try:
                record = parse_packet(
                    item["packet"], source=item.get("source", "live"),
                    interface=item.get("interface", ""),
                    session_id=item.get("session_id"),
                    store_payload_preview=store_preview)
            except Exception:
                with self._lock:
                    self.parse_errors += 1
                continue
            record["direction"] = app_config.classify_direction(
                record.get("src_ip"), record.get("dst_ip"), networks)
            records.append(record)
            for alert in self.detectors.check(record):
                cooldown = self.detectors.detectors[alert["detector"]] \
                    .config.get("cooldown_seconds", 300)
                pending_alerts.append((alert, cooldown))
        self.db.insert_packets(records)
        created = 0
        for alert, cooldown in pending_alerts:
            _id, was_created = self.alerts.handle(alert, cooldown)
            created += 1 if was_created else 0
        total_bytes = sum(r["length"] for r in records)
        with self._lock:
            self.processed_packets += len(records)
            self.processed_bytes += total_bytes
            self.alerts_created += created
            second = int(time.time())
            if self._rate_buckets and self._rate_buckets[-1][0] == second:
                s, p, b = self._rate_buckets[-1]
                self._rate_buckets[-1] = (s, p + len(records),
                                          b + total_bytes)
            else:
                self._rate_buckets.append((second, len(records), total_bytes))
        return {"packets": len(records), "bytes": total_bytes,
                "alerts": created}

    def rates(self, window_seconds: int = 5) -> dict:
        """Packets/second and bits/second over the recent window,
        measured from actually processed packets."""
        now = time.time()
        with self._lock:
            buckets = [b for b in self._rate_buckets
                       if b[0] > now - window_seconds]
        packets = sum(b[1] for b in buckets)
        byte_count = sum(b[2] for b in buckets)
        span = min(window_seconds, max(1.0, now - buckets[0][0] + 1)) \
            if buckets else window_seconds
        return {"packets_per_second": round(packets / span, 2),
                "bits_per_second": round(byte_count * 8 / span, 2)}

    def counters(self) -> dict:
        with self._lock:
            return {"processed_packets": self.processed_packets,
                    "processed_bytes": self.processed_bytes,
                    "parse_errors": self.parse_errors,
                    "alerts_created": self.alerts_created,
                    "detector_errors": dict(self.detectors.errors)}
