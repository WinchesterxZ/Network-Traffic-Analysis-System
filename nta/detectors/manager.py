"""Detection engine: owns the five detector modules, applies operator
configuration, and runs each enabled detector over every packet.

A failing detector must never stop capture, so exceptions are caught,
counted, and surfaced in the engine status instead of propagating.
"""
from __future__ import annotations

import threading

from .arp_spoof import ArpSpoofDetector
from .brute_force import BruteForceDetector
from .dns_tunnel import DnsTunnelDetector
from .exfiltration import ExfiltrationDetector
from .port_scan import PortScanDetector

DETECTOR_CLASSES = {
    "port_scan": PortScanDetector,
    "arp_spoof": ArpSpoofDetector,
    "dns_tunnel": DnsTunnelDetector,
    "exfiltration": ExfiltrationDetector,
    "brute_force": BruteForceDetector,
}


class DetectionEngine:
    def __init__(self, configs: dict | None = None,
                 trusted_arp_mappings: dict | None = None,
                 gateway_ip: str = ""):
        self._lock = threading.Lock()
        self.errors: dict[str, int] = {}
        self._build(configs or {}, trusted_arp_mappings or {}, gateway_ip)

    def _build(self, configs, trusted, gateway_ip):
        self.detectors = {}
        for name, cls in DETECTOR_CLASSES.items():
            if name == "arp_spoof":
                self.detectors[name] = cls(configs.get(name),
                                           trusted_mappings=trusted,
                                           gateway_ip=gateway_ip)
            else:
                self.detectors[name] = cls(configs.get(name))

    def reconfigure(self, configs: dict, trusted_arp_mappings=None,
                    gateway_ip=""):
        """Apply new detector configuration. Detector state (windows,
        ARP table) resets, which is the documented behaviour when rules
        change mid-capture."""
        with self._lock:
            self._build(configs, trusted_arp_mappings or {}, gateway_ip)

    def check(self, packet: dict) -> list[dict]:
        alerts = []
        with self._lock:
            detectors = list(self.detectors.values())
        for detector in detectors:
            if not detector.enabled:
                continue
            try:
                alerts.extend(detector.check(packet))
            except Exception:
                self.errors[detector.name] = self.errors.get(detector.name, 0) + 1
        return alerts

    def describe_all(self) -> list[dict]:
        with self._lock:
            return [d.describe() for d in self.detectors.values()]

    def configs(self) -> dict:
        with self._lock:
            return {name: dict(d.config)
                    for name, d in self.detectors.items()}
