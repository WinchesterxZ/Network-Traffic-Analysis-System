"""Shared detector plumbing.

Every detector receives parsed packet records (see
nta/parsers/packet_parser.py) and returns zero or more alert dicts.
Detectors keep their own sliding-window state and use the *packet*
timestamp, not wall-clock time, so live capture and offline PCAP
analysis behave identically.

Each detector declares a CONFIG_SCHEMA. The schema drives three things:
default values, API validation, and the Detection Rules page in the UI,
so the three can never drift apart.
"""
from __future__ import annotations


class ConfigError(ValueError):
    pass


def make_alert(detector: str, title: str, severity: str, confidence: float,
               packet: dict, reason: str, evidence: dict,
               observed: str, threshold: str, dedup_key: str,
               mitre: dict | None = None,
               recommendations: list | None = None,
               src_ip=None, dst_ip=None, src_port=None, dst_port=None,
               protocol=None) -> dict:
    return {
        "detector": detector,
        "title": title,
        "severity": severity,            # low | medium | high | critical
        "confidence": round(float(confidence), 2),
        "ts": packet.get("ts"),
        "src_ip": src_ip if src_ip is not None else packet.get("src_ip"),
        "dst_ip": dst_ip if dst_ip is not None else packet.get("dst_ip"),
        "src_port": src_port if src_port is not None else packet.get("src_port"),
        "dst_port": dst_port if dst_port is not None else packet.get("dst_port"),
        "protocol": protocol or packet.get("protocol"),
        "reason": reason,
        "evidence": evidence,
        "observed": observed,
        "threshold": threshold,
        "rule": detector,
        "mitre": mitre or {},
        "recommendations": recommendations or [],
        "dedup_key": dedup_key,
        "packet_uids": [packet.get("uid")] if packet.get("uid") else [],
        "source": packet.get("source", "live"),
    }


class BaseDetector:
    name = "base"
    title = "Base detector"
    description = ""
    how_it_works = ""
    false_positives = ""
    mitre: dict = {}
    CONFIG_SCHEMA: dict = {}

    def __init__(self, config: dict | None = None):
        self.config = self.validate_config(config or {})

    @classmethod
    def defaults(cls) -> dict:
        return {key: spec["default"] for key, spec in cls.CONFIG_SCHEMA.items()}

    @classmethod
    def validate_config(cls, config: dict) -> dict:
        """Merge `config` over defaults, rejecting unknown keys and
        out-of-range values with a message the UI can display."""
        if not isinstance(config, dict):
            raise ConfigError(f"{cls.name}: configuration must be an object.")
        unknown = set(config) - set(cls.CONFIG_SCHEMA)
        if unknown:
            raise ConfigError(
                f"{cls.name}: unknown setting(s): {', '.join(sorted(unknown))}.")
        clean = {}
        for key, spec in cls.CONFIG_SCHEMA.items():
            value = config.get(key, spec["default"])
            kind = spec["type"]
            if kind == "bool":
                value = bool(value)
            elif kind == "int":
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    raise ConfigError(f"{cls.name}.{key} must be a whole number.")
                if not spec["min"] <= value <= spec["max"]:
                    raise ConfigError(
                        f"{cls.name}.{key} must be between "
                        f"{spec['min']} and {spec['max']}.")
            elif kind == "float":
                try:
                    value = float(value)
                except (TypeError, ValueError):
                    raise ConfigError(f"{cls.name}.{key} must be a number.")
                if not spec["min"] <= value <= spec["max"]:
                    raise ConfigError(
                        f"{cls.name}.{key} must be between "
                        f"{spec['min']} and {spec['max']}.")
            elif kind == "int_list":
                if not isinstance(value, list):
                    raise ConfigError(f"{cls.name}.{key} must be a list.")
                cleaned = []
                for item in value:
                    try:
                        number = int(item)
                    except (TypeError, ValueError):
                        raise ConfigError(
                            f"{cls.name}.{key} entries must be whole numbers.")
                    if not spec["min"] <= number <= spec["max"]:
                        raise ConfigError(
                            f"{cls.name}.{key} entries must be between "
                            f"{spec['min']} and {spec['max']}.")
                    cleaned.append(number)
                value = sorted(set(cleaned))
            clean[key] = value
        return clean

    @property
    def enabled(self) -> bool:
        return bool(self.config.get("enabled", True))

    def check(self, packet: dict) -> list[dict]:
        raise NotImplementedError

    def describe(self) -> dict:
        """Metadata for the Detection Rules page / API."""
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "how_it_works": self.how_it_works,
            "false_positives": self.false_positives,
            "mitre": self.mitre,
            "config": self.config,
            "defaults": self.defaults(),
            "schema": self.CONFIG_SCHEMA,
        }


def prune_window(events: list, now: float, window: float) -> list:
    """Keep events (tuples whose first item is a timestamp) inside the
    sliding window ending at `now`."""
    cutoff = now - window
    return [e for e in events if e[0] >= cutoff]
