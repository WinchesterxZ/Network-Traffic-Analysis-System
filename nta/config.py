"""Application configuration: built-in defaults, environment overrides,
and validation for settings that operators may change from the web UI.

Secrets (webhook URLs, auth token) are read from environment variables
only. They are never stored in the database or returned by the API.
"""
from __future__ import annotations

import ipaddress
import os
from copy import deepcopy
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Defaults. Detector thresholds live with each detector module (see
# nta/detectors/*.py, CONFIG_SCHEMA); these are application-level settings.
# ---------------------------------------------------------------------------
DEFAULT_SETTINGS: dict = {
    "capture": {
        "interface": "",            # empty = Scapy default interface
        "bpf_filter": "",           # e.g. "tcp or udp or arp"
        "record_pcap": False,       # also write live traffic to a .pcap file
        "queue_size": 10000,        # bounded producer/consumer queue
        "store_payload_preview": False,  # store first 128 payload bytes (redacted)
    },
    "network": {
        # Traffic direction (inbound/outbound) is decided against these
        # ranges. Defaults are the RFC 1918 private ranges plus loopback.
        "internal_networks": ["10.0.0.0/8", "172.16.0.0/12",
                              "192.168.0.0/16", "127.0.0.0/8"],
        "gateway_ip": "",           # optional; enables gateway-MAC alerting
        "trusted_arp_mappings": {},  # {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}
    },
    "retention": {
        "max_packets": 50000,       # oldest packets are pruned beyond this
        "max_alerts": 10000,
        "packet_days": 7,
        "alert_days": 90,
    },
    "notifications": {
        # Webhook URLs come from SLACK_WEBHOOK_URL / DISCORD_WEBHOOK_URL
        # environment variables. These toggles only enable/disable sending.
        "slack_enabled": False,
        "discord_enabled": False,
        "desktop_enabled": False,
        "min_severity": "high",     # low | medium | high | critical
    },
}

SEVERITIES = ["low", "medium", "high", "critical"]


def data_dir() -> Path:
    path = Path(os.environ.get("NTA_DATA_DIR", BASE_DIR / "data"))
    (path / "captures").mkdir(parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    return Path(os.environ.get("NTA_DB_PATH", data_dir() / "nta.db"))


def host_port() -> tuple[str, int]:
    return (os.environ.get("NTA_HOST", "127.0.0.1"),
            int(os.environ.get("NTA_PORT", "5000")))


def auth_token() -> str:
    """Optional shared token. Required in practice when binding beyond
    localhost; app.py refuses a non-local bind without it unless the
    operator explicitly sets NTA_ALLOW_INSECURE_BIND=1."""
    return os.environ.get("NTA_AUTH_TOKEN", "")


def webhook_url(channel: str) -> str:
    return os.environ.get(f"{channel.upper()}_WEBHOOK_URL", "")


def merge_settings(stored: dict | None) -> dict:
    """Deep-merge operator settings stored in SQLite over the defaults."""
    result = deepcopy(DEFAULT_SETTINGS)
    if not stored:
        return result
    for section, values in stored.items():
        if section in result and isinstance(values, dict):
            result[section].update(values)
    return result


class SettingsError(ValueError):
    pass


def validate_settings(candidate: dict) -> dict:
    """Validate a full settings dict coming from the API. Returns a clean
    copy containing only known keys; raises SettingsError with a message
    the UI can show verbatim."""
    if not isinstance(candidate, dict):
        raise SettingsError("Settings must be an object.")
    clean = merge_settings(None)
    for section in clean:
        if not isinstance(candidate.get(section, {}), dict):
            raise SettingsError(f"{section} settings must be an object.")

    cap = candidate.get("capture", {})
    clean["capture"]["interface"] = str(cap.get("interface", ""))[:128]
    bpf = str(cap.get("bpf_filter", ""))
    if len(bpf) > 512:
        raise SettingsError("BPF filter is too long (max 512 characters).")
    clean["capture"]["bpf_filter"] = bpf
    clean["capture"]["record_pcap"] = bool(cap.get("record_pcap", False))
    clean["capture"]["store_payload_preview"] = bool(
        cap.get("store_payload_preview", False))
    queue_size = _int_in_range(cap.get("queue_size", 10000), "queue_size",
                               100, 100000)
    clean["capture"]["queue_size"] = queue_size

    net = candidate.get("network", {})
    networks = net.get("internal_networks", [])
    if not isinstance(networks, list) or not networks:
        raise SettingsError("Provide at least one internal network (CIDR).")
    parsed = []
    for item in networks:
        try:
            parsed.append(str(ipaddress.ip_network(str(item), strict=False)))
        except ValueError:
            raise SettingsError(f"Invalid network range: {item!r}. "
                                "Use CIDR form, for example 192.168.1.0/24.")
    clean["network"]["internal_networks"] = parsed
    gateway = str(net.get("gateway_ip", "")).strip()
    if gateway:
        try:
            gateway = str(ipaddress.ip_address(gateway))
        except ValueError:
            raise SettingsError(f"Invalid gateway IP address: {gateway!r}.")
    clean["network"]["gateway_ip"] = gateway
    trusted = net.get("trusted_arp_mappings", {})
    if not isinstance(trusted, dict):
        raise SettingsError("trusted_arp_mappings must be an object.")
    clean_trusted = {}
    for ip, mac in trusted.items():
        try:
            ipaddress.ip_address(str(ip))
        except ValueError:
            raise SettingsError(f"Invalid IP in trusted ARP mappings: {ip!r}.")
        mac = str(mac).strip().lower()
        parts = mac.split(":")
        if len(parts) != 6 or any(len(p) != 2 for p in parts):
            raise SettingsError(f"Invalid MAC address: {mac!r}.")
        try:
            int(mac.replace(":", ""), 16)
        except ValueError:
            raise SettingsError(f"Invalid MAC address: {mac!r}.")
        clean_trusted[str(ip)] = mac
    clean["network"]["trusted_arp_mappings"] = clean_trusted

    ret = candidate.get("retention", {})
    clean["retention"]["max_packets"] = _int_in_range(
        ret.get("max_packets", 50000), "max_packets", 1000, 1000000)
    clean["retention"]["max_alerts"] = _int_in_range(
        ret.get("max_alerts", 10000), "max_alerts", 100, 100000)
    clean["retention"]["packet_days"] = _int_in_range(
        ret.get("packet_days", 7), "packet_days", 1, 365)
    clean["retention"]["alert_days"] = _int_in_range(
        ret.get("alert_days", 90), "alert_days", 1, 3650)

    notif = candidate.get("notifications", {})
    for key in ("slack_enabled", "discord_enabled", "desktop_enabled"):
        clean["notifications"][key] = bool(notif.get(key, False))
    min_sev = str(notif.get("min_severity", "high")).lower()
    if min_sev not in SEVERITIES:
        raise SettingsError("min_severity must be low, medium, high or critical.")
    clean["notifications"]["min_severity"] = min_sev
    return clean


def _int_in_range(value, name: str, lo: int, hi: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise SettingsError(f"{name} must be a whole number.")
    if not lo <= number <= hi:
        raise SettingsError(f"{name} must be between {lo} and {hi}.")
    return number


def internal_network_objects(settings: dict) -> list:
    nets = []
    for item in settings.get("network", {}).get("internal_networks", []):
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets


def classify_direction(src_ip, dst_ip, networks: list) -> str:
    """Return internal->external / external->internal / internal / external /
    unknown, based on the configured internal ranges."""
    def is_internal(ip):
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return any(addr in net for net in networks if net.version == addr.version)

    src_in, dst_in = is_internal(src_ip), is_internal(dst_ip)
    if src_in is None or dst_in is None:
        return "unknown"
    if src_in and not dst_in:
        return "outbound"
    if dst_in and not src_in:
        return "inbound"
    return "internal" if src_in else "external"
