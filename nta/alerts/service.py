"""Alert persistence, de-duplication and notification delivery.

Notifications are disabled by default. Slack/Discord webhook URLs are
read from environment variables at send time and are never stored,
returned by the API, or written to logs. Every delivery attempt is
recorded with its outcome so failures are visible in Settings.
"""
from __future__ import annotations

import base64
import json
import platform
import subprocess
import urllib.error
import urllib.request

from .. import config as app_config

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _endpoint(ip: str | None, port: int | None) -> str:
    if not ip:
        return "-"
    return f"{ip}:{port}" if port is not None else str(ip)


def format_alert_message(alert: dict, packet: dict | None = None) -> str:
    """Format an alert with packet and evidence metadata for webhooks."""
    lines = [
        f"[{alert['severity'].upper()}] {alert['title']}",
        alert.get("reason", ""),
        (f"Protocol: {alert.get('protocol') or '-'}  "
         f"Source: {_endpoint(alert.get('src_ip'), alert.get('src_port'))}  "
         f"Destination: {_endpoint(alert.get('dst_ip'), alert.get('dst_port'))}"),
    ]
    if alert.get("observed") or alert.get("threshold"):
        lines.append(
            f"Observed: {alert.get('observed') or '-'} "
            f"(threshold: {alert.get('threshold') or '-'})")
    mitre = alert.get("mitre") or {}
    if mitre.get("id"):
        lines.append(f"MITRE ATT&CK: {mitre['id']} {mitre.get('name', '')}".strip())
    evidence = alert.get("evidence") or {}
    if evidence:
        parts = []
        for k, v in list(evidence.items())[:6]:
            val = ", ".join(map(str, v[:8])) if isinstance(v, list) else v
            parts.append(f"{k}={val}")
        lines.append("Evidence: " + "; ".join(parts))
    if packet:
        lines.append(
            f"Packet [{packet.get('uid', '')}]: {packet.get('summary', '')} "
            f"({packet.get('length', 0)} B, payload {packet.get('payload_length', 0)} B)")
    return "\n".join(line for line in lines if line)


class AlertService:
    def __init__(self, db, settings_provider, event_broker=None):
        self.db = db
        self._settings = settings_provider  # callable returning settings dict
        self.events = event_broker

    def handle(self, alert: dict, cooldown_seconds: int) -> tuple[int, bool]:
        """Store (or merge) an alert. Notify only on first creation."""
        alert_id, created = self.db.upsert_alert(alert, cooldown_seconds)
        stored = self.db.get_alert(alert_id)
        if created:
            self._notify(stored)
        if self.events is not None:
            self.events.publish("alert", stored)
        return alert_id, created

    # -- notifications ---------------------------------------------------
    def _notify(self, alert: dict) -> None:
        settings = self._settings().get("notifications", {})
        min_sev = SEVERITY_ORDER.get(settings.get("min_severity", "high"), 2)
        if SEVERITY_ORDER.get(alert["severity"], 0) < min_sev:
            return
        packet = None
        uids = alert.get("packet_uids") or []
        if uids:
            packet = self.db.get_packet(uids[-1])
        text = format_alert_message(alert, packet)
        if settings.get("slack_enabled"):
            self._send_webhook(alert["id"], "slack", {"text": text})
        if settings.get("discord_enabled"):
            self._send_webhook(alert["id"], "discord",
                               {"content": text[:2000]})
        if settings.get("desktop_enabled"):
            self._send_desktop(alert)

    def _send_webhook(self, alert_id, channel, payload) -> str:
        url = app_config.webhook_url(channel)
        if not url:
            self.db.record_notification(
                alert_id, channel, "skipped",
                f"{channel.upper()}_WEBHOOK_URL is not set")
            return "skipped"
        try:
            request = urllib.request.Request(
                url, data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                status = response.status
            outcome = "sent" if 200 <= status < 300 else "failed"
            self.db.record_notification(alert_id, channel, outcome,
                                        f"HTTP {status}")
            return outcome
        except Exception as exc:  # never let a webhook break detection
            # Deliberately do not include the URL: it contains a secret.
            self.db.record_notification(alert_id, channel, "failed",
                                        type(exc).__name__)
            return "failed"

    def _send_desktop(self, alert: dict) -> str:
        title = f"NTA alert ({alert['severity']})"
        src = _endpoint(alert.get("src_ip"), alert.get("src_port"))
        dst = _endpoint(alert.get("dst_ip"), alert.get("dst_port"))
        proto = alert.get("protocol") or ""
        detail = f"{proto} {src} -> {dst}".strip() if (alert.get("src_ip") or alert.get("dst_ip")) else ""
        body = f"{alert['title']}\n{detail}" if detail else alert["title"]
        try:
            system = platform.system()
            if system == "Linux":
                subprocess.run(["notify-send", title, body],
                               timeout=3, check=True,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            elif system == "Darwin":
                subprocess.run(
                    ["osascript", "-e",
                     f'display notification {json.dumps(body)} '
                     f'with title {json.dumps(title)}'],
                    timeout=3, check=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif system == "Windows":
                t_b64 = base64.b64encode(title[:64].encode("utf-8")).decode("ascii")
                b_b64 = base64.b64encode(body[:250].encode("utf-8")).decode("ascii")
                ps = (
                    "Add-Type -AssemblyName System.Windows.Forms;"
                    "Add-Type -AssemblyName System.Drawing;"
                    "$t=[System.Text.Encoding]::UTF8.GetString("
                    f"[Convert]::FromBase64String('{t_b64}'));"
                    "$b=[System.Text.Encoding]::UTF8.GetString("
                    f"[Convert]::FromBase64String('{b_b64}'));"
                    "$n=New-Object System.Windows.Forms.NotifyIcon;"
                    "$n.Icon=[System.Drawing.SystemIcons]::Warning;"
                    "$n.BalloonTipTitle=$t;$n.BalloonTipText=$b;"
                    "$n.Visible=$true;$n.ShowBalloonTip(4000);"
                    "Start-Sleep -Milliseconds 300;$n.Dispose()"
                )
                enc = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
                subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive",
                     "-EncodedCommand", enc],
                    timeout=5, check=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                self.db.record_notification(
                    alert["id"], "desktop", "skipped",
                    "Desktop notifications are not supported on this OS")
                return "skipped"
            self.db.record_notification(alert["id"], "desktop", "sent", "")
            return "sent"
        except Exception as exc:
            self.db.record_notification(alert["id"], "desktop", "failed",
                                        type(exc).__name__)
            return "failed"

    def send_test(self, channel: str) -> dict:
        """Send a test message on one channel and report the outcome."""
        if channel in ("slack", "discord"):
            payload = ({"text": "NTA test notification. Webhook delivery works."}
                       if channel == "slack" else
                       {"content": "NTA test notification. Webhook delivery works."})
            outcome = self._send_webhook(None, channel, payload)
        elif channel == "desktop":
            outcome = self._send_desktop(
                {"id": None, "severity": "low",
                 "title": "NTA test notification"})
        else:
            raise ValueError("channel must be slack, discord or desktop")
        return {"channel": channel, "status": outcome}
