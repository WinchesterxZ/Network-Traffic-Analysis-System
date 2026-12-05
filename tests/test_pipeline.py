"""Integration: packet -> parse -> detect -> store -> alert -> notify."""
import time
from unittest.mock import MagicMock, patch

from conftest import BASE_TS, syn


def test_pipeline_end_to_end(context):
    items = [{"packet": syn(dport=port, sport=40000 + port, seq=port,
                            ts=BASE_TS + port),
              "source": "pcap", "interface": "", "session_id": None}
             for port in range(1, 25)]
    result = context.pipeline.process_batch(items)
    assert result["packets"] == 24
    assert result["alerts"] == 1
    alerts = context.db.query_alerts({})
    assert alerts["total"] == 1
    assert alerts["items"][0]["source"] == "pcap"  # labelled offline
    assert context.db.query_packets({"source": "pcap"})["total"] == 24
    assert context.db.query_packets({"source": "live"})["total"] == 0


def test_notification_webhook_success_and_failure(context, monkeypatch):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example.invalid/x")
    settings = context.settings()
    settings["notifications"].update(
        {"slack_enabled": True, "min_severity": "low"})
    context.update_settings(settings)

    fake_response = MagicMock()
    fake_response.status = 200
    fake_response.__enter__ = lambda s: fake_response
    fake_response.__exit__ = lambda s, *a: False
    with patch("urllib.request.urlopen", return_value=fake_response):
        result = context.alerts.send_test("slack")
    assert result["status"] == "sent"

    with patch("urllib.request.urlopen", side_effect=OSError("boom")):
        result = context.alerts.send_test("slack")
    assert result["status"] == "failed"

    deliveries = context.db.list_notifications()
    assert [d["status"] for d in deliveries[:2]] == ["failed", "sent"]
    # The secret URL must not appear in delivery records.
    assert all("hooks.example" not in (d["detail"] or "")
               for d in deliveries)


def test_notification_skipped_without_webhook(context, monkeypatch):
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    result = context.alerts.send_test("discord")
    assert result["status"] == "skipped"


def test_notification_includes_detailed_packet_info(context, monkeypatch):
    import json
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example.invalid/x")
    settings = context.settings()
    settings["notifications"].update(
        {"slack_enabled": True, "min_severity": "low"})
    context.update_settings(settings)

    captured_payloads = []
    fake_response = MagicMock()
    fake_response.status = 200
    fake_response.__enter__ = lambda s: fake_response
    fake_response.__exit__ = lambda s, *a: False

    def fake_urlopen(req, timeout=5):
        captured_payloads.append(json.loads(req.data.decode("utf-8")))
        return fake_response

    items = [{"packet": syn(dport=port, sport=40000 + port, seq=port,
                            ts=BASE_TS + port),
              "source": "pcap", "interface": "", "session_id": None}
             for port in range(1, 25)]
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        result = context.pipeline.process_batch(items)
    assert result["alerts"] == 1
    assert len(captured_payloads) == 1
    text = captured_payloads[0]["text"]
    assert "Protocol: TCP" in text
    assert "192.168.1.50" in text
    assert "Observed:" in text
    assert "MITRE ATT&CK: T1046" in text
    assert "Evidence:" in text
    assert "Packet [" in text


def test_desktop_notification_windows_dispatch(context):
    with patch("platform.system", return_value="Windows"), \
         patch("subprocess.run") as mock_run:
        result = context.alerts.send_test("desktop")
    assert result["status"] == "sent"
    assert mock_run.called
    cmd = mock_run.call_args[0][0]
    assert cmd[0] == "powershell" and "-EncodedCommand" in cmd


def test_capture_invalid_interface(context):
    from nta.capture.engine import CaptureError
    try:
        context.capture.start_live("definitely-not-an-interface-xyz")
        raise AssertionError("expected CaptureError")
    except CaptureError as exc:
        assert "not found" in str(exc)
    assert context.capture.status()["state"] in ("idle", "error")


def test_live_capture_loopback(context):
    """Real capture on loopback with real TCP traffic we generate.

    Skips cleanly where capture privileges are unavailable; in the
    development VM (root + CAP_NET_RAW) it runs for real.
    """
    import socket
    import threading

    from scapy.all import conf

    from nta.capture.engine import CaptureError
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.listen(5)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.recv(1024)
            conn.sendall(b"pong")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        status = context.capture.start_live(conf.loopback_name, f"tcp port {port}")
    except CaptureError as exc:
        server.close()
        import pytest
        pytest.skip(f"live capture unavailable here: {exc}")
    assert status["state"] == "running"
    try:
        for i in range(3):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                c.sendall(f"nta-live-test-{i}".encode())
                c.recv(1024)
            time.sleep(0.1)
        deadline = time.time() + 8
        found = 0
        while time.time() < deadline:
            found = context.db.query_packets({"source": "live"})["total"]
            if found >= 5:
                break
            time.sleep(0.25)
    finally:
        context.capture.stop()
        server.close()
    assert found >= 5, f"expected live packets on {conf.loopback_name}, found {found}"
