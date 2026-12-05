"""Regression checks for capture lifecycle and dashboard API errors."""
import io
import json
import queue
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import Ether, IP, UDP
from scapy.utils import wrpcap

from nta.app import create_app
from nta.context import AppContext


class DashboardReliabilityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.context = AppContext(data_dir=Path(folder.name))
        self.addCleanup(self.context.shutdown)
        app = create_app(self.context)
        app.testing = True
        self.client = app.test_client()
        response = self.client.get("/api/csrf")
        self.client.environ_base["HTTP_X_CSRF_TOKEN"] = response.json["csrf_token"]

    def test_event_stream_sends_idle_heartbeat_and_unsubscribes(self):
        broker = self.context.events
        with patch.object(queue.Queue, "get", side_effect=queue.Empty):
            response = self.client.get("/api/events", buffered=False)
            try:
                stream = iter(response.response)
                self.assertIn(b"event: hello", next(stream))
                event = next(stream).decode()
                self.assertTrue(event.startswith("event: capture\ndata: "))
                self.assertEqual(json.loads(event.split("data: ", 1)[1])["state"], "idle")
            finally:
                response.close()
        self.assertEqual(broker.subscriber_count, 0)

    def test_invalid_capture_and_settings_requests_return_json_errors(self):
        for method, path, body in (
            ("POST", "/api/capture/start", ["invalid"]),
            ("POST", "/api/capture/start", {"record_pcap": "false"}),
            ("PUT", "/api/settings", {"network": []}),
            ("PUT", "/api/settings", {"retention": []}),
            ("PUT", "/api/settings", {"notifications": []}),
            ("POST", "/api/rules/unknown/reset", {}),
        ):
            with self.subTest(method=method, path=path, body=body):
                response = self.client.open(path, method=method, json=body)
                self.assertEqual(response.status_code, 400)
                self.assertIn("error", response.json)

    def test_live_controls_leave_offline_import_in_progress(self):
        entered = threading.Event()
        release = threading.Event()

        class PausedReader:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def __iter__(self):
                entered.set()
                if not release.wait(timeout=5):
                    raise TimeoutError("Test did not release the PCAP reader")
                return iter(())

        with patch("nta.capture.engine.PcapReader", return_value=PausedReader()):
            self.context.capture.import_pcap(Path("test.pcap"), "test.pcap")
            try:
                self.assertTrue(entered.wait(timeout=3))
                session_id = self.context.capture.status()["session_id"]
                for command in ("stop", "restart"):
                    response = self.client.post(f"/api/capture/{command}")
                    self.assertEqual(response.status_code, 409)
                status = self.context.capture.status()
                self.assertEqual(status["state"], "importing")
                self.assertEqual(status["session_id"], session_id)
            finally:
                release.set()
            self.context.capture._import_thread.join(timeout=3)
        self.assertEqual(self.context.capture.status()["state"], "idle")
        self.assertEqual(self.context.db.list_sessions()[0]["status"], "finished")

    def test_missing_npcap_reports_error_without_opening_a_session(self):
        with patch("nta.capture.engine.sys", SimpleNamespace(platform="win32")), \
                patch("nta.capture.engine.conf", SimpleNamespace(use_pcap=False)), \
                patch("nta.capture.engine.list_interfaces", return_value=[]):
            response = self.client.post("/api/capture/start", json={})
        self.assertEqual(response.status_code, 409)
        self.assertIn("Npcap is unavailable", response.json["error"])
        self.assertEqual(self.context.capture.status()["state"], "error")
        self.assertEqual(self.context.db.list_sessions(), [])

    def test_real_pcap_upload_uses_offline_source(self):
        fixture = self.context.data_dir / "test-fixture-normal.pcap"
        frame = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                 IP(src="192.0.2.1", dst="192.0.2.2") / UDP())
        wrpcap(str(fixture), [frame])
        response = self.client.post(
            "/api/captures/upload",
            data={"file": (io.BytesIO(fixture.read_bytes()), fixture.name)})
        self.assertEqual(response.status_code, 202)
        deadline = time.monotonic() + 15
        while self.context.capture.status()["state"] == "importing":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertEqual(self.context.capture.status()["state"], "idle")
        self.assertGreater(self.client.get("/api/packets?source=pcap").json["total"], 0)
        self.assertEqual(self.client.get("/api/packets?source=live").json["total"], 0)

    def test_packet_limit_is_enforced_after_each_batch(self):
        settings = self.context.settings()
        settings["retention"]["max_packets"] = 1000
        self.context.update_settings(settings)
        frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP() / UDP()
        for start, stop in ((0, 1100), (1100, 1130)):
            items = []
            for index in range(start, stop):
                packet = frame.copy()
                packet.time = 1_700_000_000 + index
                items.append({"packet": packet, "source": "pcap"})
            result = self.context.pipeline.process_batch(items)
            self.assertEqual(result["packets"], stop - start)
            stored = self.context.db.query_packets({}, page=5, page_size=200)
            self.assertEqual(stored["total"], 1000)
            self.assertEqual(stored["items"][-1]["ts"], 1_700_000_000 + stop - 1000)

    def add_alert(self, key, timestamp):
        alert_id, _ = self.context.db.upsert_alert({
            "detector": "test", "title": "Retention test", "severity": "low",
            "confidence": 1.0, "ts": timestamp, "reason": "", "evidence": {},
            "observed": "", "threshold": "", "dedup_key": key, "source": "pcap",
        }, 0)
        return alert_id

    def test_alert_limit_prunes_closed_alerts_before_open_alerts(self):
        settings = self.context.settings()
        settings["retention"]["max_alerts"] = 100
        self.context.update_settings(settings)
        now = time.time()
        ids = [self.add_alert(str(index), now) for index in range(100)]
        self.context.db.update_alert_status(ids[-1], "resolved")

        new_id = self.add_alert("newest", now)
        self.assertEqual(self.context.db.query_alerts({})["total"], 100)
        self.assertIsNone(self.context.db.get_alert(ids[-1]))
        self.assertIsNotNone(self.context.db.get_alert(ids[0]))
        self.assertIsNotNone(self.context.db.get_alert(new_id))

        newest_id = self.add_alert("historical-import", now - 365 * 86400)
        self.assertEqual(self.context.db.query_alerts({})["total"], 100)
        self.assertIsNone(self.context.db.get_alert(ids[0]))
        self.assertIsNotNone(self.context.db.get_alert(newest_id))

    def test_idle_capture_worker_prunes_expired_packets_and_closed_alerts(self):
        db = self.context.db
        now = time.time()
        expired = now - 100 * 86400
        db.insert_packets([
            {"uid": "expired", "ts": expired, "timestamp": "old", "length": 64},
            {"uid": "recent-import", "ts": expired, "timestamp": "old", "length": 64},
        ])
        closed_id = self.add_alert("expired-closed", expired)
        active_id = self.add_alert("active", expired)
        db.update_alert_status(closed_id, "resolved")
        with db._lock, db._conn:
            db._conn.execute("UPDATE packets SET stored_at=? WHERE uid='expired'",
                             (expired,))
            db._next_age_prune = 0

        deadline = time.monotonic() + 3
        while db.get_packet("expired") is not None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertEqual(self.context.capture.status()["state"], "idle")
        self.assertIsNone(db.get_alert(closed_id))
        self.assertIsNotNone(db.get_alert(active_id))
        self.assertIsNotNone(db.get_packet("recent-import"))
