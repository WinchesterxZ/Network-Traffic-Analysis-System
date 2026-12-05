import io
import time

from scapy.utils import wrpcap

from conftest import BASE_TS, dns_query, syn


def test_pages_load(client):
    for path in ("/", "/traffic", "/alerts", "/analysis", "/rules",
                 "/captures", "/settings"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert b"Network Traffic Analysis" in response.data


def test_csrf_required_for_writes(context):
    from nta.app import create_app
    raw_client = create_app(context).test_client()
    response = raw_client.post("/api/capture/stop", json={})
    assert response.status_code == 403


def test_settings_validation_and_persistence(client, context):
    settings = client.get("/api/settings").json["settings"]
    settings["network"]["internal_networks"] = ["not-a-cidr"]
    response = client.put("/api/settings", json=settings)
    assert response.status_code == 400
    assert "Invalid network" in response.json["error"]

    settings["network"]["internal_networks"] = ["192.168.1.0/24"]
    settings["network"]["gateway_ip"] = "192.168.1.1"
    response = client.put("/api/settings", json=settings)
    assert response.status_code == 200
    assert context.db.get_setting("settings")["network"]["gateway_ip"] \
        == "192.168.1.1"


def test_rules_update_and_reset(client):
    rules = client.get("/api/rules").json["rules"]
    assert {r["name"] for r in rules} == {
        "port_scan", "arp_spoof", "dns_tunnel", "exfiltration",
        "brute_force"}
    config = next(r for r in rules if r["name"] == "port_scan")["config"]
    config["distinct_ports"] = 2  # below minimum
    assert client.put("/api/rules/port_scan", json=config).status_code == 400
    config["distinct_ports"] = 25
    response = client.put("/api/rules/port_scan", json=config)
    assert response.status_code == 200
    assert response.json["config"]["distinct_ports"] == 25
    response = client.post("/api/rules/port_scan/reset", json={})
    assert response.json["config"]["distinct_ports"] == 15


def test_pcap_upload_analyse_and_export(client, tmp_path):
    packets = [syn(dport=port, sport=40000 + port, seq=port,
                   ts=BASE_TS + port) for port in range(1, 25)]
    packets.append(dns_query("www.example.com", ts=BASE_TS + 100))
    pcap_path = tmp_path / "fixture-scan.pcap"
    wrpcap(str(pcap_path), packets)

    with open(pcap_path, "rb") as handle:
        response = client.post(
            "/api/captures/upload",
            data={"file": (handle, "fixture-scan.pcap")},
            content_type="multipart/form-data")
    assert response.status_code == 202

    deadline = time.time() + 15
    while time.time() < deadline:
        status = client.get("/api/capture/status").json
        if status["state"] == "idle":
            break
        time.sleep(0.25)
    assert status["state"] == "idle", status

    packets_api = client.get("/api/packets?source=pcap").json
    assert packets_api["total"] == 25
    alerts = client.get("/api/alerts").json
    assert alerts["total"] == 1
    assert alerts["items"][0]["detector"] == "port_scan"
    assert alerts["items"][0]["source"] == "pcap"

    csv_export = client.get("/api/alerts/export?format=csv")
    assert csv_export.status_code == 200
    assert b"port_scan" in csv_export.data
    json_export = client.get("/api/alerts/export?format=json")
    assert json_export.status_code == 200
    assert b"Possible port scan" in json_export.data

    alert_id = alerts["items"][0]["id"]
    response = client.patch(f"/api/alerts/{alert_id}",
                            json={"status": "investigating"})
    assert response.json["status"] == "investigating"


def test_upload_rejects_bad_files(client):
    response = client.post(
        "/api/captures/upload",
        data={"file": (io.BytesIO(b"not a pcap"), "evil.pcap")},
        content_type="multipart/form-data")
    assert response.status_code == 400
    response = client.post(
        "/api/captures/upload",
        data={"file": (io.BytesIO(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20),
                       "evil.exe")},
        content_type="multipart/form-data")
    assert response.status_code == 400


def test_upload_conflict_leaves_no_capture(client, context, monkeypatch):
    from nta.capture.engine import CaptureError

    def reject_import(path, display_name):
        raise CaptureError("Capture is already importing. Stop it first.")

    monkeypatch.setattr(context.capture, "import_pcap", reject_import)
    pcap_header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
    for _ in range(2):
        response = client.post(
            "/api/captures/upload",
            data={"file": (io.BytesIO(pcap_header), "retry.pcap")},
            content_type="multipart/form-data")
        assert response.status_code == 409
    assert client.get("/api/captures").json["files"] == []
    assert list(context.captures_dir.iterdir()) == []


def test_auth_token_mode(context, monkeypatch):
    monkeypatch.setenv("NTA_AUTH_TOKEN", "test-token-123")
    from nta.app import create_app
    secured = create_app(context).test_client()
    assert secured.get("/api/stats/overview").status_code == 401
    assert secured.get("/").status_code == 302  # redirect to login
    response = secured.get(
        "/api/stats/overview",
        headers={"Authorization": "Bearer test-token-123"})
    assert response.status_code == 200
    response = secured.post("/login", data={"token": "wrong"})
    assert b"Incorrect token" in response.data
    response = secured.post("/login", data={"token": "خاطئ"})
    assert b"Incorrect token" in response.data
    for destination, expected in (("/traffic", "/traffic"),
                                  ("//example.org", "/")):
        response = secured.post("/login", query_string={"next": destination},
                                data={"token": "test-token-123"})
        assert response.status_code == 302
        assert response.location == expected
