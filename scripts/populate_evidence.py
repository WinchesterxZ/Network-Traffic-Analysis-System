#!/usr/bin/env python3
"""Populate a running NTA instance with the labelled test fixtures
and record the detection outcome as evidence JSON.

Usage: python scripts/populate_evidence.py [base-url]
"""
import http.cookiejar
import json
import pathlib
import re
import sys
import time
import urllib.request
import uuid

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5055"
ROOT = pathlib.Path(__file__).resolve().parent.parent

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar))
html = opener.open(BASE + "/").read().decode()
CSRF = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def call(method, path, data=None, ctype="application/json"):
    request = urllib.request.Request(
        BASE + path, method=method, data=data,
        headers={"Content-Type": ctype, "X-CSRF-Token": CSRF})
    with opener.open(request) as response:
        return response.status, json.loads(response.read() or b"{}")


def upload(path: pathlib.Path):
    boundary = "----nta" + uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; "
            f"name=\"file\"; filename=\"{path.name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode() \
        + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    status, _ = call("POST", "/api/captures/upload", body,
                     f"multipart/form-data; boundary={boundary}")
    assert status == 202, status
    for _ in range(120):
        _, state = call("GET", "/api/capture/status")
        if state["state"] == "idle":
            return state
        time.sleep(0.5)
    raise SystemExit("import did not finish in time")


def main():
    _, payload = call("GET", "/api/settings")
    settings = payload["settings"]
    settings["network"]["gateway_ip"] = "192.168.1.1"
    call("PUT", "/api/settings", json.dumps(settings).encode())

    fixtures = ROOT / "evidence" / "capture-results"
    upload(fixtures / "test-fixture-normal.pcap")
    _, alerts = call("GET", "/api/alerts")
    normal_alerts = alerts["total"]

    upload(fixtures / "test-fixture-attacks.pcap")
    _, alerts = call("GET", "/api/alerts?page_size=50")
    _, overview = call("GET", "/api/stats/overview?range_minutes=0")
    result = {
        "note": "Synthetic test fixtures imported through the offline "
                "PCAP path; every packet/alert is labelled source=pcap.",
        "alerts_after_normal_fixture": normal_alerts,
        "alerts_after_attacks_fixture": alerts["total"],
        "alerts": [{"detector": a["detector"], "severity": a["severity"],
                    "title": a["title"], "source": a["source"],
                    "observed": a["observed"],
                    "threshold": a["threshold"]}
                   for a in alerts["items"]],
        "total_packets": overview["total_packets"],
        "total_bytes": overview["total_bytes"],
        "protocol_counts": overview["protocol_counts"],
        "packets_by_source": overview["packets_by_source"],
    }
    out = ROOT / "evidence" / "detection-results" / "fixture-detection.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
