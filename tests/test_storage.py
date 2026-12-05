from conftest import BASE_TS, record, syn
from nta.storage import Database


def make_alert(ts=BASE_TS, dedup="port_scan:1.2.3.4:5.6.7.8"):
    return {
        "detector": "port_scan", "title": "Possible port scan",
        "severity": "high", "confidence": 0.85, "ts": ts,
        "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "src_port": 40000,
        "dst_port": 80, "protocol": "TCP", "reason": "many ports",
        "evidence": {"ports": [22, 80]}, "observed": "20 ports",
        "threshold": ">= 15", "mitre": {"id": "T1046"},
        "recommendations": ["check"], "dedup_key": dedup,
        "packet_uids": ["abc"], "source": "live",
    }


def test_packet_insert_query_and_filters(tmp_path):
    db = Database(tmp_path / "t.db")
    records = [record(syn(dport=port, ts=BASE_TS + port))
               for port in (22, 80, 443)]
    db.insert_packets(records)
    assert db.query_packets({})["total"] == 3
    assert db.query_packets({"port": 443})["total"] == 1
    assert db.query_packets({"protocol": "TCP"})["total"] == 3
    assert db.query_packets({"protocol": "DNS"})["total"] == 0
    page = db.query_packets({}, page=2, page_size=2)
    assert len(page["items"]) == 1 and page["total"] == 3
    detail = db.get_packet(records[0]["uid"])
    assert detail["layers"] and detail["hex_preview"]
    db.close()


def test_alert_dedup_merge_and_cooldown(tmp_path):
    db = Database(tmp_path / "t.db")
    first_id, created = db.upsert_alert(make_alert(), cooldown_seconds=300)
    assert created
    again_id, created = db.upsert_alert(
        make_alert(ts=BASE_TS + 60), cooldown_seconds=300)
    assert not created and again_id == first_id
    merged = db.get_alert(first_id)
    assert merged["occurrence_count"] == 2
    assert merged["last_seen"] == BASE_TS + 60
    # After the cooldown a fresh alert is created.
    new_id, created = db.upsert_alert(
        make_alert(ts=BASE_TS + 1000), cooldown_seconds=300)
    assert created and new_id != first_id
    db.close()


def test_alerts_only_merge_within_the_same_capture_source(context):
    db = context.db
    live_id, _ = db.upsert_alert(make_alert(), cooldown_seconds=300)
    pcap = {**make_alert(ts=BASE_TS + 1), "source": "pcap"}
    pcap_id, created = db.upsert_alert(pcap, cooldown_seconds=300)
    assert created and pcap_id != live_id

    merged_id, created = db.upsert_alert(
        make_alert(ts=BASE_TS + 2), cooldown_seconds=300)
    assert not created and merged_id == live_id
    assert db.get_alert(live_id)["occurrence_count"] == 2
    assert db.get_alert(pcap_id)["occurrence_count"] == 1


def test_alert_status_and_filters(tmp_path):
    db = Database(tmp_path / "t.db")
    alert_id, _ = db.upsert_alert(make_alert(), cooldown_seconds=300)
    assert db.update_alert_status(alert_id, "investigating")
    assert db.query_alerts({"status": "investigating"})["total"] == 1
    assert db.query_alerts({"severity": "low"})["total"] == 0
    db.close()


def test_settings_persist(tmp_path):
    db = Database(tmp_path / "t.db")
    db.set_setting("settings", {"capture": {"interface": "eth0"}})
    db.close()
    reopened = Database(tmp_path / "t.db")
    assert reopened.get_setting("settings")["capture"]["interface"] == "eth0"
    reopened.close()


def test_retention_prune(tmp_path):
    db = Database(tmp_path / "t.db")
    import time
    now = time.time()
    records = [record(syn(dport=80, ts=now - 30 * 86400)),
               record(syn(dport=81, ts=now))]
    db.insert_packets(records)
    # Age retention is based on when a packet was stored, so historical
    # PCAP imports are not pruned immediately. Simulate an old row.
    with db._lock:
        db._conn.execute(
            "UPDATE packets SET stored_at = ? WHERE dst_port = 80",
            (now - 30 * 86400,))
        db._conn.commit()
    removed = db.prune({"packet_days": 7, "max_packets": 50000,
                        "alert_days": 90})
    assert removed["packets_by_age"] == 1
    assert db.query_packets({})["total"] == 1
    db.close()


def test_overview_aggregates(tmp_path):
    db = Database(tmp_path / "t.db")
    db.insert_packets([record(syn(dport=80)), record(syn(dport=443))])
    overview = db.overview()
    assert overview["total_packets"] == 2
    assert overview["protocol_counts"] == {"TCP": 2}
    assert overview["top_sources"][0]["ip"] == "192.168.1.50"
    db.close()
