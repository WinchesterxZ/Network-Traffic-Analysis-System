"""SQLite persistence for packets, alerts, capture sessions, settings
and notification deliveries.

One connection guarded by a lock (the capture worker writes, Flask
threads read). WAL mode keeps readers from blocking the writer. All
queries are parameterised; filter values are never interpolated into
SQL. Retention pruning bounds growth.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT UNIQUE NOT NULL,
    session_id INTEGER,
    source TEXT NOT NULL,               -- live | pcap
    interface TEXT NOT NULL DEFAULT '',
    ts REAL NOT NULL,
    timestamp TEXT NOT NULL,
    length INTEGER NOT NULL,
    payload_length INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL,
    transport TEXT NOT NULL DEFAULT '',
    src_ip TEXT, dst_ip TEXT,
    src_mac TEXT, dst_mac TEXT,
    src_port INTEGER, dst_port INTEGER,
    ttl INTEGER,
    tcp_flags TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT 'unknown',
    summary TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    layers_json TEXT NOT NULL DEFAULT '[]',
    hex_preview TEXT NOT NULL DEFAULT '',
    hex_scope TEXT NOT NULL DEFAULT 'headers',
    ascii_preview TEXT NOT NULL DEFAULT '',
    stored_at REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);
CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol);
CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src_ip);
CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst_ip);
CREATE INDEX IF NOT EXISTS idx_packets_source ON packets(source);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detector TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',  -- new|investigating|resolved|false_positive
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    src_ip TEXT, dst_ip TEXT,
    src_port INTEGER, dst_port INTEGER,
    protocol TEXT,
    reason TEXT NOT NULL DEFAULT '',
    evidence_json TEXT NOT NULL DEFAULT '{}',
    observed TEXT NOT NULL DEFAULT '',
    threshold TEXT NOT NULL DEFAULT '',
    mitre_json TEXT NOT NULL DEFAULT '{}',
    recommendations_json TEXT NOT NULL DEFAULT '[]',
    dedup_key TEXT NOT NULL,
    packet_uids_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, last_seen);

CREATE TABLE IF NOT EXISTS capture_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,                  -- live | pcap
    interface TEXT NOT NULL DEFAULT '',
    bpf_filter TEXT NOT NULL DEFAULT '',
    file_name TEXT NOT NULL DEFAULT '',
    started_at REAL NOT NULL,
    ended_at REAL,
    packet_count INTEGER NOT NULL DEFAULT 0,
    byte_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running',  -- running|finished|error
    error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS capture_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_name TEXT NOT NULL,
    stored_name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,                  -- recorded | imported
    size_bytes INTEGER NOT NULL DEFAULT 0,
    packet_count INTEGER,
    created_at REAL NOT NULL,
    session_id INTEGER
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    channel TEXT NOT NULL,               -- slack | discord | desktop
    status TEXT NOT NULL,                -- sent | failed | skipped
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
"""

ALERT_STATUSES = ("new", "investigating", "resolved", "false_positive")
RETENTION_INTERVAL_SECONDS = 60


def _alert_row(row: sqlite3.Row) -> dict:
    item = dict(row)
    item["evidence"] = json.loads(item.pop("evidence_json") or "{}")
    item["mitre"] = json.loads(item.pop("mitre_json") or "{}")
    item["recommendations"] = json.loads(item.pop("recommendations_json") or "[]")
    item["packet_uids"] = json.loads(item.pop("packet_uids_json") or "[]")
    return item


def _packet_row(row: sqlite3.Row, full: bool = False) -> dict:
    item = dict(row)
    item["details"] = json.loads(item.pop("details_json") or "{}")
    if full:
        item["layers"] = json.loads(item.pop("layers_json") or "[]")
    else:
        item.pop("layers_json", None)
        item.pop("hex_preview", None)
        item.pop("ascii_preview", None)
    return item


class Database:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._retention: dict | None = None
        self._next_age_prune = 0.0
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
            columns = [r["name"] for r in self._conn.execute(
                "PRAGMA table_info(packets)")]
            if "stored_at" not in columns:
                self._conn.execute(
                    "ALTER TABLE packets ADD COLUMN stored_at"
                    " REAL NOT NULL DEFAULT 0")
                self._conn.execute(
                    "UPDATE packets SET stored_at = ?", (time.time(),))
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_packets_stored_at ON packets(stored_at)")
            self._conn.commit()

    def close(self):
        with self._lock:
            self._conn.close()

    # -- settings ------------------------------------------------------
    def get_setting(self, key: str, default=None):
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM settings WHERE key = ?", (key,)
            ).fetchone()
        return json.loads(row["value_json"]) if row else default

    def set_setting(self, key: str, value) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings(key, value_json) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                (key, json.dumps(value)))
            self._conn.commit()

    # -- capture sessions / files --------------------------------------
    def start_session(self, kind, interface="", bpf_filter="", file_name=""):
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO capture_sessions(kind, interface, bpf_filter,"
                " file_name, started_at) VALUES(?,?,?,?,?)",
                (kind, interface, bpf_filter, file_name, time.time()))
            self._conn.commit()
            return cur.lastrowid

    def finish_session(self, session_id, packet_count, byte_count,
                       status="finished", error=""):
        if session_id is None:
            return
        with self._lock:
            self._conn.execute(
                "UPDATE capture_sessions SET ended_at=?, packet_count=?,"
                " byte_count=?, status=?, error=? WHERE id=?",
                (time.time(), packet_count, byte_count, status, error,
                 session_id))
            self._conn.commit()

    def list_sessions(self, limit=50):
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM capture_sessions ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(r) for r in rows]

    def add_capture_file(self, file_name, stored_name, kind, size_bytes,
                         packet_count=None, session_id=None):
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO capture_files(file_name, stored_name, kind,"
                " size_bytes, packet_count, created_at, session_id)"
                " VALUES(?,?,?,?,?,?,?)",
                (file_name, stored_name, kind, size_bytes, packet_count,
                 time.time(), session_id))
            self._conn.commit()
            return cur.lastrowid

    def list_capture_files(self):
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM capture_files ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def get_capture_file(self, file_id):
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM capture_files WHERE id = ?",
                (file_id,)).fetchone()
        return dict(row) if row else None

    def delete_capture_file(self, file_id):
        with self._lock:
            self._conn.execute("DELETE FROM capture_files WHERE id = ?",
                               (file_id,))
            self._conn.commit()

    # -- packets ---------------------------------------------------------
    def insert_packets(self, records: list[dict]) -> None:
        if not records:
            return
        stored_at = time.time()
        rows = [(
            r["uid"], r.get("session_id"), r.get("source", "live"),
            r.get("interface", ""), r["ts"], r["timestamp"], r["length"],
            r.get("payload_length", 0), r.get("protocol", "OTHER"),
            r.get("transport", ""), r.get("src_ip"), r.get("dst_ip"),
            r.get("src_mac"), r.get("dst_mac"), r.get("src_port"),
            r.get("dst_port"), r.get("ttl"), r.get("tcp_flags", ""),
            r.get("direction", "unknown"), r.get("summary", ""),
            json.dumps(r.get("details", {})),
            json.dumps(r.get("layers", [])),
            r.get("hex_preview", ""), r.get("hex_scope", "headers"),
            r.get("ascii_preview", ""), stored_at,
        ) for r in records]
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT OR IGNORE INTO packets(uid, session_id, source,"
                " interface, ts, timestamp, length, payload_length,"
                " protocol, transport, src_ip, dst_ip, src_mac, dst_mac,"
                " src_port, dst_port, ttl, tcp_flags, direction, summary,"
                " details_json, layers_json, hex_preview, hex_scope,"
                " ascii_preview, stored_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows)
            if self._retention is not None:
                self._prune_packet_count(self._retention["max_packets"])

    def query_packets(self, filters: dict, page=1, page_size=50):
        where, params = self._packet_where(filters)
        page = max(1, page)
        page_size = min(max(1, page_size), 200)
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM packets {where}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"SELECT * FROM packets {where} ORDER BY ts DESC, id DESC"
                " LIMIT ? OFFSET ?",
                params + [page_size, (page - 1) * page_size]).fetchall()
        return {"items": [_packet_row(r) for r in rows], "total": total,
                "page": page, "page_size": page_size}

    @staticmethod
    def _packet_where(filters):
        clauses, params = [], []
        if filters.get("protocol"):
            clauses.append("protocol = ?")
            params.append(filters["protocol"])
        if filters.get("source"):
            clauses.append("source = ?")
            params.append(filters["source"])
        if filters.get("src_ip"):
            clauses.append("src_ip = ?")
            params.append(filters["src_ip"])
        if filters.get("dst_ip"):
            clauses.append("dst_ip = ?")
            params.append(filters["dst_ip"])
        if filters.get("port"):
            clauses.append("(src_port = ? OR dst_port = ?)")
            params += [filters["port"], filters["port"]]
        if filters.get("from_ts") is not None:
            clauses.append("ts >= ?")
            params.append(filters["from_ts"])
        if filters.get("to_ts") is not None:
            clauses.append("ts <= ?")
            params.append(filters["to_ts"])
        if filters.get("search"):
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR summary LIKE ?"
                           " OR details_json LIKE ?)")
            term = f"%{filters['search']}%"
            params += [term, term, term, term]
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    def get_packet(self, uid: str):
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM packets WHERE uid = ?", (uid,)).fetchone()
        return _packet_row(row, full=True) if row else None

    # -- alerts ----------------------------------------------------------
    def upsert_alert(self, alert: dict, cooldown_seconds: int):
        """Insert a new alert, or merge into a recent open alert with the
        same dedup key and capture source. Returns (alert_id, created_bool)."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT id, last_seen, occurrence_count, packet_uids_json"
                " FROM alerts WHERE dedup_key = ? AND source = ?"
                " AND status IN ('new', 'investigating')"
                " ORDER BY last_seen DESC LIMIT 1",
                (alert["dedup_key"], alert["source"])).fetchone()
            if row and alert["ts"] - row["last_seen"] <= max(cooldown_seconds, 0) \
                    and cooldown_seconds > 0:
                uids = json.loads(row["packet_uids_json"] or "[]")
                for uid in alert.get("packet_uids", []):
                    if uid not in uids:
                        uids.append(uid)
                self._conn.execute(
                    "UPDATE alerts SET last_seen=?, occurrence_count=?,"
                    " evidence_json=?, observed=?, packet_uids_json=?"
                    " WHERE id=?",
                    (alert["ts"], row["occurrence_count"] + 1,
                     json.dumps(alert["evidence"]), alert["observed"],
                     json.dumps(uids[-20:]), row["id"]))
                return row["id"], False
            cur = self._conn.execute(
                "INSERT INTO alerts(detector, title, severity, confidence,"
                " first_seen, last_seen, src_ip, dst_ip, src_port, dst_port,"
                " protocol, reason, evidence_json, observed, threshold,"
                " mitre_json, recommendations_json, dedup_key,"
                " packet_uids_json, source)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (alert["detector"], alert["title"], alert["severity"],
                 alert["confidence"], alert["ts"], alert["ts"],
                 alert.get("src_ip"), alert.get("dst_ip"),
                 alert.get("src_port"), alert.get("dst_port"),
                 alert.get("protocol"), alert["reason"],
                 json.dumps(alert["evidence"]), alert["observed"],
                 alert["threshold"], json.dumps(alert.get("mitre", {})),
                 json.dumps(alert.get("recommendations", [])),
                 alert["dedup_key"],
                 json.dumps(alert.get("packet_uids", [])),
                 alert.get("source", "live")))
            if self._retention is not None:
                self._prune_alert_count(self._retention["max_alerts"])
            return cur.lastrowid, True

    def query_alerts(self, filters: dict, page=1, page_size=50):
        clauses, params = [], []
        if filters.get("severity"):
            clauses.append("severity = ?")
            params.append(filters["severity"])
        if filters.get("detector"):
            clauses.append("detector = ?")
            params.append(filters["detector"])
        if filters.get("status"):
            clauses.append("status = ?")
            params.append(filters["status"])
        if filters.get("source"):
            clauses.append("source = ?")
            params.append(filters["source"])
        if filters.get("search"):
            clauses.append("(title LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?"
                           " OR reason LIKE ?)")
            term = f"%{filters['search']}%"
            params += [term] * 4
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        page = max(1, page)
        page_size = min(max(1, page_size), 500)
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM alerts {where}", params
            ).fetchone()["c"]
            rows = self._conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen DESC"
                " LIMIT ? OFFSET ?",
                params + [page_size, (page - 1) * page_size]).fetchall()
        return {"items": [_alert_row(r) for r in rows], "total": total,
                "page": page, "page_size": page_size}

    def get_alert(self, alert_id: int):
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?",
                                     (alert_id,)).fetchone()
        return _alert_row(row) if row else None

    def update_alert_status(self, alert_id: int, status: str) -> bool:
        if status not in ALERT_STATUSES:
            raise ValueError(f"status must be one of {ALERT_STATUSES}")
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (status, alert_id))
            self._conn.commit()
            return cur.rowcount > 0

    # -- notifications ---------------------------------------------------
    def record_notification(self, alert_id, channel, status, detail=""):
        with self._lock:
            self._conn.execute(
                "INSERT INTO notifications(alert_id, channel, status,"
                " detail, created_at) VALUES(?,?,?,?,?)",
                (alert_id, channel, status, detail[:300], time.time()))
            self._conn.commit()

    def list_notifications(self, limit=50):
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM notifications ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(r) for r in rows]

    # -- aggregates --------------------------------------------------------
    def overview(self, since_ts: float | None = None) -> dict:
        where, params = "", []
        if since_ts is not None:
            where, params = "WHERE ts >= ?", [since_ts]
        with self._lock:
            totals = self._conn.execute(
                f"SELECT COUNT(*) AS packets, COALESCE(SUM(length),0) AS bytes"
                f" FROM packets {where}", params).fetchone()
            protocols = self._conn.execute(
                f"SELECT protocol, COUNT(*) AS c FROM packets {where}"
                " GROUP BY protocol ORDER BY c DESC", params).fetchall()
            top_src = self._conn.execute(
                f"SELECT src_ip AS ip, COUNT(*) AS packets,"
                f" SUM(length) AS bytes FROM packets {where}"
                + (" AND" if where else " WHERE")
                + " src_ip IS NOT NULL GROUP BY src_ip"
                  " ORDER BY packets DESC LIMIT 10", params).fetchall()
            top_dst = self._conn.execute(
                f"SELECT dst_ip AS ip, COUNT(*) AS packets,"
                f" SUM(length) AS bytes FROM packets {where}"
                + (" AND" if where else " WHERE")
                + " dst_ip IS NOT NULL GROUP BY dst_ip"
                  " ORDER BY packets DESC LIMIT 10", params).fetchall()
            sources = self._conn.execute(
                "SELECT source, COUNT(*) AS c FROM packets GROUP BY source"
            ).fetchall()
            alert_counts = self._conn.execute(
                "SELECT severity, COUNT(*) AS c FROM alerts"
                " WHERE status IN ('new','investigating')"
                " GROUP BY severity").fetchall()
            recent_alerts = self._conn.execute(
                "SELECT * FROM alerts ORDER BY last_seen DESC LIMIT 10"
            ).fetchall()
        return {
            "total_packets": totals["packets"],
            "total_bytes": totals["bytes"],
            "protocol_counts": {r["protocol"]: r["c"] for r in protocols},
            "top_sources": [dict(r) for r in top_src],
            "top_destinations": [dict(r) for r in top_dst],
            "packets_by_source": {r["source"]: r["c"] for r in sources},
            "active_alerts_by_severity": {r["severity"]: r["c"]
                                          for r in alert_counts},
            "recent_alerts": [_alert_row(r) for r in recent_alerts],
        }

    def max_packet_ts(self):
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(ts) AS m FROM packets").fetchone()
        return row["m"]

    def traffic_series(self, since_ts: float, bucket_seconds: int):
        with self._lock:
            rows = self._conn.execute(
                "SELECT CAST(ts / ? AS INTEGER) * ? AS bucket,"
                " COUNT(*) AS packets, SUM(length) AS bytes"
                " FROM packets WHERE ts >= ? GROUP BY bucket"
                " ORDER BY bucket",
                (bucket_seconds, bucket_seconds, since_ts)).fetchall()
        return [dict(r) for r in rows]

    def analysis(self) -> dict:
        with self._lock:
            hosts = self._conn.execute(
                "SELECT ip, SUM(packets) AS packets, SUM(bytes) AS bytes,"
                " MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen"
                " FROM ("
                "  SELECT src_ip AS ip, COUNT(*) AS packets,"
                "   SUM(length) AS bytes, MIN(ts) AS first_seen,"
                "   MAX(ts) AS last_seen FROM packets"
                "   WHERE src_ip IS NOT NULL GROUP BY src_ip"
                "  UNION ALL"
                "  SELECT dst_ip, COUNT(*), SUM(length), MIN(ts), MAX(ts)"
                "   FROM packets WHERE dst_ip IS NOT NULL GROUP BY dst_ip"
                " ) GROUP BY ip ORDER BY packets DESC LIMIT 100").fetchall()
            flows = self._conn.execute(
                "SELECT src_ip, dst_ip, src_port, dst_port, protocol,"
                " direction, COUNT(*) AS packets, SUM(length) AS bytes,"
                " MIN(ts) AS first_seen, MAX(ts) AS last_seen"
                " FROM packets WHERE src_ip IS NOT NULL"
                " GROUP BY src_ip, dst_ip, src_port, dst_port, protocol"
                " ORDER BY bytes DESC LIMIT 100").fetchall()
            directions = self._conn.execute(
                "SELECT direction, COUNT(*) AS packets, SUM(length) AS bytes"
                " FROM packets GROUP BY direction").fetchall()
            protocols = self._conn.execute(
                "SELECT protocol, COUNT(*) AS packets, SUM(length) AS bytes"
                " FROM packets GROUP BY protocol ORDER BY packets DESC"
            ).fetchall()
            pairs = self._conn.execute(
                "SELECT src_ip, dst_ip, COUNT(*) AS packets,"
                " SUM(length) AS bytes FROM packets"
                " WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL"
                " GROUP BY src_ip, dst_ip ORDER BY packets DESC LIMIT 50"
            ).fetchall()
        return {
            "observed_hosts": [dict(r) for r in hosts],
            "flows": [dict(r) for r in flows],
            "directions": [dict(r) for r in directions],
            "protocols": [dict(r) for r in protocols],
            "top_pairs": [dict(r) for r in pairs],
        }

    # -- retention ---------------------------------------------------------
    def _prune_packet_count(self, limit: int) -> int:
        count = self._conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
        if count <= limit:
            return 0
        return self._conn.execute(
            "DELETE FROM packets WHERE id IN"
            " (SELECT id FROM packets ORDER BY ts ASC, id ASC LIMIT ?)",
            (count - limit,),
        ).rowcount

    def _prune_alert_count(self, limit: int) -> int:
        count = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if count <= limit:
            return 0
        return self._conn.execute(
            "DELETE FROM alerts WHERE id IN"
            " (SELECT id FROM alerts ORDER BY"
            " CASE WHEN status IN ('resolved','false_positive') THEN 0 ELSE 1 END,"
            " id ASC LIMIT ?)",
            (count - limit,),
        ).rowcount

    def _prune_by_age(self, retention: dict) -> dict:
        now = time.time()
        packets = self._conn.execute(
            "DELETE FROM packets WHERE stored_at > 0 AND stored_at < ?",
            (now - retention["packet_days"] * 86400,),
        ).rowcount
        alerts = self._conn.execute(
            "DELETE FROM alerts WHERE last_seen < ?"
            " AND status IN ('resolved','false_positive')",
            (now - retention["alert_days"] * 86400,),
        ).rowcount
        return {"packets_by_age": packets, "alerts_by_age": alerts}

    def prune_due(self) -> None:
        with self._lock:
            if self._retention is None or time.monotonic() < self._next_age_prune:
                return
            self._next_age_prune = time.monotonic() + RETENTION_INTERVAL_SECONDS
            with self._conn:
                self._prune_by_age(self._retention)

    def prune(self, retention: dict, *, enforce_limits: bool = False) -> dict:
        with self._lock, self._conn:
            removed = self._prune_by_age(retention)
            packets_by_count = self._prune_packet_count(retention["max_packets"])
            if packets_by_count:
                removed["packets_by_count"] = packets_by_count
            if "max_alerts" in retention:
                alerts_by_count = self._prune_alert_count(retention["max_alerts"])
                if alerts_by_count:
                    removed["alerts_by_count"] = alerts_by_count
            self._conn.commit()
            if enforce_limits:
                self._retention = dict(retention)
                self._next_age_prune = time.monotonic() + RETENTION_INTERVAL_SECONDS
        return removed

    def counts(self) -> dict:
        with self._lock:
            return {
                table: self._conn.execute(
                    f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]
                for table in ("packets", "alerts", "capture_sessions")
            }
