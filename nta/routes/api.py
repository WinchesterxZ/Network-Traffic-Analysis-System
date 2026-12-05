"""JSON API for the NTA web interface.

All state-changing endpoints require a CSRF token header (or Bearer
auth when NTA_AUTH_TOKEN is configured). Errors are JSON with a plain
message the UI can show directly.
"""
from __future__ import annotations

import csv
import io
import json
import queue
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import (Blueprint, Response, current_app, jsonify, request,
                   send_from_directory)
from werkzeug.utils import secure_filename

from .. import config as app_config
from ..capture import list_interfaces
from ..capture.engine import CaptureError
from ..detectors.base import ConfigError
from ..storage.db import ALERT_STATUSES

api = Blueprint("api", __name__, url_prefix="/api")

PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
               b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
               b"\x0a\x0d\x0d\x0a")  # pcap (both endians, ns variant), pcapng
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def ctx():
    return current_app.extensions["nta"]


def error(message, status=400):
    return jsonify({"error": message}), status


def json_object():
    if not request.data and not request.is_json:
        return {}
    return request.get_json(silent=True)


def _int_arg(name, default, lo, hi):
    try:
        return min(max(int(request.args.get(name, default)), lo), hi)
    except (TypeError, ValueError):
        return default


def _ts_arg(name):
    raw = request.args.get(name)
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


@api.route("/health")
def health():
    return jsonify({"status": "ok", "capture": ctx().capture.status()["state"],
                    "counts": ctx().db.counts()})


@api.route("/csrf")
def csrf():
    from flask import session
    return jsonify({"csrf_token": session.get("csrf_token", "")})


@api.route("/interfaces")
def interfaces():
    return jsonify({"interfaces": list_interfaces()})


# -- capture control -------------------------------------------------------
@api.route("/capture/status")
def capture_status():
    return jsonify(ctx().capture.status())


@api.route("/capture/start", methods=["POST"])
def capture_start():
    body = json_object()
    if not isinstance(body, dict):
        return error("Expected a JSON object.")
    settings = ctx().settings()["capture"]
    interface = body.get("interface", settings["interface"])
    bpf = body.get("bpf_filter", settings["bpf_filter"])
    record = body.get("record_pcap", settings["record_pcap"])
    if not isinstance(interface, str) or len(interface) > 128:
        return error("Interface must be a string of up to 128 characters.")
    if not isinstance(bpf, str) or not isinstance(record, bool):
        return error("BPF filter must be a string and record_pcap must be a boolean.")
    if len(bpf) > 512:
        return error("BPF filter is too long (max 512 characters).")
    try:
        return jsonify(ctx().capture.start_live(interface, bpf, record))
    except CaptureError as exc:
        return error(str(exc), 409)


@api.route("/capture/stop", methods=["POST"])
def capture_stop():
    try:
        return jsonify(ctx().capture.stop())
    except CaptureError as exc:
        return error(str(exc), 409)


@api.route("/capture/restart", methods=["POST"])
def capture_restart():
    try:
        return jsonify(ctx().capture.restart())
    except CaptureError as exc:
        return error(str(exc), 409)


# -- statistics --------------------------------------------------------------
@api.route("/stats/overview")
def stats_overview():
    range_minutes = _int_arg("range_minutes", 60, 0, 60 * 24 * 30)
    since = time.time() - range_minutes * 60 if range_minutes else None
    overview = ctx().db.overview(since)
    if range_minutes:
        series_since = time.time() - range_minutes * 60
    else:
        # All stored data: anchor the chart to the newest packet so
        # imported historical captures still draw a series.
        newest = ctx().db.max_packet_ts() or time.time()
        series_since = newest - 60 * 60
    bucket = 5 if (range_minutes or 60) <= 15 else \
        30 if (range_minutes or 60) <= 120 else 300
    overview["traffic_series"] = ctx().db.traffic_series(series_since, bucket)
    overview["bucket_seconds"] = bucket
    overview["capture"] = ctx().capture.status()
    return jsonify(overview)


@api.route("/analysis/summary")
def analysis_summary():
    return jsonify(ctx().db.analysis())


# -- packets -------------------------------------------------------------------
@api.route("/packets")
def packets():
    port = request.args.get("port")
    try:
        port = int(port) if port else None
        if port is not None and not 0 <= port <= 65535:
            return error("port must be between 0 and 65535.")
    except ValueError:
        return error("port must be a whole number.")
    filters = {
        "protocol": request.args.get("protocol") or None,
        "source": request.args.get("source") or None,
        "src_ip": request.args.get("src_ip") or None,
        "dst_ip": request.args.get("dst_ip") or None,
        "port": port,
        "search": (request.args.get("search") or "")[:128] or None,
        "from_ts": _ts_arg("from"),
        "to_ts": _ts_arg("to"),
    }
    return jsonify(ctx().db.query_packets(
        filters, page=_int_arg("page", 1, 1, 100000),
        page_size=_int_arg("page_size", 50, 1, 200)))


@api.route("/packets/<uid>")
def packet_detail(uid):
    packet = ctx().db.get_packet(uid)
    if packet is None:
        return error("Packet not found. It may have been pruned by "
                     "retention settings.", 404)
    return jsonify(packet)


# -- alerts ----------------------------------------------------------------------
def _alert_filters():
    return {
        "severity": request.args.get("severity") or None,
        "detector": request.args.get("detector") or None,
        "status": request.args.get("status") or None,
        "source": request.args.get("source") or None,
        "search": (request.args.get("search") or "")[:128] or None,
    }


@api.route("/alerts")
def alerts():
    return jsonify(ctx().db.query_alerts(
        _alert_filters(), page=_int_arg("page", 1, 1, 100000),
        page_size=_int_arg("page_size", 50, 1, 500)))


@api.route("/alerts/<int:alert_id>")
def alert_detail(alert_id):
    alert = ctx().db.get_alert(alert_id)
    if alert is None:
        return error("Alert not found.", 404)
    alert["related_packets"] = [
        p for p in (ctx().db.get_packet(uid)
                    for uid in alert.get("packet_uids", [])) if p]
    return jsonify(alert)


@api.route("/alerts/<int:alert_id>", methods=["PATCH"])
def alert_update(alert_id):
    body = json_object()
    if not isinstance(body, dict):
        return error("Expected a JSON object.")
    status = body.get("status")
    if status not in ALERT_STATUSES:
        return error(f"status must be one of: {', '.join(ALERT_STATUSES)}.")
    if not ctx().db.update_alert_status(alert_id, status):
        return error("Alert not found.", 404)
    return jsonify(ctx().db.get_alert(alert_id))


@api.route("/alerts/export")
def alerts_export():
    fmt = (request.args.get("format") or "csv").lower()
    result = ctx().db.query_alerts(_alert_filters(), page=1, page_size=500)
    items = result["items"]
    # Export everything matching, in pages, up to a sane cap.
    page = 2
    while len(items) < min(result["total"], 10000):
        more = ctx().db.query_alerts(_alert_filters(), page=page,
                                     page_size=500)
        if not more["items"]:
            break
        items.extend(more["items"])
        page += 1
    if fmt == "json":
        return Response(
            json.dumps(items, indent=2, default=str),
            mimetype="application/json",
            headers={"Content-Disposition":
                     "attachment; filename=nta-alerts.json"})
    if fmt != "csv":
        return error("format must be csv or json.")
    output = io.StringIO()
    fields = ["id", "detector", "title", "severity", "confidence", "status",
              "first_seen", "last_seen", "occurrence_count", "src_ip",
              "dst_ip", "src_port", "dst_port", "protocol", "source",
              "observed", "threshold", "reason"]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for item in items:
        row = dict(item)
        for key in ("first_seen", "last_seen"):
            row[key] = datetime.fromtimestamp(
                row[key], tz=timezone.utc).isoformat()
        writer.writerow(row)
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=nta-alerts.csv"})


# -- detection rules ---------------------------------------------------------------
@api.route("/rules")
def rules():
    return jsonify({"rules": ctx().detectors.describe_all()})


@api.route("/rules/<name>", methods=["PUT"])
def rule_update(name):
    body = json_object()
    if not isinstance(body, dict):
        return error("Expected a JSON object.")
    try:
        config = ctx().update_detector_config(name, body)
    except ConfigError as exc:
        return error(str(exc))
    return jsonify({"name": name, "config": config})


@api.route("/rules/<name>/reset", methods=["POST"])
def rule_reset(name):
    try:
        config = ctx().reset_detector_config(name)
    except ConfigError as exc:
        return error(str(exc))
    return jsonify({"name": name, "config": config})


# -- settings ------------------------------------------------------------------------
@api.route("/settings")
def settings_get():
    settings = ctx().settings()
    return jsonify({
        "settings": settings,
        "notifications_configured": {
            "slack": bool(app_config.webhook_url("slack")),
            "discord": bool(app_config.webhook_url("discord")),
        },
        "interfaces": list_interfaces(),
    })


@api.route("/settings", methods=["PUT"])
def settings_put():
    body = json_object()
    if not isinstance(body, dict):
        return error("Expected a JSON object.")
    try:
        clean = ctx().update_settings(body)
    except app_config.SettingsError as exc:
        return error(str(exc))
    return jsonify({"settings": clean})


@api.route("/notifications/test", methods=["POST"])
def notifications_test():
    body = json_object()
    if not isinstance(body, dict):
        return error("Expected a JSON object.")
    try:
        return jsonify(ctx().alerts.send_test(str(body.get("channel", ""))))
    except ValueError as exc:
        return error(str(exc))


@api.route("/notifications")
def notifications_list():
    return jsonify({"notifications": ctx().db.list_notifications()})


# -- capture files ---------------------------------------------------------------------
@api.route("/captures")
def captures_list():
    return jsonify({"files": ctx().db.list_capture_files(),
                    "sessions": ctx().db.list_sessions(),
                    "capture": ctx().capture.status()})


@api.route("/captures/upload", methods=["POST"])
def captures_upload():
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return error("Choose a .pcap or .pcapng file to import.")
    display_name = secure_filename(upload.filename)
    if Path(display_name).suffix.lower() not in (".pcap", ".pcapng", ".cap"):
        return error("Only .pcap, .pcapng and .cap files can be imported.")
    data = upload.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return error("File is over the 50 MB import limit.", 413)
    if not any(data.startswith(magic) for magic in PCAP_MAGICS):
        return error("File does not look like a PCAP/PCAPNG capture "
                     "(bad magic bytes).")
    stored_name = f"import-{uuid.uuid4().hex[:12]}-{display_name}"
    path = ctx().captures_dir / stored_name
    path.write_bytes(data)
    try:
        file_id = ctx().db.add_capture_file(display_name, stored_name,
                                            "imported", len(data))
    except Exception:
        path.unlink(missing_ok=True)
        raise
    try:
        status = ctx().capture.import_pcap(path, display_name)
    except CaptureError as exc:
        path.unlink(missing_ok=True)
        ctx().db.delete_capture_file(file_id)
        return error(str(exc), 409)
    return jsonify({"file_id": file_id, "capture": status}), 202


@api.route("/captures/<int:file_id>/analyze", methods=["POST"])
def captures_analyze(file_id):
    record = ctx().db.get_capture_file(file_id)
    if record is None:
        return error("Capture file not found.", 404)
    path = ctx().captures_dir / record["stored_name"]
    if not path.exists():
        return error("Capture file is missing from disk.", 404)
    try:
        status = ctx().capture.import_pcap(path, record["file_name"])
    except CaptureError as exc:
        return error(str(exc), 409)
    return jsonify({"capture": status}), 202


@api.route("/captures/<int:file_id>/download")
def captures_download(file_id):
    record = ctx().db.get_capture_file(file_id)
    if record is None:
        return error("Capture file not found.", 404)
    return send_from_directory(ctx().captures_dir, record["stored_name"],
                               as_attachment=True,
                               download_name=record["file_name"])


@api.route("/captures/<int:file_id>", methods=["DELETE"])
def captures_delete(file_id):
    record = ctx().db.get_capture_file(file_id)
    if record is None:
        return error("Capture file not found.", 404)
    path = ctx().captures_dir / record["stored_name"]
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        return error(f"Could not delete file: {exc}", 500)
    ctx().db.delete_capture_file(file_id)
    return jsonify({"deleted": file_id})


# -- real-time events ---------------------------------------------------------------------
@api.route("/events")
def events():
    context = ctx()
    broker = context.events

    def stream():
        subscription = broker.subscribe()
        try:
            yield 'event: hello\ndata: {"status": "connected"}\n\n'
            while True:
                try:
                    message = subscription.get(timeout=5)
                    yield message
                except queue.Empty:
                    yield (f"event: capture\ndata: "
                           f"{json.dumps(context.capture.status(), default=str)}\n\n")
        finally:
            broker.unsubscribe(subscription)

    return Response(stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})
