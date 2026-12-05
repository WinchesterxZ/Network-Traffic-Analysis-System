"""Real packet capture engine (Scapy / libpcap / Npcap).

Producer-consumer design:
  * Producer: Scapy's AsyncSniffer thread. Its callback only enqueues
    the raw packet (bounded queue, drops are counted, never hidden).
  * Consumer: one worker thread that drains the queue in batches and
    runs the processing pipeline (parse, detect, store, alert).
Flask request threads never touch capture directly, so the web UI
stays responsive under load.

Live capture and offline PCAP analysis are separate modes with
separate labels. If live capture fails (permissions, bad interface,
missing Npcap/libpcap) the error is reported as-is; the engine never
substitutes synthetic traffic.
"""
from __future__ import annotations

import logging
import queue
import sys
import threading
import time
import uuid
from pathlib import Path

from scapy.all import (AsyncSniffer, PcapReader, PcapWriter, conf,
                       get_if_addr, get_if_list)


def list_interfaces() -> list[dict]:
    """Interfaces visible to Scapy/libpcap on this host."""
    interfaces = []
    try:
        names = get_if_list()
    except Exception:
        names = []
    for name in names:
        description = ""
        try:
            iface = conf.ifaces.dev_from_name(name)
            description = getattr(iface, "description", "") or ""
        except Exception:
            pass
        try:
            address = get_if_addr(name)
        except Exception:
            address = ""
        interfaces.append({"name": name, "description": description,
                           "address": address or "",
                           "is_default": name == str(conf.iface)})
    return interfaces


class CaptureError(Exception):
    pass


class CaptureEngine:
    def __init__(self, db, pipeline, settings_provider, captures_dir: Path):
        self.db = db
        self.pipeline = pipeline
        self._settings = settings_provider
        self.captures_dir = Path(captures_dir)
        self.captures_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()  # status() is called while holding it
        self._lifecycle = threading.RLock()
        self._queue: queue.Queue = queue.Queue(
            maxsize=settings_provider()["capture"]["queue_size"])
        self._pending = 0
        self._pending_cond = threading.Condition()

        self.state = "idle"        # idle | running | importing | error
        self.mode = "idle"         # idle | live | pcap
        self.interface = ""
        self.bpf_filter = ""
        self.session_id = None
        self.started_at = None
        self.last_error = ""
        self.session_packets = 0
        self.session_bytes = 0
        self.dropped_packets = 0
        self.import_progress = None  # {file, packets_read, done}

        self._sniffer = None
        self._import_thread = None
        self._pcap_writer = None
        self._recorded_file = None
        self._last_start_args: dict = {}
        self._shutdown = threading.Event()
        self._worker = threading.Thread(target=self._consume, daemon=True,
                                        name="nta-pipeline-worker")
        self._worker.start()

    # -- producer side ---------------------------------------------------
    def _enqueue(self, item: dict, block: bool = False) -> bool:
        with self._pending_cond:
            self._pending += 1
        try:
            self._queue.put(item, block=block, timeout=30 if block else None)
            return True
        except queue.Full:
            with self._pending_cond:
                self._pending -= 1
                self._pending_cond.notify_all()
            with self._lock:
                self.dropped_packets += 1
            return False

    def _on_live_packet(self, packet) -> None:
        self._enqueue({"packet": packet, "source": "live",
                       "interface": self.interface,
                       "session_id": self.session_id})

    # -- consumer side ---------------------------------------------------
    def _consume(self) -> None:
        while not self._shutdown.is_set():
            try:
                self.db.prune_due()
            except Exception:
                logging.getLogger(__name__).exception("Periodic retention cleanup failed")
            try:
                first = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            batch = [first]
            while len(batch) < 200:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                if self._pcap_writer is not None:
                    for item in batch:
                        if item.get("source") == "live":
                            try:
                                self._pcap_writer.write(item["packet"])
                            except Exception:
                                pass
                result = self.pipeline.process_batch(batch)
                with self._lock:
                    self.session_packets += result["packets"]
                    self.session_bytes += result["bytes"]
            except Exception as exc:  # worker must survive bad batches
                with self._lock:
                    self.last_error = f"Processing error: {exc}"
            finally:
                with self._pending_cond:
                    self._pending -= len(batch)
                    self._pending_cond.notify_all()

    def _wait_drained(self) -> None:
        with self._pending_cond:
            self._pending_cond.wait_for(lambda: self._pending == 0)

    # -- live capture ------------------------------------------------------
    def start_live(self, interface: str = "", bpf_filter: str = "",
                   record_pcap: bool = False) -> dict:
        with self._lifecycle, self._lock:
            if self.state in ("running", "importing"):
                raise CaptureError(
                    f"Capture is already {self.state}. Stop it first.")
            available = [i["name"] for i in list_interfaces()]
            if interface and available and interface not in available:
                raise CaptureError(
                    f"Interface {interface!r} was not found. "
                    f"Available: {', '.join(available) or 'none detected'}.")
            if sys.platform == "win32" and not conf.use_pcap:
                self.last_error = (
                    "Npcap is unavailable. Install or repair Npcap and run "
                    "NTA as Administrator if Npcap requires it. "
                    "You can still import a PCAP file.")
                self.state = "error"
                raise CaptureError(self.last_error)
            self._last_start_args = {"interface": interface,
                                     "bpf_filter": bpf_filter,
                                     "record_pcap": record_pcap}
            self.interface = interface or str(conf.iface)
            self.bpf_filter = bpf_filter
            self.session_packets = 0
            self.session_bytes = 0
            self.dropped_packets = 0
            self.last_error = ""
            self.import_progress = None
            self.session_id = self.db.start_session(
                "live", interface=self.interface, bpf_filter=bpf_filter)
            try:
                if record_pcap:
                    stamp = time.strftime("%Y%m%d-%H%M%S")
                    self._recorded_file = f"live-{stamp}-{uuid.uuid4().hex[:8]}.pcap"
                    self._pcap_writer = PcapWriter(
                        str(self.captures_dir / self._recorded_file),
                        append=False, sync=True)
                self._sniffer = AsyncSniffer(
                    iface=interface or None,
                    filter=bpf_filter or None,
                    prn=self._on_live_packet, store=False)
                self._sniffer.start()
                # AsyncSniffer reports some failures (bad BPF, missing
                # privileges) only in its thread; give it a moment and
                # check it is actually alive before claiming success.
                time.sleep(0.4)
                # AsyncSniffer keeps `running` True even when its thread
                # died on a permission error, so check the exception too.
                if not self._sniffer.running or \
                        getattr(self._sniffer, "exception", None) is not None:
                    raise CaptureError(self._sniffer_error())
            except CaptureError as exc:
                self.last_error = str(exc)
                self._fail_start()
                raise
            except PermissionError:
                self.last_error = (
                    "Permission denied opening the interface. Live capture "
                    "needs root/administrator rights (or CAP_NET_RAW on "
                    "Linux, Npcap on Windows).")
                self._fail_start()
                raise CaptureError(self.last_error)
            except Exception as exc:
                self.last_error = f"Could not start capture: {exc}"
                self._fail_start()
                raise CaptureError(self.last_error)
            self.state = "running"
            self.mode = "live"
            self.started_at = time.time()
            return self.status()

    def _sniffer_error(self) -> str:
        exc = getattr(self._sniffer, "exception", None)
        if isinstance(exc, PermissionError):
            return ("Permission denied opening the interface. Live capture "
                    "needs root/administrator rights (or CAP_NET_RAW on "
                    "Linux, Npcap on Windows).")
        if exc is not None:
            return f"Could not start capture: {exc}"
        return "Capture thread stopped immediately (check interface, BPF filter and privileges)."

    def _fail_start(self) -> None:
        if self._pcap_writer is not None:
            try:
                self._pcap_writer.close()
            except Exception:
                pass
            self._pcap_writer = None
        if self._recorded_file:
            try:
                (self.captures_dir / self._recorded_file).unlink(missing_ok=True)
            except OSError:
                pass
            self._recorded_file = None
        self.db.finish_session(self.session_id, 0, 0, status="error",
                               error=self.last_error)
        self.state = "error"
        self.mode = "idle"
        self.session_id = None
        self._sniffer = None

    def stop(self) -> dict:
        with self._lifecycle:
            return self._stop_live()

    def _stop_live(self) -> dict:
        with self._lock:
            if self.state == "importing":
                raise CaptureError("Wait for the PCAP import to finish.")
            sniffer, self._sniffer = self._sniffer, None
            was_running = self.state == "running"
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass
        self._wait_drained()
        with self._lock:
            if self._pcap_writer is not None:
                try:
                    self._pcap_writer.close()
                except Exception:
                    pass
                self._pcap_writer = None
                if self._recorded_file:
                    path = self.captures_dir / self._recorded_file
                    self.db.add_capture_file(
                        self._recorded_file, self._recorded_file, "recorded",
                        path.stat().st_size if path.exists() else 0,
                        packet_count=self.session_packets,
                        session_id=self.session_id)
                    self._recorded_file = None
            if was_running or self.session_id is not None:
                self.db.finish_session(self.session_id, self.session_packets,
                                       self.session_bytes)
            self.state = "idle"
            self.mode = "idle"
            self.session_id = None
            self.started_at = None
            return self.status()

    def restart(self) -> dict:
        with self._lifecycle:
            args = dict(self._last_start_args)
            self._stop_live()
            return self.start_live(**args)

    # -- offline PCAP analysis ---------------------------------------------
    def import_pcap(self, path: Path, display_name: str) -> dict:
        """Analyse a PCAP file offline. Runs in a background thread;
        packets are labelled source='pcap' throughout."""
        with self._lifecycle:
            return self._import_pcap(path, display_name)

    def _import_pcap(self, path: Path, display_name: str) -> dict:
        with self._lock:
            if self.state in ("running", "importing"):
                raise CaptureError(
                    f"Capture is already {self.state}. Stop it first.")
            session_id = self.db.start_session("pcap", file_name=display_name)
            self.state = "importing"
            self.mode = "pcap"
            self.interface = ""
            self.bpf_filter = ""
            self.session_packets = 0
            self.session_bytes = 0
            self.dropped_packets = 0
            self.last_error = ""
            self.started_at = time.time()
            self.session_id = session_id
            self.import_progress = {"file": display_name,
                                    "packets_read": 0, "done": False}

        def _run():
            read = 0
            error = ""
            try:
                with PcapReader(str(path)) as reader:
                    for packet in reader:
                        if not self._enqueue(
                            {"packet": packet, "source": "pcap",
                             "interface": "", "session_id": session_id},
                            block=True):
                            raise CaptureError("Packet processing queue timed out.")
                        read += 1
                        if read % 500 == 0:
                            with self._lock:
                                self.import_progress["packets_read"] = read
            except Exception as exc:
                error = f"Could not read PCAP file: {exc}"
            self._wait_drained()
            with self._lock:
                error = error or self.last_error
                self.import_progress = {"file": display_name,
                                        "packets_read": read, "done": True}
                self.last_error = error
                self.db.finish_session(
                    session_id, self.session_packets, self.session_bytes,
                    status="error" if error else "finished", error=error)
                self.state = "error" if error else "idle"
                self.mode = "idle"
                self.session_id = None
                self.started_at = None

        self._import_thread = threading.Thread(
            target=_run, daemon=True, name="nta-pcap-import")
        self._import_thread.start()
        return self.status()

    # -- status --------------------------------------------------------------
    def status(self) -> dict:
        with self._lock:
            state, mode = self.state, self.mode
            started = self.started_at
            status = {
                "state": state,
                "mode": mode,
                "interface": self.interface,
                "bpf_filter": self.bpf_filter,
                "session_id": self.session_id,
                "started_at": started,
                "duration_seconds": round(time.time() - started, 1)
                if started else 0,
                "session_packets": self.session_packets,
                "session_bytes": self.session_bytes,
                "dropped_packets": self.dropped_packets,
                "queue_depth": self._queue.qsize(),
                "queue_capacity": self._queue.maxsize,
                "last_error": self.last_error,
                "import_progress": self.import_progress,
                "recording": self._pcap_writer is not None,
            }
        status.update(self.pipeline.rates())
        status.update(self.pipeline.counters())
        return status

    def shutdown(self) -> None:
        with self._lifecycle:
            if self._import_thread is not None:
                self._import_thread.join()
            try:
                self._stop_live()
            finally:
                self._shutdown.set()
                self._worker.join()
