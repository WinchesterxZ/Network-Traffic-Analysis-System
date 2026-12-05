#!/usr/bin/env python3
"""Measure pipeline throughput and alert latency on this machine.

Feeds a fixed set of constructed packets through the real pipeline
(parse -> detect -> SQLite store -> alert) against a temporary
database and prints JSON. Numbers describe this test environment
only; they are not a general performance claim.

Usage: python scripts/perf_test.py [packet-count]
"""
import json
import sys
import tempfile
import time
from pathlib import Path

try:
    import resource
except ImportError:  # Windows does not provide stdlib `resource`
    resource = None


def _peak_rss_mb():
    if resource is not None:
        rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
        return round(rss_kb / divisor, 1)
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        proc = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(proc, ctypes.byref(pmc), pmc.cb):
            return round(pmc.PeakWorkingSetSize / (1024 * 1024), 1)
    return None

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

from scapy.layers.l2 import Ether  # noqa: E402

from conftest import BASE_TS, dns_query, syn, tcp_data  # noqa: E402
from nta.context import AppContext  # noqa: E402


def build_packets(count):
    packets = []
    for i in range(count):
        kind = i % 4
        if kind == 0:
            packets.append(syn(dst="93.184.216.34", dport=443,
                               sport=20000 + (i % 20000), seq=i,
                               ts=BASE_TS + i * 0.001))
        elif kind == 1:
            packets.append(dns_query(f"host{i % 500}.example.com",
                                     ts=BASE_TS + i * 0.001,
                                     sport=30000 + (i % 20000)))
        elif kind == 2:
            packets.append(tcp_data("93.184.216.34", "192.168.1.50",
                                    443, 20000 + (i % 20000), b"z" * 800,
                                    ts=BASE_TS + i * 0.001))
        else:
            packets.append(tcp_data(
                "192.168.1.50", "93.184.216.34", 20000 + (i % 20000), 80,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                ts=BASE_TS + i * 0.001))
    # Dissect from wire bytes so the pipeline sees packets in the same
    # form live capture / PCAP reading produces (original bytes set).
    dissected = []
    for packet in packets:
        wire = Ether(bytes(packet))
        wire.time = packet.time
        dissected.append(wire)
    return dissected


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    packets = build_packets(count)
    with tempfile.TemporaryDirectory() as tmp:
        ctx = AppContext(data_dir=Path(tmp))
        items = [{"packet": p, "source": "pcap", "interface": "",
                  "session_id": None} for p in packets]
        start = time.perf_counter()
        for offset in range(0, len(items), 200):  # same batch size as worker
            ctx.pipeline.process_batch(items[offset:offset + 200])
        elapsed = time.perf_counter() - start
        stored = ctx.db.counts()

        # Alert latency: one scan batch, time until the alert is stored.
        scan = [{"packet": syn(dport=port, sport=40000 + port, seq=port,
                               ts=BASE_TS + 10000 + port),
                 "source": "pcap", "interface": "", "session_id": None}
                for port in range(1, 25)]
        start = time.perf_counter()
        ctx.pipeline.process_batch(scan)
        alert_latency = time.perf_counter() - start
        alerts = ctx.db.query_alerts({})["total"]
        ctx.shutdown()

    print(json.dumps({
        "packets": count,
        "elapsed_seconds": round(elapsed, 3),
        "packets_per_second": round(count / elapsed),
        "stored": stored,
        "alert_batch_seconds": round(alert_latency, 4),
        "alerts_after_scan_batch": alerts,
        "peak_rss_mb": _peak_rss_mb(),
        "note": "Constructed packets through the real pipeline into a "
                "temporary SQLite DB; this machine only.",
    }, indent=2))


if __name__ == "__main__":
    main()
