# Network Traffic Analysis System (NTA)

A network monitoring and threat-detection system for a cybersecurity
graduation project and SOC Analyst portfolio. It captures real traffic
from a network interface (Scapy + libpcap/Npcap), decodes protocols,
runs five explainable detection modules, stores packets and alerts in
SQLite, and presents everything in a plain, enterprise-style web
dashboard. Offline PCAP analysis is supported and is always labelled
as PCAP data, never as live traffic.

There is no demo mode and no synthetic traffic presented as real.
Repeatable synthetic test PCAP fixtures can be generated with
`scripts/generate_test_pcap.py` after installing the dev dependencies.
They are labelled as test data.

## Quick start

Linux / macOS:

```bash
./scripts/run.sh          # creates .venv and installs dependencies
# open http://127.0.0.1:5000
```

Live capture needs privileges:

```bash
sudo ./scripts/run.sh     # or grant CAP_NET_RAW to the Python binary
```

Windows: install [Npcap](https://npcap.com) first, then run
`scripts\run.bat` from an Administrator prompt.

Manual setup:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

## What it does

| Area | Implementation |
|---|---|
| Capture | Interface detection/selection, start/stop/restart, BPF filters, bounded queue with drop counter, packet/byte counters, packet rate and throughput, optional PCAP recording, PCAP import (offline, labelled) |
| Parsing | Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP/ICMPv6, DNS, HTTP metadata, TLS handshake metadata (SNI). Credentials/cookies/tokens redacted; payloads not stored by default |
| Detection | Port scan (vertical/horizontal/SYN rate), ARP spoofing, DNS tunnelling (multi-indicator score), suspicious outbound transfer, brute-force attempts. Configurable thresholds/windows/cooldowns, evidence, confidence, MITRE ATT&CK mapping |
| Alerts | SQLite persistence, de-duplication with occurrence counts, investigation statuses, search/filter, CSV/JSON export, optional Slack/Discord/desktop notifications (off by default, webhooks from environment variables, detailed packet/MITRE/evidence info) |
| Interface | Overview, Live traffic, Security alerts, Network analysis, Detection rules, Capture files, Settings. Server-Sent Events for real-time alerts/status; Chart.js charts fed by real aggregates |

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -v
```

The live loopback test requires a supported interface and capture
privileges. The lifecycle, API, event stream and offline PCAP
regressions can also run with the runtime dependencies alone:

```bash
python -m unittest discover -s tests -p test_reliability.py -v
```

## Configuration

Settings and detector thresholds are edited in the web UI and persist
in SQLite (`data/nta.db`). Environment variables (see `.env.example`):

- `NTA_HOST` / `NTA_PORT` — bind address (default `127.0.0.1:5000`)
- `NTA_AUTH_TOKEN` — required when binding beyond localhost
- `SLACK_WEBHOOK_URL` / `DISCORD_WEBHOOK_URL` — notification webhooks
- `NTA_DATA_DIR` / `NTA_DB_PATH` — data locations

## Documentation

- [`HOW_TO_RUN.md`](HOW_TO_RUN.md) — step-by-step installation, running, and testing guide (Windows & Linux/macOS)
- [`docs/NTA_Project_Documentation_EN.md`](docs/NTA_Project_Documentation_EN.md) / `.pdf` — academic project documentation

## Honest limitations

- Live capture only sees traffic visible to the selected interface.
  Monitoring a whole switched network needs a SPAN port, network TAP,
  gateway, or host-based deployment. Promiscuous mode alone is not
  enough.
- Encrypted traffic (HTTPS, SSH) yields metadata only. Nothing is
  decrypted, and SSH brute-force detection shows connection attempts,
  not confirmed failed passwords.
- Detection is heuristic and explainable; there is no machine
  learning and no claim of confirmed attacks. Alerts describe
  suspicious behaviour with evidence for investigation.
- Flask's built-in server is used for a local/lab deployment. Put a
  real WSGI server and TLS in front of it before any wider exposure.

Only monitor networks and systems you are authorised to inspect.
