# How to Run — Network Traffic Analysis System (NTA)

This guide covers everything needed to install, configure, run, and test the **Network Traffic Analysis System (NTA)** on **Windows** and **Linux/macOS**.

---

## 1. Prerequisites

- **Python 3.10+** (tested on Python 3.12 and Python 3.15)
- **For live packet capture:**
  - **Windows:** Install [Npcap](https://npcap.com) (enable *"Install Npcap in WinPcap API-compatible Mode"* if offered) and run your terminal **as Administrator**.
  - **Linux:** `libpcap` installed, and run with `sudo` or grant `CAP_NET_RAW` to the Python binary.
  - **macOS:** Run with `sudo` (BPF device permissions).
- **Offline PCAP mode** works on any OS **without** Administrator/root privileges.

---

## 2. Quick Start

### Windows

1. Open **PowerShell** or **Command Prompt** (use **Run as Administrator** if you want live packet capture).
2. From the project root folder:
   ```bat
   scripts\run.bat
   ```
   This automatically creates `.venv`, installs `requirements.txt`, and starts the server.
3. Open your browser at:
   ```
   http://127.0.0.1:5000
   ```

### Linux / macOS

```bash
chmod +x scripts/run.sh
sudo ./scripts/run.sh          # with live-capture privileges
# or without sudo for offline PCAP analysis only:
./scripts/run.sh
```

Then open `http://127.0.0.1:5000`.

### Manual Setup (Any OS)

```bash
python -m venv .venv
# Windows:
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python app.py

# Linux/macOS:
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

---

## 3. Environment Variables (Optional)

Copy `.env.example` or export variables in your shell before running `app.py`:

| Variable | Default | Purpose |
|---|---|---|
| `NTA_HOST` | `127.0.0.1` | Bind host (`0.0.0.0` requires `NTA_AUTH_TOKEN`) |
| `NTA_PORT` | `5000` | Web dashboard port |
| `NTA_AUTH_TOKEN` | *(empty)* | Shared login/Bearer token (required for non-local binds) |
| `SLACK_WEBHOOK_URL` | *(empty)* | Slack incoming webhook URL for alert notifications |
| `DISCORD_WEBHOOK_URL` | *(empty)* | Discord webhook URL for alert notifications |
| `NTA_DATA_DIR` | `./data` | Directory for SQLite DB and recorded/imported PCAPs |
| `NTA_DB_PATH` | `./data/nta.db` | Custom SQLite database file path |

Example (PowerShell on Windows):
```powershell
$env:SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/..."
$env:DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/..."
$env:NTA_PORT = "5000"
.venv\Scripts\python.exe app.py
```

---

## 4. Using the Dashboard

1. **Live Capture (`Overview` page):**
   - Select a network interface from the dropdown.
   - Optionally enter a BPF filter (e.g., `tcp or udp or arp`, `port 53 or port 80`).
   - Optionally check **Record to PCAP file** to save live traffic for later download/re-analysis.
   - Click **Start capture**. Live packets and Chart.js graphs update automatically.
2. **Inspect Packets (`Live traffic` page):**
   - Filter by protocol (`TCP`, `UDP`, `DNS`, `HTTP`, `TLS`, `ARP`, `ICMP`), source/destination IP, port, or search text.
   - Click any packet row to inspect decoded layers (`Ethernet`, `IPv4/IPv6`, `TCP/UDP`, `DNS/HTTP/TLS`) and the hex dump.
3. **Investigate Alerts (`Security alerts` page):**
   - Click an alert to inspect **Observed vs Threshold**, **MITRE ATT&CK** mapping, structured **Evidence**, related packets, and recommended investigation steps.
   - Update investigation status (`new` → `investigating` → `resolved` / `false_positive`) or export alerts to **CSV / JSON**.
4. **Offline PCAP Analysis (`Capture files` page):**
   - Upload any `.pcap` / `.pcapng` / `.cap` file (up to 50 MB). Offline packets and alerts are explicitly labelled `PCAP file`.
   - After installing the dev dependencies below, generate synthetic test PCAP fixtures with:
     ```bash
     .venv\Scripts\python scripts/generate_test_pcap.py
     ```
     They are saved under `evidence/capture-results/`.
5. **Tune Detection Rules (`Detection rules` page):**
   - Enable/disable any of the 5 modules (`port_scan`, `arp_spoof`, `dns_tunnel`, `exfiltration`, `brute_force`) or adjust thresholds, windows, and cooldowns.
6. **Notifications (`Settings` page):**
   - Set `SLACK_WEBHOOK_URL` / `DISCORD_WEBHOOK_URL` before starting the app, enable Slack, Discord, and/or Desktop notifications, choose minimum severity, and click **Send test**.
   - Desktop notifications work natively on **Windows** (tray balloon via PowerShell), **Linux** (`notify-send`), and **macOS** (`osascript`).

---

## 5. Running Tests & Verification

Install dev dependencies first (if not already installed):
```bash
# Windows:
.venv\Scripts\pip install -r requirements-dev.txt
# Linux/macOS:
.venv/bin/pip install -r requirements-dev.txt
```

### Unit & Integration Tests (`pytest`)
```bash
# Windows:
.venv\Scripts\python -m pytest tests -v
# Linux/macOS:
.venv/bin/python -m pytest tests -v
```

### Reliability Tests (`unittest`)
```bash
.venv\Scripts\python -m unittest discover -s tests -p test_reliability.py -v
```

### Pipeline Performance Benchmark
```bash
.venv\Scripts\python scripts/perf_test.py 2000
```

### Full Live Browser Check (`Playwright`)
1. Start the server (e.g., on port `5055`):
   ```powershell
   $env:NTA_PORT = "5055"
   .venv\Scripts\python app.py
   ```
2. In another terminal, generate and import the synthetic fixtures into a fresh test instance, then run the browser checks (use `.venv\Scripts\python` on Windows):
   ```bash
   .venv/bin/python scripts/generate_test_pcap.py
   .venv/bin/python scripts/populate_evidence.py http://127.0.0.1:5055
   .venv/bin/python scripts/browser_check.py http://127.0.0.1:5055
   ```

---

## 6. Building PDF Documentation

To regenerate the English and Arabic PDFs under `docs/`:
```bash
.venv\Scripts\python scripts/build_docs.py
```
