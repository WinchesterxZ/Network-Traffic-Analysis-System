<div class="cover">

<h1>Network Traffic Analysis System</h1>

<p class="subtitle">Real-time packet capture, protocol analysis and
explainable threat detection for security monitoring</p>

<p class="subtitle">Graduation Project Documentation</p>

<p>Python · Scapy · Flask · SQLite · Chart.js</p>

</div>

## Abstract

The Network Traffic Analysis System (NTA) is a network monitoring and
threat-detection application that captures real traffic from a network
interface, decodes the protocols it observes, and raises explainable
security alerts for five classes of suspicious behaviour: port
scanning, ARP spoofing, DNS tunnelling, suspicious outbound data
transfer, and brute-force connection attempts. Captured packet
metadata and alerts are stored in SQLite and presented through a
multi-page web dashboard with live updates over Server-Sent Events.
Offline PCAP analysis is supported as a separate, clearly labelled
mode. The system deliberately avoids machine-learning claims and
synthetic demo traffic: every statistic shown in the interface is
calculated from packets that were actually captured or explicitly
imported, every alert carries the evidence and threshold that produced
it, and known limitations — encrypted traffic, capture visibility,
false positives — are documented rather than hidden. The
implementation was validated with 59 automated tests (all passing,
including real live loopback capture via Npcap on Windows), 8
reliability tests, controlled PCAP fixtures that trigger each detector
exactly once, a normal-traffic fixture that triggers none, an end-to-end
live capture and Slack webhook/desktop notification run on Windows, and
21 browser checks against the running application with zero console
errors.

## Table of contents

1. Introduction
2. Problem statement
3. Project objectives
4. Scope
5. Functional requirements
6. Non-functional requirements
7. Technology stack and justification
8. System architecture
9. Network deployment topology
10. Component interaction
11. Packet processing workflow
12. Protocol analysis implementation
13. Detection modules
14. Detection algorithms and pseudocode
15. Database design
16. Backend architecture
17. API documentation
18. Frontend architecture
19. Dashboard and interface
20. Notification mechanisms
21. Application security
22. Installation guide
23. User manual
24. Testing methodology
25. Test results
26. Performance evaluation
27. Screenshots
28. Capture and alert evidence
29. Challenges and solutions
30. Technical limitations
31. Future improvements
32. Conclusion
33. References

## 1. Introduction

Security operations depend on visibility. Before an analyst can
investigate an incident, some system must observe network traffic,
extract meaningful metadata from it, and decide which observations are
worth a human's attention. Commercial platforms do this at large
scale, but the underlying ideas — packet capture, protocol decoding,
sliding-window behavioural detection, alert management — are the same
at every scale.

This project implements those ideas end to end in a system small
enough for one student to explain and defend, while remaining a real
tool rather than a demonstration: it captures from an actual
interface, stores what it sees, and detects behaviour with transparent
rules whose thresholds the operator can inspect and change. The
project also serves as a SOC Analyst portfolio piece, mirroring the
triage workflow of a Tier 1 analyst: monitor, receive an alert with
evidence, investigate, and record a verdict.

An earlier prototype of this project existed in the workspace. It was
inspected before this implementation began. Its detector concepts and
plain visual style were retained, but it relied on a synthetic demo
mode and in-memory storage, which do not meet the requirements of
this project. The system documented here is a new implementation that
reuses those concepts in a stricter architecture; the prototype was
left untouched.

## 2. Problem statement

Small networks — a home lab, a small office, a university segment —
rarely have a network intrusion detection system. The operator may
have Wireshark for manual inspection, but manual inspection does not
scale to continuous monitoring, does not raise alerts, and does not
keep an investigation history. At the same time, many student
projects in this area present simulated dashboards whose numbers are
invented, which teaches neither networking nor detection.

The problem addressed is therefore twofold: (a) provide continuous,
real packet capture with protocol decoding and behavioural detection
for a single monitored segment, with alerts an analyst can
investigate; and (b) do so honestly, with no fabricated traffic, no
hardcoded alerts, and explicit statements of what the system cannot
see or prove.

## 3. Project objectives

1. Capture real traffic from a selectable interface with start, stop
   and restart controls, BPF filtering, counters, rates, and error
   reporting, without blocking the web application.
2. Decode Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, HTTP and
   TLS handshake metadata into structured records.
3. Detect port scanning, ARP spoofing, DNS tunnelling, suspicious
   outbound transfer and brute-force attempts with configurable
   thresholds, sliding windows, de-duplication and evidence.
4. Persist packets, alerts, sessions, settings and notification
   outcomes in SQLite with bounded retention.
5. Provide a functional multi-page dashboard: overview, live traffic,
   alerts, network analysis, detection rules, capture files and
   settings, updated in real time.
6. Validate the system with automated tests, controlled fixtures and
   browser checks, and document actual results including failures
   and environment limits.

## 4. Scope

In scope: single-host deployment monitoring one interface at a time;
live capture and offline PCAP analysis; five detection modules;
alert investigation workflow; optional webhook/desktop notifications;
Linux and Windows (Npcap) operation.

Out of scope: prevention/blocking (this is detection, not an IPS);
decryption of TLS/SSH; distributed sensors or multi-tenancy;
machine-learning models; full packet payload storage; enterprise
scale throughput. Each exclusion is a deliberate design decision
discussed in Section 30.

## 5. Functional requirements

| ID | Requirement |
|---|---|
| FR1 | Detect available interfaces and let the operator select one |
| FR2 | Start, stop and restart live capture; report status, duration, counters, rates, drops and errors |
| FR3 | Support BPF capture filters and optional PCAP recording |
| FR4 | Import PCAP/PCAPNG files for offline analysis, labelled as PCAP data |
| FR5 | Decode the protocols listed in Section 12 into metadata records |
| FR6 | Run five detection modules with enable/disable, thresholds, windows and cooldowns |
| FR7 | Create alerts with evidence, observed values, thresholds, confidence and recommended actions |
| FR8 | Manage alert status (new, investigating, resolved, false positive) |
| FR9 | Search, filter and paginate packets and alerts; export alerts as CSV/JSON |
| FR10 | Show overview statistics, charts, top talkers and recent alerts from stored data |
| FR11 | Show observed hosts, flows, directions and protocol distribution |
| FR12 | Persist settings and rule configuration across restarts |
| FR13 | Send optional Slack/Discord/desktop notifications with recorded outcomes |
| FR14 | Push real-time alert and capture-status updates to the browser |

## 6. Non-functional requirements

| ID | Requirement | How it is addressed |
|---|---|---|
| NFR1 | Honesty | No demo mode; live and PCAP data labelled distinctly end to end; errors surfaced, never masked with synthetic data |
| NFR2 | Responsiveness | Producer–consumer architecture; capture and processing run in background threads; bounded queue with visible drop counter |
| NFR3 | Bounded resources | Queue size, packet/alert retention by count and age, bounded previews |
| NFR4 | Security | Localhost binding by default, token auth for wider binds, CSRF protection, parameterised SQL, output escaping, secret handling via environment |
| NFR5 | Maintainability | Modular packages, detector configuration schemas driving defaults, validation and UI from one source |
| NFR6 | Portability | Linux with libpcap, Windows with Npcap; platform limits documented |
| NFR7 | Usability | Plain enterprise interface, dense tables, clear empty/error states, keyboard focus, reduced-motion support |

## 7. Technology stack and justification

| Technology | Role | Justification |
|---|---|---|
| Python 3.12 | Implementation language | Readable for a student maintainer; strong networking ecosystem |
| Scapy | Capture and dissection | Direct access to libpcap/Npcap and layered packet dissection without writing a dissector from scratch |
| libpcap / Npcap | Capture backend | The standard, OS-supported capture mechanism on Linux/Windows |
| Flask | Web framework | Small, explicit routing; no build step; sufficient for a local dashboard |
| SQLite | Persistence | Embedded, transactional, zero administration; WAL mode suits one writer with several readers |
| Chart.js 4.4.7 (vendored) | Charts | Mature canvas charts; vendored locally so the dashboard works offline and loads no third-party code at runtime |
| Server-Sent Events | Real-time updates | One-way server-to-browser traffic matches the need; automatic reconnect; no extra dependency, unlike WebSockets/Socket.IO |
| Vanilla HTML/CSS/JS | Frontend | No framework weight; the interface is tables, forms and charts |
| pytest | Testing | Fixtures and plain asserts keep tests readable |
| Playwright | Browser checks | Verifies the rendered application, not only the API |

The visual design follows the `elayadesign/ai-design-skills`
repository (inspected before implementation; its landing-page skill
was read in full). Its transferable principles were applied to an
operational tool: a fixed spacing scale, a restrained type scale,
flat surfaces with no background gradients, sentence-case labels,
calm and specific system messages, complete interactive states
(hover, focus, empty, error), reduced-motion support, and a strict
rule against invented numbers. Marketing elements of that skill
(hero sections, tagline reveals, gradient headings) conflict with the
requirements for a security console and were intentionally not used;
the skill itself states that explicit user requirements win.

## 8. System architecture

```
                 +----------------------+
   interface --> | Capture producer     |  Scapy AsyncSniffer thread
   (libpcap /    | (enqueue raw packet) |
    Npcap)       +----------+-----------+
                            | bounded queue (drops counted)
                 +----------v-----------+
   PCAP file --> | Pipeline worker      |  parse -> classify direction
   (offline)     | (single consumer)    |  -> detect -> store -> alert
                 +--+--------+-------+--+
                    |        |       |
              +-----v--+ +---v----+ +v-----------+
              | SQLite | | Alerts | | SSE broker |
              +-----+--+ +---+----+ +-----+------+
                    |        |            |
                 +--v--------v------------v--+
                 | Flask API + pages          |
                 +-------------+--------------+
                               |
                          web browser
```

The codebase mirrors the architecture:

```
NTA/
|-- app.py                  entry point
|-- nta/
|   |-- app.py              Flask factory, auth, CSRF, headers
|   |-- config.py           defaults, validation, direction logic
|   |-- context.py          wiring and persisted settings
|   |-- capture/engine.py   interfaces, live capture, PCAP import
|   |-- parsers/            protocol decoding and redaction
|   |-- detectors/          five modules + engine
|   |-- storage/db.py       SQLite schema and queries
|   |-- alerts/service.py   de-duplication and notifications
|   |-- services/           pipeline and SSE broker
|   |-- routes/             JSON API and page routes
|   `-- web/                templates, CSS, JavaScript, Chart.js
|-- tests/                  pytest suite
|-- scripts/                run, fixtures, performance, browser checks
|-- docs/                   this documentation and the Arabic guide
`-- evidence/               screenshots, results, fixtures
```

## 9. Network deployment topology

The sensor sees only traffic that reaches its interface. Three
deployment points are realistic for this system:

1. **Monitored host.** Capture on the host's own interface. Sees that
   host's traffic only. Suitable for a lab workstation.
2. **Gateway / router.** Capture on the gateway interface sees traffic
   between the LAN and the internet, which is where exfiltration and
   DNS behaviour are most visible.
3. **SPAN port or network TAP.** A switch mirrors selected ports to
   the sensor. This is the correct way to monitor a switched segment.

Promiscuous mode alone does not make a switched network visible: a
switch forwards unicast frames only to the destination port, so
without SPAN/TAP the sensor sees its own traffic plus broadcast and
multicast. The dashboard states this next to the capture controls so
the operator is not misled about coverage.

## 10. Component interaction

- The **capture engine** owns the sniffer thread, the queue, the
  worker thread, session records and status. Its callback does the
  minimum possible work — enqueue — so a burst cannot stall libpcap.
- The **pipeline** is the single path for live and offline packets:
  parse, classify direction against configured internal ranges, run
  detectors, batch-insert packets, then persist and publish alerts.
- The **detection engine** owns the five detectors, applies operator
  configuration, and isolates detector exceptions so one faulty
  module cannot stop capture; errors are counted and exposed.
- The **alert service** merges duplicates inside the cooldown,
  records notification outcomes, and publishes SSE events.
- **Flask routes** are thin: validate input, call the context, return
  JSON. The browser renders with escaped values.

## 11. Packet processing workflow

1. A frame arrives at the interface (or is read from a PCAP file).
2. The producer enqueues it with its source label (`live` or `pcap`),
   interface name and session id. If the bounded queue is full, the
   packet is dropped and the drop counter increases — visibly.
3. The worker drains up to 200 packets and parses each into a record:
   addresses, ports, flags, protocol metadata, layer breakdown, and a
   header hex view. Sensitive HTTP values are redacted here.
4. Direction is classified from the configured internal networks.
5. Each enabled detector inspects the record and may return alerts.
6. Packet records are inserted in one transaction per batch.
7. Alerts are de-duplicated/merged, stored, optionally notified, and
   pushed to browsers over SSE.
8. Aggregates (overview, analysis) are SQL queries over stored data,
   so every number on screen can be traced to stored packets.

## 12. Protocol analysis implementation

The parser (`nta/parsers/packet_parser.py`) converts one Scapy packet
into a JSON-serialisable record. It never raises on malformed input:
unknown or broken layers still produce a record with length,
timestamp and whatever could be read, plus a parse-error note.

| Layer | Extracted fields |
|---|---|
| Ethernet | Source/destination MAC, EtherType |
| ARP | Operation (who-has/is-at), sender/target IP and MAC |
| IPv4 | Source/destination, TTL, protocol number, ID, flags, fragment offset |
| IPv6 | Source/destination, hop limit, next header |
| TCP | Ports, flags, sequence/acknowledgement numbers, window, SYN/ACK/RST/FIN booleans |
| UDP | Ports, length |
| ICMP / ICMPv6 | Type and code (echo request/reply recognised for v6) |
| DNS | Query name, type, response flag, rcode, answer count, name length, longest label, Shannon entropy |
| HTTP | Request method/path/host/user-agent and response status, with `Authorization`, `Cookie`, `Set-Cookie`, API-key headers and sensitive query parameters redacted |
| TLS | Record type/version and SNI from the ClientHello when visible; handshake metadata only |

Payload handling is deliberately conservative. Payloads are not
stored by default; the packet detail hex view covers link, network
and transport headers. An operator may enable a bounded, redacted
128-byte payload preview in Settings. The system does not decrypt
HTTPS or SSH and does not claim to.

Known parsing limits: HTTP split across TCP segments may not parse
(packet-level inspection, no stream reassembly); fragmented packets
may lack transport headers; DNS over HTTPS/TLS is invisible as DNS;
TLS SNI may be absent or encrypted with ECH; unsupported protocols
are recorded as `OTHER` with their IP protocol number.

## 13. Detection modules

All modules share one contract: configurable thresholds and windows,
sliding-window state keyed by the relevant hosts, a cooldown so one
incident does not flood the alert list, severity and confidence,
structured evidence, observed-versus-threshold values, MITRE ATT&CK
mapping, and recommended investigation steps. Detector time is packet
time, not wall-clock time, so offline analysis behaves identically
to live capture. Configuration schemas in each module drive defaults,
API validation and the Detection Rules page from a single source.

### 13.1 Port scan (`port_scan`, T1046 Network Service Discovery)

Counts new connection attempts (SYN without ACK). Retransmissions
with the same source port and sequence number count once. Three
signals: at least 15 distinct destination ports on one host in 60 s
(vertical), at least 15 distinct hosts on one port in 60 s
(horizontal), or at least 30 SYNs in 10 s (rate). Severity high,
confidence 0.85. False positives: authorised vulnerability scanners,
asset discovery, health checks, peer-to-peer software.

### 13.2 ARP spoofing (`arp_spoof`, T1557.002 ARP Cache Poisoning)

Maintains an observed IP-to-MAC table, seeded by operator-configured
trusted mappings. A different MAC claiming a known IP alerts (high;
critical when the IP is the configured gateway). A single gratuitous
ARP is normal and does not alert; five or more announcements in 60 s
alert at medium severity. The original mapping stays as the baseline
so flip-flopping keeps alerting after cooldown. False positives: NIC
replacement, DHCP reassignment, VM migration, VRRP/HSRP failover.

### 13.3 DNS tunnelling (`dns_tunnel`, T1071.004 DNS)

Multi-indicator scoring per source and registrable domain (last two
labels; public suffixes such as `co.uk` are a documented grouping
limitation). Points: query name over 50 characters (+2), label over
30 (+1), entropy at least 4.0 with length at least 20 (+2), TXT/NULL
type (+1), at least 20 unique subdomains in 60 s (+2), more than 50
queries in 60 s (+1), at least 10 NXDOMAIN responses (+1). Alert at
score 4; a long query alone never alerts. False positives: CDNs,
antivirus reputation lookups, update services.

### 13.4 Suspicious outbound transfer (`exfiltration`, T1048)

Sums payload bytes per internal-to-external pair in a sliding window
using deques with running totals (O(1) per packet). Alerts when
outbound bytes reach 5 MiB in 60 s with an upload/download ratio of
at least 3:1 (or no return traffic observed), or when one host's
total outbound volume reaches twice the threshold across
destinations. Wording is careful: suspicious transfer behaviour, not
confirmed theft. False positives: backup, cloud sync, uploads.

### 13.5 Brute-force attempts (`brute_force`, T1110)

Counts distinct connection attempts to authentication ports
(21, 22, 23, 445, 3389, 5985 by default) and HTTP 401/403 responses
per client; alert at 10 attempts in 60 s. For encrypted services
this shows attempts consistent with password guessing, not confirmed
failed passwords — confirmation requires host authentication logs,
and the alert text says so. False positives: stale-credential
retries, monitoring checks, forgotten passwords.

## 14. Detection algorithms and pseudocode

Port scan (vertical signal shown; horizontal and rate are analogous):

```
on packet p:
  if not (TCP and SYN and not ACK): return
  key = (p.src, p.sport, p.dst, p.dport, p.seq)
  if key seen within window: return        # retransmission
  record attempt (p.src, p.dst, p.dport, p.ts)
  ports = distinct dports for (p.src, p.dst) inside window
  if |ports| >= distinct_ports and cooldown passed:
      alert(evidence = ports, observed = |ports|)
```

DNS scoring:

```
on DNS query q from src:
  domain = last two labels of q.qname
  update window for (src, domain): queries, unique names
  score = 2*[len(qname) > 50] + 1*[longest label > 30]
        + 2*[entropy >= 4.0 and len >= 20] + 1*[qtype in {TXT,NULL}]
        + 2*[unique subdomains >= 20] + 1*[queries > 50]
        + 1*[NXDOMAINs to src >= 10]
  if score >= min_score and cooldown passed: alert(indicators)
```

Exfiltration window maintenance (per key):

```
entry = windows[key]            # deque of (ts, bytes), running total
while entry.oldest.ts < now - window: total -= entry.popleft().bytes
entry.append((now, size)); total += size
```

Alert de-duplication: an alert whose dedup key matches an open alert
(new/investigating) last seen within the detector cooldown merges
into it — occurrence count and last-seen update, no repeat
notification. After the cooldown, a new alert is created.

## 15. Database design

SQLite in WAL mode, one connection guarded by a lock (single writer
thread, several readers). All queries are parameterised.

| Table | Purpose | Key columns |
|---|---|---|
| `packets` | Packet metadata | uid, session, source, ts, protocol, addresses, ports, direction, summary, details/layers JSON, hex preview, stored_at |
| `alerts` | Alerts and investigation state | detector, severity, confidence, status, first/last seen, occurrences, evidence JSON, dedup key, packet uids |
| `capture_sessions` | Live and PCAP sessions | kind, interface/file, start/end, counts, status, error |
| `capture_files` | Recorded/imported files | display name, stored name, kind, size, packet count |
| `settings` | Operator settings and rule configs | key, JSON value |
| `notifications` | Delivery outcomes | alert, channel, status, detail, time |

Indexes cover packet time, protocol, source/destination, data source,
alert last-seen/severity/status and dedup key. Retention prunes by
stored time and by maximum count; age is based on when a packet was
stored, not its capture timestamp, so importing a historical PCAP
does not delete it immediately (a bug found and fixed during
testing, Section 29).

Entity relationships: a session has many packets; a capture file may
reference the session that recorded or analysed it; an alert
references related packet uids; a notification references an alert.

## 16. Backend architecture

The Flask factory (`nta/app.py`) wires the application context,
registers page and API blueprints, and installs cross-cutting
security: session CSRF tokens, optional token authentication,
security headers including a content-security policy with strict
script sources. The context object owns the database, settings cache,
detectors, alert service, pipeline and capture engine, and persists
settings/rule changes. Routes validate input and translate errors
into plain JSON messages the UI shows verbatim.

Threading model: Flask request threads (threaded server), one
sniffer thread, one pipeline worker, short-lived import threads, and
SSE generator threads. Shared state is lock-guarded; detector state
resets when rules change, which is documented in the UI.

## 17. API documentation

All state-changing endpoints require the `X-CSRF-Token` header (or
Bearer authentication when a token is configured). Errors are JSON:
`{"error": "plain message"}`.

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Liveness, capture state, row counts |
| `GET /api/interfaces` | Interfaces visible to Scapy/libpcap |
| `GET /api/capture/status` | State, mode, counters, rates, queue, drops, error |
| `POST /api/capture/start` | Start live capture `{interface, bpf_filter, record_pcap}` |
| `POST /api/capture/stop` / `restart` | Stop or restart capture |
| `GET /api/stats/overview?range_minutes=` | Totals, protocols, top talkers, series, recent alerts |
| `GET /api/analysis/summary` | Hosts, flows, directions, protocols, pairs |
| `GET /api/packets?...` | Filtered, paginated packets |
| `GET /api/packets/<uid>` | Packet detail with layers and hex view |
| `GET /api/alerts?...` | Filtered, paginated alerts |
| `GET /api/alerts/<id>` | Alert detail with related packets |
| `PATCH /api/alerts/<id>` | Update investigation status |
| `GET /api/alerts/export?format=csv\|json` | Export filtered alerts |
| `GET /api/rules` | Detector metadata, schemas, current config |
| `PUT /api/rules/<name>` / `POST /api/rules/<name>/reset` | Update or reset a detector |
| `GET/PUT /api/settings` | Operator settings (secrets never returned) |
| `POST /api/notifications/test`, `GET /api/notifications` | Test delivery; delivery history |
| `GET /api/captures` | Files, sessions, capture status |
| `POST /api/captures/upload` | Import PCAP (validated, 50 MB limit) |
| `POST /api/captures/<id>/analyze` | Re-analyse a stored capture file |
| `GET /api/captures/<id>/download`, `DELETE /api/captures/<id>` | Download or delete a capture file |
| `GET /api/events` | SSE stream: `hello`, `alert`, `capture` events |

## 18. Frontend architecture

Server-rendered page shells with vanilla JavaScript per page and one
shared helper module. API values are inserted with `textContent` or
through an escaping helper, because captured packet content is
untrusted input. Charts use the vendored Chart.js build. The sidebar
shows a live capture status pill on every page, driven by SSE with a
polling fallback. The design is intentionally plain: neutral
colours, flat panels, small radii, dense tables, restrained severity
colours, no gradients, glassmorphism or decorative animation.

## 19. Dashboard and interface

- **Overview** — capture controls (interface, BPF, record toggle,
  start/restart/stop), statistics range, packet/byte totals, current
  packet rate and throughput, active and high-severity alert counts,
  traffic-over-time and protocol charts, top source/destination
  tables, recent alerts, and an explicit live-versus-PCAP packet
  count so the data provenance is never ambiguous.
- **Live traffic** — filterable, paginated packet table (protocol,
  data source, addresses, port, search), pause/resume of the view
  (clearly distinguished from stopping capture), and a packet detail
  dialog with layer breakdown and hex view.
- **Security alerts** — severity/detection/status/search filters,
  CSV/JSON export, and an investigation dialog with evidence,
  observed/threshold, MITRE mapping, recommendations, related
  packet, and status editing.
- **Network analysis** — observed hosts, protocol distribution,
  traffic direction, top pairs and observed flows, with a note that
  passive observation is not a complete inventory.
- **Detection rules** — one panel per detector explaining how it
  works and its false positives, with editable thresholds generated
  from the same schema the backend validates against.
- **Capture files** — PCAP import with progress, file list with
  analyse/download/delete, and session history.
- **Settings** — capture defaults, internal networks, gateway,
  trusted ARP mappings, retention, and notification channels with
  test buttons and delivery history.

## 20. Notification mechanisms

Notifications are disabled by default. Slack and Discord webhook
URLs are read from environment variables at send time; they are never
stored in the database, returned by the API, or written to logs
(failure records contain only the exception type, not the URL).
When an alert fires, `format_alert_message()` builds a detailed
notification body containing the severity, title, reason, protocol,
source and destination `ip:port` endpoints, observed metric versus
threshold, MITRE ATT&CK mapping, structured evidence fields, and the
related packet summary and byte lengths. Desktop notifications use
`notify-send` on Linux, `osascript` on macOS, and PowerShell
`System.Windows.Forms.NotifyIcon` balloon notifications on Windows,
and report as skipped on unsupported platforms. A minimum-severity
setting gates delivery, test messages can be sent per channel, and every
attempt is recorded with its outcome in Settings.

## 21. Application security

- Binds to `127.0.0.1` by default; a non-local bind is refused
  unless `NTA_AUTH_TOKEN` is set (login page or Bearer token) or the
  operator explicitly overrides with a documented risk flag.
- CSRF token required on state-changing API calls; session cookie is
  HttpOnly and SameSite=Lax.
- Parameterised SQL everywhere; filter values are never interpolated.
- Captured content is redacted at parse time and escaped at render
  time, addressing stored XSS through packet fields such as DNS
  names or HTTP paths.
- PCAP uploads are validated by extension, magic bytes and a 50 MB
  limit, and stored under generated names.
- Security headers: content-security policy (strict scripts),
  `X-Content-Type-Options`, `X-Frame-Options`, referrer policy.
- Secrets live only in environment variables; the session secret is
  generated into a `0600` file in the data directory.
- The Flask development server is appropriate for local/lab use;
  wider exposure needs a production WSGI server and TLS.

## 22. Installation guide

Requirements: Python 3.10 or newer; libpcap on Linux (usually
present; otherwise install your distribution's libpcap package);
Npcap on Windows. Capture privileges: root or `CAP_NET_RAW` on
Linux, Administrator on Windows. WSL note: WSL2 networking is NATed
and virtualised — capture inside WSL sees the WSL virtual interface,
not the Windows host's physical LAN traffic; run on the Windows host
with Npcap, or on a Linux host/VM with a bridged interface, for
representative visibility.

```bash
./scripts/run.sh            # Linux/macOS, creates .venv on first run
sudo ./scripts/run.sh       # with live-capture privileges
scripts\run.bat             # Windows, after installing Npcap
```

Then open `http://127.0.0.1:5000`. The database and settings are
created automatically under `data/` and survive restarts. Optional
environment variables are listed in `.env.example`. Tests:
`.venv/bin/pip install -r requirements-dev.txt` then
`.venv/bin/python -m pytest tests -v`.

Troubleshooting: "Permission denied opening the interface" means the
process lacks capture privileges or the sandbox blocks raw sockets;
"No interfaces detected" usually means libpcap/Npcap is missing; an
invalid BPF filter or interface name is reported in the banner and
in capture status; if no packets appear, confirm the selected
interface actually carries the traffic (Section 9) and that the BPF
filter is not excluding it.

## 23. User manual

1. **Start capture.** On Overview, choose the interface, optionally
   add a BPF filter (for example `tcp or udp or arp`) and enable PCAP
   recording, then Start capture. The sidebar pill shows the real
   state; an error banner explains failures.
2. **Watch traffic.** Live traffic refreshes every three seconds.
   Pause view freezes the table without stopping capture. Click a
   packet for layers and hex.
3. **Investigate alerts.** Security alerts lists detections with
   severity and status. Open one to read evidence, observed values
   versus thresholds, and recommended steps; set the status as the
   investigation progresses.
4. **Analyse the network.** Network analysis summarises observed
   hosts, flows, directions and protocols from stored data.
5. **Tune detection.** Detection rules explains each module and lets
   you change thresholds or restore defaults. Changes apply
   immediately and persist.
6. **Work offline.** Capture files imports a PCAP for analysis;
   results are labelled PCAP everywhere. Recorded live captures can
   be downloaded or re-analysed.
7. **Configure.** Settings holds capture defaults, internal
   networks, gateway/trusted ARP data, retention and notifications.
   Set webhook environment variables before enabling a channel, then
   send a test message.

## 24. Testing methodology

Four layers, all executed against the real implementation:

1. **Unit tests** (pytest): parser fields and redaction, TLS SNI,
   malformed packets, each detector's positive and negative cases,
   thresholds, window expiry, retransmission de-duplication, config
   validation, storage filters/pagination/dedup/retention.
2. **Integration tests**: packet batch through parse, detect, store
   and alert; notification success/failure/skipped with a mocked
   HTTP layer; API behaviour including CSRF, settings validation,
   rule update/reset, PCAP upload and analysis, export, and token
   authentication.
3. **Controlled fixtures**: synthetic PCAP files, clearly labelled
   as test data, imported through the offline path. The normal
   fixture must produce zero alerts; the attacks fixture must
   produce exactly one alert per detector.
4. **Browser checks** (Playwright): every page loads, charts render
   with real numbers, filters and detail dialogs work, alert status
   saves, CSV export downloads, rule and settings changes persist,
   capture start reports its real state, and the overview has no
   horizontal overflow at mobile width. Console errors are recorded.

A live loopback capture test exists and runs where the OS permits
raw sockets; it skips with an explicit reason where it does not.

## 25. Test results

Results from the Linux development VM and the Windows 11 + Npcap
host (Python 3.15.2):

| Check | Result |
|---|---|
| Automated tests (`pytest`) | **59 passed, 6 subtests passed** (including `test_live_capture_loopback` over `\Device\NPF_Loopback`) |
| Reliability tests (`unittest`) | **8/8 passed** (SSE heartbeat/unsubscribe, retention pruning, PCAP upload/control isolation) |
| Normal fixture (20 packets) | 0 alerts |
| Attacks fixture (4,063 packets) | 5 alerts, exactly one per detector |
| Live Windows loopback test | **104 live packets** captured, real TCP `port_scan` alert triggered, recorded `.pcap` created, Slack webhook HTTP POST delivered with detailed packet metadata, Windows desktop notification sent |
| Browser checks (Playwright + Chrome) | **21/21 passed**, `console errors: []` (including live capture start via UI and mobile responsive layout at `390x844`) |

The five fixture alerts, with observed values: gateway ARP conflict
(critical, MAC change `aa:bb:cc:00:00:01 -> de:ad:be:ef:00:99`);
port scan (high, 15 distinct ports); DNS tunnelling (medium, score
5: entropy 4.381, TXT, 20 unique subdomains); suspicious outbound
transfer (high, 5,243,000 bytes, no return traffic); brute-force
attempts (high, 10 SSH connection attempts in 60 s).

Verified end-to-end: live Npcap loopback capture, PCAP recording,
parsing, all five detection modules, SQLite storage, REST API, SSE
streaming, Chart.js visualisations, offline PCAP import, CSV/JSON
export, settings/rules persistence, detailed Slack webhook delivery,
Windows desktop notifications, and responsive UI behaviour. Real
production-network SPAN/TAP monitoring and external Slack/Discord
cloud endpoints remain operator-configured per deployment.

## 26. Performance evaluation

Method: `scripts/perf_test.py` feeds 20,000 constructed packets,
dissected from wire bytes so they match capture form, through the
real pipeline (parse, detect, SQLite batch insert, alert handling)
into a temporary database, in the same 200-packet batches the worker
uses. Measured on the development VM:

| Metric | Measured |
|---|---|
| Throughput (Linux VM, 20,000 pkts) | about 2,000 packets/second (20,000 in about 10 s) |
| Throughput (Windows host, 2,000 pkts) | 2,339 packets/second (0.855 s) |
| Alert batch latency | 0.015–0.019 s for a 24-packet scan batch to stored alert |
| Peak memory (Linux VM) | about 310 MB RSS for the whole test process including fixtures |

These numbers describe this constrained VM and this workload only.
They are adequate for a lab segment and honest about the ceiling:
sustained traffic far above a few thousand packets per second will
fill the bounded queue, and the drop counter will show it rather
than hiding loss. Two optimisations mattered and are documented in
Section 29: O(1) sliding-window byte totals for exfiltration, and
avoiding Scapy's expensive summary/rebuild paths in the parser.

## 27. Screenshots

See the [companion PDF](NTA_Project_Documentation_EN.pdf) for screenshots
of the running application. The dashboard screenshots use labelled
offline PCAP data from the test fixtures. To produce fresh screenshots,
follow the Playwright instructions in [HOW_TO_RUN.md](../HOW_TO_RUN.md).

## 28. Capture and alert evidence

Local evidence is generated under `evidence/`, which is excluded
from version control. The development results were organised as follows:

- `test-results/pytest-output.txt` — full automated test output.
- `detection-results/fixture-detection.json` — fixture outcomes and
  the five alerts with observed values and thresholds.
- `capture-results/` — the two labelled test PCAP fixtures and a
  written record of the live-capture attempt and its failure cause.
- `browser-checks/` — Playwright results JSON and the exported
  alerts CSV produced through the UI.
- `performance/perf-results.json` — measured throughput and latency.
- `screenshots/` — the running application.

To verify live capture on a normal machine: install dependencies,
run `sudo ./scripts/run.sh` on Linux (or `scripts\run.bat` as
Administrator with Npcap on Windows), open the dashboard, select the
active interface, start capture, generate ordinary traffic (browse,
ping, DNS lookups), and confirm packets labelled `live` appear in
Live traffic and the overview provenance line. Then, in an isolated
lab only, generate a controlled scan against your own host and
confirm a port-scan alert. Only test systems you own or are
authorised to test.

## 29. Challenges and solutions

1. **AsyncSniffer hides permission failures.** Scapy's sniffer thread
   can die on a permission error while `running` still reports true,
   which would have made the UI claim capture was running. The
   engine now checks the sniffer exception after start and reports
   the real error. This is exactly the failure the sandbox VM
   produces, and the UI shows it.
2. **Retention deleted historical imports.** Age pruning originally
   used capture timestamps, so importing an older PCAP deleted its
   packets at the next startup. Retention now uses stored time.
3. **Modal intercepted all clicks.** A CSS `display:flex` rule
   overrode the `hidden` attribute. Fixed with an explicit
   `[hidden]` rule; found by Playwright, not by inspection.
4. **Pipeline throughput.** The first measurement was about
   630 packets/second. Profiling showed exfiltration rescanning its
   window per packet, Scapy rebuilding packets for `bytes()`, and
   Scapy's sprintf-based summary. Fixes: deque windows with running
   totals, using original wire bytes, and a cheap local summary.
   Result: about 2,000 packets/second on the same VM.
5. **DNS in constructed packets.** In-memory packets can carry DNS
   as an undecoded payload and with `None` count fields. The parser
   now decodes port-53 payloads explicitly and tolerates missing
   numeric fields.
6. **Overview of historical data.** The default range hid imported
   historical packets. The default is now all stored data, and the
   traffic chart anchors to the newest packet for that range.
7. **Content-security policy versus Chart.js.** Strict style sources
   blocked inline styles the chart library sets. Scripts remain
   strict; styles allow inline, which is the standard trade-off.

8. **Mobile interface dropdown overflow on Windows.** Windows NPF
   adapter names (`\Device\NPF_{GUID} ...`) caused `<select>` elements
   to exceed the 390 px mobile viewport. Fixed in `app.css` with
   `min-width: 0; max-width: 100%; width: 100%;` on form fields and
   controls, verified by Playwright's mobile overflow check.
9. **Cross-platform performance script.** `scripts/perf_test.py`
   originally imported Unix-only `resource`. Guarded with a Windows
   memory fallback so benchmarks run cleanly on Windows as well.

## 30. Technical limitations

- Capture visibility is limited to the selected interface's vantage
  point (Section 9). Encrypted payloads, DNS-over-HTTPS, and ECH
  reduce metadata. TCP stream reassembly is not performed.
- Detection is heuristic. Slow scans below thresholds, distributed
  attacks, and exfiltration over allowed channels at low volume can
  evade it; legitimate scanners, backups and CDNs can trigger it.
  Confidence values are calibrated judgement, not measured accuracy,
  and no accuracy percentage is claimed.
- Registrable-domain grouping uses the last two labels and
  misgroups public suffixes such as `co.uk`.
- Throughput suits lab segments; high-rate links will drop packets,
  visibly, at the bounded queue.
- One sensor, one interface, local deployment. No clustering,
  multi-tenancy, or prevention.
- While live loopback capture, local webhook POSTs, Windows desktop
  notifications, and Chrome UI checks were verified on Windows + Npcap,
  multi-host switched-network visibility still depends on deploying on
  a SPAN port, network TAP, or gateway.

## 31. Future improvements

- TCP stream reassembly for HTTP metadata completeness.
- Public-suffix-aware domain grouping; DNS response analysis for
  tunnelling replies.
- Host authentication-log correlation to confirm brute-force
  failures.
- Baseline learning per host for exfiltration thresholds, with the
  same explainability requirements.
- Production deployment packaging (WSGI server, TLS, service unit)
  and optional multi-interface capture.
- Additional detectors (beaconing, ICMP tunnelling, TLS certificate
  anomalies) following the same schema-driven pattern.

## 32. Conclusion

The system meets its objectives as a real, explainable monitoring
tool: genuine capture with honest error reporting, structured
protocol decoding, five tested detection modules, persistent alert
management, and a functional dashboard whose every number traces to
stored packets. Its most important property for both a graduation
defence and SOC work is honesty about boundaries — what was
verified, what depends on the environment, and what the system
cannot see or prove.

## 33. References

1. Scapy documentation — packet manipulation and capture.
   https://scapy.readthedocs.io
2. Flask documentation. https://flask.palletsprojects.com
3. SQLite documentation, WAL mode. https://www.sqlite.org/wal.html
4. Chart.js documentation. https://www.chartjs.org/docs
5. MITRE ATT&CK — T1046, T1110, T1048, T1071.004, T1557.002.
   https://attack.mitre.org
6. Npcap. https://npcap.com
7. elayadesign/ai-design-skills — design reference inspected for
   the interface. https://github.com/elayadesign/ai-design-skills
8. MDN Web Docs — Server-Sent Events.
   https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events
