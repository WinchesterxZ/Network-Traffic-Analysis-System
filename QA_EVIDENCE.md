# Final verification

Verified on Windows with Python 3.15.2 and Npcap. The test workspace was
exported from Git's index without the ignored `evidence/` directory.

| Check | Result |
|---|---|
| Automated suite | 59 passed, 6 subtests passed, including real TCP capture with a BPF filter on Npcap loopback |
| Standalone reliability suite | 8/8 passed |
| Offline PCAP imports through Flask | Normal fixture: 20 packets, 0 alerts. Detection fixture: 4,063 packets, one alert per detector. All 4,083 packets were labelled PCAP. |
| Playwright dashboard checks | 21/21 passed with no console errors: all seven pages, Chart.js rendering, DNS filtering, packet and alert details, alert status, CSV export, rule reset, settings persistence, live loopback capture controls and mobile overflow |
| Notifications | Slack and Discord test notifications delivered as real HTTP POSTs to a local receiver with HTTP 204. Automated tests covered alert evidence formatting and Windows desktop dispatch. |

Review changes: `nta/parsers/packet_parser.py` applies redaction before
generating either payload preview; `nta/app.py` handles non-ASCII token
input and keeps the login return path local; `tests/test_reliability.py`
creates its own PCAP; `scripts/browser_check.py` waits for the required UI
or API state without waiting for the persistent event stream to close.

This run did not verify enterprise SPAN/TAP capture, external Slack or
Discord endpoints, or visual delivery of a native desktop notification.
