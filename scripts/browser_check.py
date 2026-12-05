#!/usr/bin/env python3
"""Browser checks with Playwright against a running NTA instance.

Verifies every page loads, navigation works, filters/detail views/
settings/rules/export behave, and records console errors. Saves
screenshots for the evidence folder.

Usage: python scripts/browser_check.py [base-url] [screenshot-dir]
Requires: pip install playwright (+ a Chromium build).
"""
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5055"
SHOTS = Path(sys.argv[2]) if len(sys.argv) > 2 else \
    Path(__file__).resolve().parent.parent / "evidence" / "screenshots"
SHOTS.mkdir(parents=True, exist_ok=True)

results = {"checks": [], "console_errors": []}


def check(name, condition, detail=""):
    results["checks"].append(
        {"name": name, "passed": bool(condition), "detail": detail})
    print(f"{'PASS' if condition else 'FAIL'}  {name} {detail}")


def main():
    with sync_playwright() as playwright:
        browser = None
        try:
            browser = playwright.chromium.launch()
        except Exception:
            for channel in ("chrome", "msedge"):
                try:
                    browser = playwright.chromium.launch(channel=channel)
                    break
                except Exception:
                    pass
        if browser is None:
            # Fall back to a locally cached Chromium build.
            import glob
            import os
            candidates = sorted(glob.glob(os.path.expanduser(
                "~/.cache/ms-playwright/chromium*/**/chrome*"),
                recursive=True))
            executable = next((c for c in candidates
                               if Path(c).is_file()
                               and os.access(c, os.X_OK)), None)
            browser = playwright.chromium.launch(
                executable_path=executable)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda msg: results["console_errors"].append(
            msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: results["console_errors"].append(
            str(err)))

        pages = [("/", "overview"), ("/traffic", "traffic"),
                 ("/alerts", "alerts"), ("/analysis", "analysis"),
                 ("/rules", "rules"), ("/captures", "captures"),
                 ("/settings", "settings")]
        for path, name in pages:
            response = page.goto(BASE + path, wait_until="load")
            check(f"page {path} loads", response and response.ok,
                  f"status={response.status if response else 'none'}")
            page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)

        # Overview shows real numbers and charts.
        page.goto(BASE + "/", wait_until="load")
        page.wait_for_function(
            "() => Boolean(window.Chart && Chart.getChart('traffic-chart') && "
            "Chart.getChart('protocol-chart'))")
        packets_text = page.text_content("#stat-packets")
        check("overview packet count populated",
              packets_text not in (None, "—", "0"), f"value={packets_text}")
        check("overview charts rendered",
              page.locator("#traffic-chart").count() == 1
              and page.locator("#protocol-chart").count() == 1)

        # Traffic filter + packet detail.
        page.goto(BASE + "/traffic", wait_until="load")
        page.select_option("#f-protocol", "DNS")
        with page.expect_response(lambda r: "protocol=DNS" in r.url):
            page.click("#apply")
        page.wait_for_selector("#packets tbody tr")
        rows = page.locator("#packets tbody tr").count()
        check("traffic protocol filter returns rows", rows > 0,
              f"rows={rows}")
        if rows:
            page.locator("#packets tbody tr").first.click()
            page.wait_for_selector("#modal-body .kv")
            check("packet detail opens",
                  "Protocol layers" in page.text_content("#modal-body"))
            page.screenshot(path=str(SHOTS / "packet-detail.png"))
            page.click("#modal-close")
        page.click("#pause")
        check("pause view toggles",
              "Resume view" in page.text_content("#pause"))

        # Alerts filter, detail, status update, export.
        page.goto(BASE + "/alerts", wait_until="load")
        page.wait_for_selector("#alerts tbody tr")
        alert_rows = page.locator("#alerts tbody tr").count()
        check("alerts listed", alert_rows > 0, f"rows={alert_rows}")
        if alert_rows:
            page.locator("#alerts tbody tr").first.click()
            page.wait_for_selector("#alert-save")
            body = page.text_content("#modal-body")
            check("alert detail has evidence and recommendations",
                  "Evidence" in body and "Recommended investigation" in body)
            page.screenshot(path=str(SHOTS / "alert-detail.png"))
            page.select_option("#alert-status", "investigating")
            page.click("#alert-save")
            page.wait_for_function(
                "() => document.querySelector('#alerts').textContent.includes('investigating')")
            check("alert status saved",
                  "investigating" in (page.text_content("#alerts") or ""))
        with page.expect_download() as download_info:
            page.click("#export-csv")
        download = download_info.value
        path = SHOTS.parent / "browser-checks" / "alerts-export.csv"
        path.parent.mkdir(parents=True, exist_ok=True)
        download.save_as(str(path))
        check("CSV export downloads with data",
              path.stat().st_size > 100, f"bytes={path.stat().st_size}")

        # Rules save + reset.
        page.goto(BASE + "/rules", wait_until="load")
        page.fill("#port_scan-distinct_ports", "20")
        with page.expect_response(
                lambda r: r.url.endswith("/api/rules/port_scan")
                and r.request.method == "PUT") as saved:
            page.click("[data-save='port_scan']")
        check("rule threshold saved",
              saved.value.ok and
              saved.value.json()["config"]["distinct_ports"] == 20)
        page.click("[data-reset='port_scan']")
        page.wait_for_function(
            "() => document.getElementById('port_scan-distinct_ports')?.value === '15'")
        check("rule defaults restored",
              page.input_value("#port_scan-distinct_ports") == "15")

        # Settings save (gateway) and persistence across reload.
        page.goto(BASE + "/settings", wait_until="load")
        page.fill("#s-gateway", "192.168.1.1")
        with page.expect_response(
                lambda r: r.url.endswith("/api/settings")
                and r.request.method == "PUT") as saved:
            page.click("button[type='submit']")
        page.reload(wait_until="load")
        page.wait_for_function(
            "() => document.getElementById('s-gateway').value === '192.168.1.1'")
        check("settings persist after reload",
              saved.value.ok and page.input_value("#s-gateway") == "192.168.1.1")

        # Capture start attempt: in a privileged environment this
        # starts live capture; otherwise the UI must show the real
        # permission error instead of pretending to capture.
        page.goto(BASE + "/", wait_until="load")
        page.wait_for_function("() => document.getElementById('interface').options.length > 0")
        with page.expect_response(
                lambda r: r.url.endswith("/api/capture/start")) as started:
            page.click("#start")
        state = started.value.json()
        page.wait_for_function(
            """() => document.getElementById('capture-pill').textContent.includes('Capturing')
                  || document.getElementById('banner').textContent.trim()""")
        pill = page.text_content("#capture-pill") or ""
        banner = page.text_content("#banner") or ""
        check("capture start reports real state",
              ("Capturing" in pill if started.value.ok
               else bool(state.get("error")) and state["error"] in banner),
              f"pill={pill!r} banner={banner[:80]!r}")
        page.screenshot(path=str(SHOTS / "overview-capture-attempt.png"),
                        full_page=True)
        if "Capturing" in pill:
            page.click("#stop")
            page.wait_for_function(
                "() => !document.getElementById('capture-pill').textContent.includes('Capturing')")

        # Mobile width: no horizontal overflow on overview.
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(BASE + "/", wait_until="load")
        page.wait_for_function("() => Boolean(window.Chart && Chart.getChart('traffic-chart'))")
        overflow = page.evaluate(
            "document.documentElement.scrollWidth > "
            "document.documentElement.clientWidth")
        check("mobile overview has no horizontal overflow", not overflow)
        page.screenshot(path=str(SHOTS / "overview-mobile.png"),
                        full_page=True)
        browser.close()

    passed = sum(1 for c in results["checks"] if c["passed"])
    results["summary"] = f"{passed}/{len(results['checks'])} checks passed"
    print(results["summary"])
    print(f"console errors: {results['console_errors']}")
    out = SHOTS.parent / "browser-checks" / "browser-check-results.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0 if passed == len(results["checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
