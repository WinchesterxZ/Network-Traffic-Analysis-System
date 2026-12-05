"use strict";
const CHART_COLOURS = ["#2456a6", "#4c7a57", "#8a5a00", "#7a4c6e", "#5b6770",
                       "#2e7d8c", "#a65a24", "#546e2e", "#6e3d3d", "#3d5a6e"];
let trafficChart = null;
let protocolChart = null;

function talkerTable(rows) {
  if (!rows.length) return emptyState("No traffic yet",
    "Start a live capture or import a PCAP file from Capture files.");
  return `<div class="table-wrap"><table><thead><tr><th>Address</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>${
    rows.map((r) => `<tr><td class="mono">${esc(r.ip)}</td><td>${r.packets}</td><td>${fmtBytes(r.bytes)}</td></tr>`).join("")
  }</tbody></table></div>`;
}

function alertTable(rows) {
  if (!rows.length) return emptyState("No alerts",
    "Detectors have not raised an alert on the stored traffic.");
  return `<div class="table-wrap"><table><thead><tr><th>Last seen</th><th>Severity</th><th>Alert</th><th>Source</th><th>Destination</th><th>Status</th></tr></thead><tbody>${
    rows.map((a) => `<tr><td>${esc(fmtTime(a.last_seen))}</td><td>${severityChip(a.severity)}</td>
      <td>${esc(a.title)} ${sourceChip(a.source)}</td><td class="mono">${esc(a.src_ip || "—")}</td>
      <td class="mono">${esc(a.dst_ip || "—")}</td><td>${chip(a.status.replace("_", " "), a.status)}</td></tr>`).join("")
  }</tbody></table></div>`;
}

async function loadOverview() {
  const range = document.getElementById("range").value;
  try {
    const data = await api(`/api/stats/overview?range_minutes=${range}`);
    document.getElementById("stat-packets").textContent = data.total_packets.toLocaleString();
    document.getElementById("stat-bytes").textContent = fmtBytes(data.total_bytes);
    document.getElementById("stat-pps").textContent = data.capture.packets_per_second;
    document.getElementById("stat-throughput").textContent = fmtRate(data.capture.bits_per_second);
    const bySeverity = data.active_alerts_by_severity;
    const active = Object.values(bySeverity).reduce((a, b) => a + b, 0);
    document.getElementById("stat-alerts").textContent = active;
    document.getElementById("stat-high").textContent =
      (bySeverity.high || 0) + (bySeverity.critical || 0);
    const bySource = data.packets_by_source || {};
    document.getElementById("source-note").textContent =
      `Stored packets: ${bySource.live || 0} from live capture, ${bySource.pcap || 0} from imported PCAP files.`;
    document.getElementById("top-sources").innerHTML = talkerTable(data.top_sources);
    document.getElementById("top-destinations").innerHTML = talkerTable(data.top_destinations);
    document.getElementById("recent-alerts").innerHTML = alertTable(data.recent_alerts);
    renderCaptureStatus(data.capture);

    const labels = data.traffic_series.map((p) => fmtClock(p.bucket));
    const packets = data.traffic_series.map((p) => p.packets);
    if (trafficChart) trafficChart.destroy();
    trafficChart = new Chart(document.getElementById("traffic-chart"), {
      type: "line",
      data: { labels, datasets: [{ label: `Packets per ${data.bucket_seconds}s`,
        data: packets, borderColor: "#2456a6", backgroundColor: "rgba(36,86,166,0.12)",
        fill: true, tension: 0.2, pointRadius: 0 }] },
      options: { responsive: true, maintainAspectRatio: false,
        scales: { y: { beginAtZero: true } }, plugins: { legend: { display: false } } },
    });
    const protocols = Object.entries(data.protocol_counts);
    if (protocolChart) protocolChart.destroy();
    protocolChart = new Chart(document.getElementById("protocol-chart"), {
      type: "doughnut",
      data: { labels: protocols.map(([name]) => name),
        datasets: [{ data: protocols.map(([, count]) => count),
                     backgroundColor: CHART_COLOURS }] },
      options: { responsive: true, maintainAspectRatio: false,
        plugins: { legend: { position: "right" } } },
    });
  } catch (err) {
    banner(err.message, true);
  }
}

async function loadInterfaces() {
  const select = document.getElementById("interface");
  try {
    const [{ interfaces }, { settings }] = await Promise.all([
      api("/api/interfaces"), api("/api/settings")]);
    select.innerHTML = interfaces.map((i) =>
      `<option value="${esc(i.name)}">${esc(i.name)}${i.address ? ` (${esc(i.address)})` : ""}${i.description ? ` — ${esc(i.description)}` : ""}</option>`).join("")
      || '<option value="">No interfaces detected</option>';
    if (settings.capture.interface) select.value = settings.capture.interface;
    document.getElementById("bpf").value = settings.capture.bpf_filter || "";
    document.getElementById("record").checked = Boolean(settings.capture.record_pcap);
  } catch (err) { banner(err.message, true); }
}

async function captureAction(path, body) {
  banner("");
  try {
    const status = await api(path, { method: "POST", body: JSON.stringify(body || {}) });
    renderCaptureStatus(status);
    toast(status.state === "running" ? "Live capture started." : "Capture stopped.");
    loadOverview();
  } catch (err) {
    banner(err.message, true);
    refreshCaptureStatus();
  }
}

document.addEventListener("capture-status", ({ detail }) => {
  const importing = detail.state === "importing";
  document.getElementById("start").disabled = importing || detail.state === "running";
  document.getElementById("stop").disabled = importing;
  document.getElementById("restart").disabled = importing;
});

document.getElementById("start").addEventListener("click", () => captureAction("/api/capture/start", {
  interface: document.getElementById("interface").value,
  bpf_filter: document.getElementById("bpf").value.trim(),
  record_pcap: document.getElementById("record").checked,
}));
document.getElementById("stop").addEventListener("click", () => captureAction("/api/capture/stop"));
document.getElementById("restart").addEventListener("click", () => captureAction("/api/capture/restart"));
document.getElementById("range").addEventListener("change", loadOverview);
document.addEventListener("new-alert", loadOverview);

loadInterfaces();
loadOverview();
setInterval(loadOverview, 5000);
