"use strict";
const COLOURS = ["#2456a6", "#4c7a57", "#8a5a00", "#7a4c6e", "#5b6770",
                 "#2e7d8c", "#a65a24", "#546e2e"];

function table(headers, rows, emptyTitle) {
  if (!rows.length) return emptyState(emptyTitle,
    "Start a live capture or import a PCAP file to populate this view.");
  return `<div class="table-wrap"><table><thead><tr>${
    headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${
    rows.join("")}</tbody></table></div>`;
}

async function load() {
  try {
    const data = await api("/api/analysis/summary");
    document.getElementById("hosts").innerHTML = table(
      ["Address", "Packets", "Bytes", "First seen", "Last seen"],
      data.observed_hosts.map((h) => `<tr><td class="mono">${esc(h.ip)}</td>
        <td>${h.packets}</td><td>${fmtBytes(h.bytes)}</td>
        <td>${esc(fmtTime(h.first_seen))}</td><td>${esc(fmtTime(h.last_seen))}</td></tr>`),
      "No hosts observed yet");
    document.getElementById("protocols").innerHTML = table(
      ["Protocol", "Packets", "Bytes"],
      data.protocols.map((p) => `<tr><td>${chip(p.protocol)}</td>
        <td>${p.packets}</td><td>${fmtBytes(p.bytes)}</td></tr>`),
      "No protocols yet");
    document.getElementById("directions").innerHTML = table(
      ["Direction", "Packets", "Bytes"],
      data.directions.map((d) => `<tr><td>${esc(d.direction)}</td>
        <td>${d.packets}</td><td>${fmtBytes(d.bytes)}</td></tr>`),
      "No traffic yet");
    document.getElementById("pairs").innerHTML = table(
      ["Source", "Destination", "Packets", "Bytes"],
      data.top_pairs.map((p) => `<tr><td class="mono">${esc(p.src_ip)}</td>
        <td class="mono">${esc(p.dst_ip)}</td><td>${p.packets}</td>
        <td>${fmtBytes(p.bytes)}</td></tr>`),
      "No conversations yet");
    document.getElementById("flows").innerHTML = table(
      ["Source", "Destination", "Protocol", "Direction", "Packets", "Bytes", "Last seen"],
      data.flows.map((f) => `<tr>
        <td class="mono">${esc(f.src_ip)}${f.src_port ? `:${f.src_port}` : ""}</td>
        <td class="mono">${esc(f.dst_ip || "—")}${f.dst_port ? `:${f.dst_port}` : ""}</td>
        <td>${chip(f.protocol)}</td><td>${esc(f.direction)}</td>
        <td>${f.packets}</td><td>${fmtBytes(f.bytes)}</td>
        <td>${esc(fmtTime(f.last_seen))}</td></tr>`),
      "No flows observed yet");
    new Chart(document.getElementById("protocol-chart"), {
      type: "bar",
      data: { labels: data.protocols.map((p) => p.protocol),
        datasets: [{ label: "Packets", data: data.protocols.map((p) => p.packets),
                     backgroundColor: COLOURS }] },
      options: { responsive: true, maintainAspectRatio: false,
        scales: { y: { beginAtZero: true } },
        plugins: { legend: { display: false } } },
    });
  } catch (err) { banner(err.message, true); }
}
load();
