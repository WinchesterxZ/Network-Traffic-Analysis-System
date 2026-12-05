"use strict";
let page = 1;
let paused = false;
const PAGE_SIZE = 50;

function filters() {
  return {
    protocol: document.getElementById("f-protocol").value,
    source: document.getElementById("f-source").value,
    src_ip: document.getElementById("f-src").value.trim(),
    dst_ip: document.getElementById("f-dst").value.trim(),
    port: document.getElementById("f-port").value,
    search: document.getElementById("f-search").value.trim(),
    page, page_size: PAGE_SIZE,
  };
}

function endpoint(ip, port) {
  return ip ? `${ip}${port ? `:${port}` : ""}` : "—";
}

async function loadPackets() {
  try {
    const data = await api(`/api/packets${queryString(filters())}`);
    const box = document.getElementById("packets");
    if (!data.items.length) {
      box.innerHTML = emptyState("No packets match",
        "Start a live capture, import a PCAP file, or widen the filters.");
    } else {
      box.innerHTML = `<div class="table-wrap"><table><thead><tr>
        <th>Time</th><th>Data</th><th>Protocol</th><th>Source</th><th>Destination</th>
        <th>Length</th><th>Flags</th><th>Summary</th></tr></thead><tbody>${
        data.items.map((p) => `<tr class="clickable" data-uid="${esc(p.uid)}" tabindex="0">
          <td>${esc(fmtClock(p.ts))}</td><td>${sourceChip(p.source)}</td>
          <td>${chip(p.protocol)}</td>
          <td class="mono">${esc(endpoint(p.src_ip, p.src_port))}</td>
          <td class="mono">${esc(endpoint(p.dst_ip, p.dst_port))}</td>
          <td>${p.length}</td><td class="mono">${esc(p.tcp_flags || "")}</td>
          <td>${esc(p.summary)}</td></tr>`).join("")}
        </tbody></table></div>`;
      box.querySelectorAll("tr[data-uid]").forEach((row) => {
        row.addEventListener("click", () => showPacket(row.dataset.uid));
        row.addEventListener("keydown", (e) => {
          if (e.key === "Enter") showPacket(row.dataset.uid);
        });
      });
    }
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    document.getElementById("page-info").textContent =
      `Page ${data.page} of ${pages} · ${data.total} packets`;
    document.getElementById("prev").disabled = page <= 1;
    document.getElementById("next").disabled = page >= pages;
  } catch (err) { banner(err.message, true); }
}

function detailRows(obj) {
  return Object.entries(obj || {}).map(([key, value]) =>
    `<dt>${esc(key)}</dt><dd class="mono">${esc(
      typeof value === "object" ? JSON.stringify(value) : value)}</dd>`).join("");
}

async function showPacket(uid) {
  try {
    const p = await api(`/api/packets/${encodeURIComponent(uid)}`);
    const layers = (p.layers || []).map((layer) =>
      `<h3>${esc(layer.name)}</h3><dl class="kv">${detailRows(layer.fields)}</dl>`).join("");
    openModal(`Packet ${p.uid}`, `
      <dl class="kv">
        <dt>Captured</dt><dd>${esc(fmtTime(p.ts))} ${sourceChip(p.source)}</dd>
        <dt>Interface</dt><dd>${esc(p.interface || "— (PCAP file)")}</dd>
        <dt>Protocol</dt><dd>${esc(p.protocol)}${p.transport ? ` over ${esc(p.transport)}` : ""}</dd>
        <dt>Source</dt><dd class="mono">${esc(endpoint(p.src_ip, p.src_port))} ${esc(p.src_mac || "")}</dd>
        <dt>Destination</dt><dd class="mono">${esc(endpoint(p.dst_ip, p.dst_port))} ${esc(p.dst_mac || "")}</dd>
        <dt>Length</dt><dd>${p.length} bytes (payload ${p.payload_length})</dd>
        <dt>Direction</dt><dd>${esc(p.direction)}</dd>
        <dt>Summary</dt><dd>${esc(p.summary)}</dd>
      </dl>
      <h3 style="margin-top:16px">Protocol layers</h3>${layers || '<p class="muted">No decoded layers.</p>'}
      <h3 style="margin-top:16px">Hex view (${esc(p.hex_scope)})</h3>
      <pre class="dump">${esc(p.hex_preview || "Not stored.")}</pre>
      ${p.ascii_preview ? `<h3>Payload preview (redacted)</h3><pre class="dump">${esc(p.ascii_preview)}</pre>` : ""}
      <p class="small muted">Payloads are not stored by default. Encrypted traffic (HTTPS, SSH)
      shows metadata only; content is never decrypted.</p>`);
  } catch (err) { banner(err.message, true); }
}

document.getElementById("apply").addEventListener("click", () => { page = 1; loadPackets(); });
document.getElementById("prev").addEventListener("click", () => { page -= 1; loadPackets(); });
document.getElementById("next").addEventListener("click", () => { page += 1; loadPackets(); });
document.getElementById("pause").addEventListener("click", (event) => {
  paused = !paused;
  event.target.textContent = paused ? "Resume view" : "Pause view";
  document.getElementById("pause-note").textContent = paused
    ? "View paused. Capture continues in the background if it was running."
    : "The view refreshes every 3 seconds. Pausing the view does not stop capture.";
  if (!paused) loadPackets();
});
loadPackets();
setInterval(() => { if (!paused && page === 1) loadPackets(); }, 3000);
