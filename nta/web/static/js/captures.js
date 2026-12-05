"use strict";

async function loadCaptures() {
  try {
    const data = await api("/api/captures");
    renderCaptureStatus(data.capture);
    const progress = data.capture.import_progress;
    document.getElementById("import-status").textContent =
      data.capture.state === "importing" && progress
        ? `Analysing ${progress.file}: ${progress.packets_read} packets read so far.`
        : progress && progress.done
          ? `Last import: ${progress.file}, ${progress.packets_read} packets read.`
          : "";
    const files = document.getElementById("files");
    files.innerHTML = data.files.length
      ? `<div class="table-wrap"><table><thead><tr><th>File</th><th>Kind</th>
         <th>Size</th><th>Packets</th><th>Created</th><th>Actions</th></tr></thead><tbody>${
        data.files.map((f) => `<tr><td class="mono">${esc(f.file_name)}</td>
          <td>${chip(f.kind)}</td><td>${fmtBytes(f.size_bytes)}</td>
          <td>${f.packet_count ?? "—"}</td><td>${esc(fmtTime(f.created_at))}</td>
          <td>
            <button class="button secondary" type="button" data-analyze="${f.id}">Analyse</button>
            <a class="button secondary" href="/api/captures/${f.id}/download">Download</a>
            <button class="button danger" type="button" data-delete="${f.id}">Delete</button>
          </td></tr>`).join("")}</tbody></table></div>`
      : emptyState("No capture files yet",
          "Record a live capture from Overview, or import a PCAP file above.");
    files.querySelectorAll("[data-analyze]").forEach((b) =>
      b.addEventListener("click", () => analyze(b.dataset.analyze)));
    files.querySelectorAll("[data-delete]").forEach((b) =>
      b.addEventListener("click", () => remove(b.dataset.delete)));
    document.getElementById("sessions").innerHTML = data.sessions.length
      ? `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Interface / file</th>
         <th>Started</th><th>Ended</th><th>Packets</th><th>Bytes</th><th>Status</th></tr></thead><tbody>${
        data.sessions.map((s) => `<tr><td>${s.kind === "pcap" ? chip("PCAP file", "pcap") : chip("live", "live")}</td>
          <td class="mono">${esc(s.interface || s.file_name || "—")}</td>
          <td>${esc(fmtTime(s.started_at))}</td><td>${esc(fmtTime(s.ended_at))}</td>
          <td>${s.packet_count}</td><td>${fmtBytes(s.byte_count)}</td>
          <td>${esc(s.status)}${s.error ? ` — ${esc(s.error)}` : ""}</td></tr>`).join("")}
        </tbody></table></div>`
      : emptyState("No sessions yet", "Capture sessions appear here after the first run.");
  } catch (err) { banner(err.message, true); }
}

async function analyze(id) {
  banner("");
  try {
    await api(`/api/captures/${id}/analyze`, { method: "POST", body: "{}" });
    toast("Offline analysis started. Packets will be labelled as PCAP data.");
    loadCaptures();
  } catch (err) { banner(err.message, true); }
}

async function remove(id) {
  if (!window.confirm("Delete this capture file from disk? Stored packets and alerts are kept.")) return;
  try {
    await api(`/api/captures/${id}`, { method: "DELETE" });
    toast("Capture file deleted.");
    loadCaptures();
  } catch (err) { banner(err.message, true); }
}

document.getElementById("upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  banner("");
  const input = document.getElementById("upload-file");
  if (!input.files.length) return;
  const form = new FormData();
  form.append("file", input.files[0]);
  const button = document.getElementById("upload-button");
  button.disabled = true;
  try {
    const response = await fetch("/api/captures/upload", {
      method: "POST", body: form, headers: { "X-CSRF-Token": CSRF },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "Upload failed.");
    toast("PCAP import started. Watch the status in the sidebar.");
    input.value = "";
    loadCaptures();
  } catch (err) { banner(err.message, true); }
  button.disabled = false;
});

loadCaptures();
setInterval(loadCaptures, 5000);
