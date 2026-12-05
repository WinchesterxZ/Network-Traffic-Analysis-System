"use strict";
let page = 1;
const PAGE_SIZE = 50;

function filters() {
  return {
    severity: document.getElementById("f-severity").value,
    detector: document.getElementById("f-detector").value,
    status: document.getElementById("f-status").value,
    search: document.getElementById("f-search").value.trim(),
  };
}

async function loadAlerts() {
  try {
    const data = await api(`/api/alerts${queryString({ ...filters(), page, page_size: PAGE_SIZE })}`);
    const box = document.getElementById("alerts");
    if (!data.items.length) {
      box.innerHTML = emptyState("No alerts match",
        "No detection has fired for these filters on the stored traffic.");
    } else {
      box.innerHTML = `<div class="table-wrap"><table><thead><tr>
        <th>Last seen</th><th>Severity</th><th>Alert</th><th>Source</th>
        <th>Destination</th><th>Count</th><th>Status</th></tr></thead><tbody>${
        data.items.map((a) => `<tr class="clickable" data-id="${a.id}" tabindex="0">
          <td>${esc(fmtTime(a.last_seen))}</td><td>${severityChip(a.severity)}</td>
          <td>${esc(a.title)} ${sourceChip(a.source)}</td>
          <td class="mono">${esc(a.src_ip || "—")}</td>
          <td class="mono">${esc(a.dst_ip || "—")}</td>
          <td>${a.occurrence_count}</td>
          <td>${chip(a.status.replace("_", " "), a.status)}</td></tr>`).join("")}
        </tbody></table></div>`;
      box.querySelectorAll("tr[data-id]").forEach((row) => {
        row.addEventListener("click", () => showAlert(row.dataset.id));
        row.addEventListener("keydown", (e) => {
          if (e.key === "Enter") showAlert(row.dataset.id);
        });
      });
    }
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    document.getElementById("page-info").textContent =
      `Page ${data.page} of ${pages} · ${data.total} alerts`;
    document.getElementById("prev").disabled = page <= 1;
    document.getElementById("next").disabled = page >= pages;
  } catch (err) { banner(err.message, true); }
}

async function showAlert(id) {
  try {
    const a = await api(`/api/alerts/${id}`);
    const evidence = Object.entries(a.evidence || {}).map(([key, value]) =>
      `<dt>${esc(key)}</dt><dd class="mono">${esc(
        typeof value === "object" ? JSON.stringify(value) : value)}</dd>`).join("");
    const related = (a.related_packets || []).map((p) =>
      `<tr><td>${esc(fmtTime(p.ts))}</td><td>${esc(p.protocol)}</td>
       <td class="mono">${esc(p.src_ip || "—")}:${esc(p.src_port ?? "")}</td>
       <td class="mono">${esc(p.dst_ip || "—")}:${esc(p.dst_port ?? "")}</td>
       <td>${esc(p.summary)}</td></tr>`).join("");
    openModal(`Alert #${a.id}: ${a.title}`, `
      <dl class="kv">
        <dt>Severity / confidence</dt><dd>${severityChip(a.severity)} ${Math.round(a.confidence * 100)}%</dd>
        <dt>Detection</dt><dd>${esc(a.detector)} ${sourceChip(a.source)}</dd>
        <dt>First / last seen</dt><dd>${esc(fmtTime(a.first_seen))} / ${esc(fmtTime(a.last_seen))} (${a.occurrence_count} occurrences)</dd>
        <dt>Source</dt><dd class="mono">${esc(a.src_ip || "—")}${a.src_port ? `:${a.src_port}` : ""}</dd>
        <dt>Destination</dt><dd class="mono">${esc(a.dst_ip || "—")}${a.dst_port ? `:${a.dst_port}` : ""}</dd>
        <dt>Observed</dt><dd>${esc(a.observed)}</dd>
        <dt>Threshold</dt><dd>${esc(a.threshold)}</dd>
        ${a.mitre && a.mitre.id ? `<dt>MITRE ATT&amp;CK</dt><dd>${esc(a.mitre.id)} ${esc(a.mitre.name)} (${esc(a.mitre.tactic)})</dd>` : ""}
        <dt>Reason</dt><dd>${esc(a.reason)}</dd>
      </dl>
      <h3 style="margin-top:16px">Evidence</h3>
      <dl class="kv">${evidence || "<dd>No structured evidence.</dd>"}</dl>
      <h3 style="margin-top:16px">Recommended investigation</h3>
      <ul>${(a.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      ${related ? `<h3>Related packet</h3><div class="table-wrap"><table><thead><tr>
        <th>Time</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Summary</th>
        </tr></thead><tbody>${related}</tbody></table></div>` : ""}
      <h3 style="margin-top:16px">Investigation status</h3>
      <div class="toolbar" style="margin:0">
        <select id="alert-status">
          ${["new", "investigating", "resolved", "false_positive"].map((s) =>
            `<option value="${s}" ${s === a.status ? "selected" : ""}>${s.replace("_", " ")}</option>`).join("")}
        </select>
        <button class="button" id="alert-save" type="button">Save status</button>
      </div>`);
    document.getElementById("alert-save").addEventListener("click", async () => {
      try {
        await api(`/api/alerts/${id}`, { method: "PATCH",
          body: JSON.stringify({ status: document.getElementById("alert-status").value }) });
        toast("Alert status saved.");
        closeModal();
        loadAlerts();
      } catch (err) { banner(err.message, true); }
    });
  } catch (err) { banner(err.message, true); }
}

document.getElementById("apply").addEventListener("click", () => { page = 1; loadAlerts(); });
document.getElementById("prev").addEventListener("click", () => { page -= 1; loadAlerts(); });
document.getElementById("next").addEventListener("click", () => { page += 1; loadAlerts(); });
document.getElementById("export-csv").addEventListener("click", () => {
  window.location = `/api/alerts/export${queryString({ ...filters(), format: "csv" })}`;
});
document.getElementById("export-json").addEventListener("click", () => {
  window.location = `/api/alerts/export${queryString({ ...filters(), format: "json" })}`;
});
document.addEventListener("new-alert", () => { if (page === 1) loadAlerts(); });
loadAlerts();
