"use strict";
/* Shared helpers. Captured packet content is untrusted: values from the
   API are inserted with textContent or through esc(), never raw. */
const CSRF = document.querySelector('meta[name="csrf-token"]')?.content || "";

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = CSRF;
  const response = await fetch(path, { ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status}).`);
  return data;
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(2)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}
function fmtRate(bitsPerSecond) {
  const n = Number(bitsPerSecond) || 0;
  if (n < 1000) return `${n.toFixed(0)} bit/s`;
  if (n < 1e6) return `${(n / 1e3).toFixed(1)} kbit/s`;
  return `${(n / 1e6).toFixed(2)} Mbit/s`;
}
function fmtTime(epochSeconds) {
  if (!epochSeconds) return "—";
  return new Date(epochSeconds * 1000).toLocaleString();
}
function fmtClock(epochSeconds) {
  if (!epochSeconds) return "—";
  return new Date(epochSeconds * 1000).toLocaleTimeString();
}
function chip(text, cls = "") {
  return `<span class="chip ${esc(cls)}">${esc(text)}</span>`;
}
function severityChip(severity) { return chip(severity, severity); }
function sourceChip(source) {
  return source === "pcap" ? chip("PCAP file", "pcap") : chip("live", "live");
}
function emptyState(title, detail) {
  return `<div class="empty"><div class="empty-title">${esc(title)}</div><div>${esc(detail)}</div></div>`;
}

let toastTimer = null;
function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4500);
}
function banner(message, isError = false) {
  const el = document.getElementById("banner");
  if (!message) { el.hidden = true; return; }
  el.textContent = message;
  el.className = `banner${isError ? " error" : ""}`;
  el.hidden = false;
}

function openModal(title, bodyHtml) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = bodyHtml;
  document.getElementById("modal-backdrop").hidden = false;
}
function closeModal() { document.getElementById("modal-backdrop").hidden = true; }
document.getElementById("modal-close").addEventListener("click", closeModal);
document.getElementById("modal-backdrop").addEventListener("click", (event) => {
  if (event.target.id === "modal-backdrop") closeModal();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeModal();
});

/* Capture status pill in the sidebar, driven by SSE with polling fallback. */
function renderCaptureStatus(status) {
  const pill = document.getElementById("capture-pill");
  const detail = document.getElementById("capture-detail");
  if (!pill || !status) return;
  pill.className = `capture-pill ${status.state}`;
  const labels = {
    idle: "Capture idle", running: "Capturing live traffic",
    importing: "Analysing PCAP file", error: "Capture error",
  };
  pill.textContent = labels[status.state] || status.state;
  const parts = [];
  if (status.state === "running") {
    parts.push(status.interface || "default interface");
    parts.push(`${status.session_packets} packets`);
    parts.push(`${status.packets_per_second} pkt/s`);
    if (status.dropped_packets) parts.push(`${status.dropped_packets} dropped`);
  } else if (status.state === "importing" && status.import_progress) {
    parts.push(status.import_progress.file);
    parts.push(`${status.import_progress.packets_read} packets read`);
  } else if (status.state === "error" && status.last_error) {
    parts.push(status.last_error);
  }
  detail.textContent = parts.join(" · ");
  document.dispatchEvent(new CustomEvent("capture-status", { detail: status }));
}

async function refreshCaptureStatus() {
  try { renderCaptureStatus(await api("/api/capture/status")); } catch { /* keep last */ }
}
refreshCaptureStatus();
setInterval(refreshCaptureStatus, 5000);
try {
  const events = new EventSource("/api/events");
  events.addEventListener("capture", (event) => renderCaptureStatus(JSON.parse(event.data)));
  events.addEventListener("alert", (event) => {
    const alert = JSON.parse(event.data);
    toast(`[${alert.severity}] ${alert.title}`);
    document.dispatchEvent(new CustomEvent("new-alert", { detail: alert }));
  });
} catch { /* polling still covers status */ }

function queryString(params) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== "" && value !== null && value !== undefined) search.set(key, value);
  });
  const text = search.toString();
  return text ? `?${text}` : "";
}
