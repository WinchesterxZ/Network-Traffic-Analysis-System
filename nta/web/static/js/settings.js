"use strict";
const $ = (id) => document.getElementById(id);

async function loadSettings() {
  try {
    const data = await api("/api/settings");
    const s = data.settings;
    $("s-interface").innerHTML =
      '<option value="">Scapy default interface</option>' +
      data.interfaces.map((i) =>
        `<option value="${esc(i.name)}">${esc(i.name)}${i.address ? ` (${esc(i.address)})` : ""}</option>`).join("");
    $("s-interface").value = s.capture.interface || "";
    $("s-bpf").value = s.capture.bpf_filter || "";
    $("s-queue").value = s.capture.queue_size;
    $("s-record").checked = Boolean(s.capture.record_pcap);
    $("s-preview").checked = Boolean(s.capture.store_payload_preview);
    $("s-networks").value = s.network.internal_networks.join("\n");
    $("s-gateway").value = s.network.gateway_ip || "";
    $("s-trusted").value = Object.entries(s.network.trusted_arp_mappings)
      .map(([ip, mac]) => `${ip} = ${mac}`).join("\n");
    $("s-max-packets").value = s.retention.max_packets;
    $("s-packet-days").value = s.retention.packet_days;
    $("s-max-alerts").value = s.retention.max_alerts;
    $("s-alert-days").value = s.retention.alert_days;
    $("s-slack").checked = Boolean(s.notifications.slack_enabled);
    $("s-discord").checked = Boolean(s.notifications.discord_enabled);
    $("s-desktop").checked = Boolean(s.notifications.desktop_enabled);
    $("s-min-severity").value = s.notifications.min_severity;
    $("slack-state").textContent = data.notifications_configured.slack
      ? "(webhook configured)" : "(SLACK_WEBHOOK_URL not set)";
    $("discord-state").textContent = data.notifications_configured.discord
      ? "(webhook configured)" : "(DISCORD_WEBHOOK_URL not set)";
    loadDeliveries();
  } catch (err) { banner(err.message, true); }
}

async function loadDeliveries() {
  try {
    const { notifications } = await api("/api/notifications");
    $("deliveries").innerHTML = notifications.length
      ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Channel</th>
         <th>Status</th><th>Detail</th></tr></thead><tbody>${
        notifications.map((n) => `<tr><td>${esc(fmtTime(n.created_at))}</td>
          <td>${esc(n.channel)}</td><td>${esc(n.status)}</td>
          <td>${esc(n.detail)}</td></tr>`).join("")}</tbody></table></div>`
      : emptyState("No deliveries yet",
          "Notification attempts and their outcomes appear here.");
  } catch (err) { banner(err.message, true); }
}

function collect() {
  const trusted = {};
  $("s-trusted").value.split("\n").map((line) => line.trim()).filter(Boolean)
    .forEach((line) => {
      const [ip, mac] = line.split("=").map((part) => part.trim());
      if (ip && mac) trusted[ip] = mac;
    });
  return {
    capture: {
      interface: $("s-interface").value,
      bpf_filter: $("s-bpf").value.trim(),
      queue_size: Number($("s-queue").value),
      record_pcap: $("s-record").checked,
      store_payload_preview: $("s-preview").checked,
    },
    network: {
      internal_networks: $("s-networks").value.split("\n")
        .map((line) => line.trim()).filter(Boolean),
      gateway_ip: $("s-gateway").value.trim(),
      trusted_arp_mappings: trusted,
    },
    retention: {
      max_packets: Number($("s-max-packets").value),
      packet_days: Number($("s-packet-days").value),
      max_alerts: Number($("s-max-alerts").value),
      alert_days: Number($("s-alert-days").value),
    },
    notifications: {
      slack_enabled: $("s-slack").checked,
      discord_enabled: $("s-discord").checked,
      desktop_enabled: $("s-desktop").checked,
      min_severity: $("s-min-severity").value,
    },
  };
}

$("settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  banner("");
  try {
    await api("/api/settings", { method: "PUT", body: JSON.stringify(collect()) });
    toast("Settings saved.");
    loadSettings();
  } catch (err) { banner(err.message, true); }
});

document.querySelectorAll("[data-test]").forEach((button) =>
  button.addEventListener("click", async () => {
    try {
      const result = await api("/api/notifications/test", {
        method: "POST", body: JSON.stringify({ channel: button.dataset.test }) });
      toast(`Test notification via ${result.channel}: ${result.status}.`);
      loadDeliveries();
    } catch (err) { banner(err.message, true); }
  }));

loadSettings();
