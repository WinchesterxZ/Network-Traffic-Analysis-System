"use strict";

function fieldHtml(rule, key, spec) {
  const value = rule.config[key];
  const id = `${rule.name}-${key}`;
  if (spec.type === "bool") {
    return `<label class="checkbox"><input type="checkbox" id="${id}"
      data-rule="${rule.name}" data-key="${key}" ${value ? "checked" : ""}>
      ${esc(spec.label)}</label>`;
  }
  const shown = spec.type === "int_list" ? value.join(", ") : value;
  const inputType = spec.type === "int_list" ? "text" : "number";
  const step = spec.type === "float" ? 'step="any"' : "";
  return `<label class="field">${esc(spec.label)}
    <input type="${inputType}" id="${id}" data-rule="${rule.name}" data-key="${key}"
      value="${esc(shown)}" ${step}>
    <span class="small muted">Default: ${esc(
      Array.isArray(rule.defaults[key]) ? rule.defaults[key].join(", ") : rule.defaults[key])}</span>
  </label>`;
}

function ruleCard(rule) {
  const fields = Object.entries(rule.schema)
    .map(([key, spec]) => fieldHtml(rule, key, spec)).join("");
  return `<section class="panel" aria-labelledby="rule-${rule.name}">
    <h2 id="rule-${rule.name}">${esc(rule.title)}
      ${rule.config.enabled ? chip("enabled", "resolved") : chip("disabled")}
      ${rule.mitre && rule.mitre.id ? chip(`${rule.mitre.id} ${rule.mitre.name}`) : ""}
    </h2>
    <p>${esc(rule.description)}</p>
    <p class="small"><strong>How it works.</strong> ${esc(rule.how_it_works)}</p>
    <p class="small"><strong>False positives.</strong> ${esc(rule.false_positives)}</p>
    <div class="form-grid">${fields}</div>
    <div class="toolbar" style="margin:16px 0 0">
      <button class="button" type="button" data-save="${rule.name}">Save ${esc(rule.title)} settings</button>
      <button class="button secondary" type="button" data-reset="${rule.name}">Restore defaults</button>
    </div>
  </section>`;
}

let rulesByName = {};

async function loadRules() {
  try {
    const { rules } = await api("/api/rules");
    rulesByName = Object.fromEntries(rules.map((r) => [r.name, r]));
    document.getElementById("rules").innerHTML = rules.map(ruleCard).join("");
    document.querySelectorAll("[data-save]").forEach((button) =>
      button.addEventListener("click", () => saveRule(button.dataset.save)));
    document.querySelectorAll("[data-reset]").forEach((button) =>
      button.addEventListener("click", () => resetRule(button.dataset.reset)));
  } catch (err) { banner(err.message, true); }
}

function collectConfig(name) {
  const rule = rulesByName[name];
  const config = {};
  Object.entries(rule.schema).forEach(([key, spec]) => {
    const input = document.getElementById(`${name}-${key}`);
    if (spec.type === "bool") config[key] = input.checked;
    else if (spec.type === "int_list") {
      config[key] = input.value.split(",").map((v) => v.trim()).filter(Boolean)
        .map((v) => Number(v));
    } else if (spec.type === "float") config[key] = Number(input.value);
    else config[key] = Number(input.value);
  });
  return config;
}

async function saveRule(name) {
  banner("");
  try {
    await api(`/api/rules/${name}`, { method: "PUT",
      body: JSON.stringify(collectConfig(name)) });
    toast(`${rulesByName[name].title} settings saved.`);
    loadRules();
  } catch (err) { banner(err.message, true); }
}

async function resetRule(name) {
  banner("");
  try {
    await api(`/api/rules/${name}/reset`, { method: "POST", body: "{}" });
    toast(`${rulesByName[name].title} restored to defaults.`);
    loadRules();
  } catch (err) { banner(err.message, true); }
}

loadRules();
