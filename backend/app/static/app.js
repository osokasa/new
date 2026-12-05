"use strict";
const API = "/api/v1";
let token = null;            // kept in memory only: closing the tab logs out
let data = {};
let activeTab = "findings";

const $ = (id) => document.getElementById(id);

// Every value from the API is inserted with textContent, never innerHTML: hostnames are untrusted text.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v; else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch(API + path, { ...options, headers });
  const body = await response.json().catch(() => ({}));
  if (response.status === 401 && token) { logout(); }
  if (!response.ok) throw new Error(body.error ? `${body.error.code}: ${body.error.message}` : `HTTP ${response.status}`);
  return body;
}

function show(id, visible) { $(id).classList.toggle("hidden", !visible); }

function logout() {
  token = null; data = {};
  ["scan-card", "result-card", "tables-card", "logout"].forEach((id) => show(id, false));
  show("login-card", true);
}

$("logout").onclick = logout;

$("login-form").onsubmit = async (event) => {
  event.preventDefault();
  $("login-error").textContent = "";
  const form = new FormData(event.target);
  try {
    const body = await api("/auth/login", { method: "POST",
      body: JSON.stringify({ username: form.get("username"), password: form.get("password") }) });
    token = body.access_token;
    event.target.reset();
    loadDemoTargets();
    show("login-card", false); show("scan-card", true); show("logout", true);
  } catch (error) { $("login-error").textContent = error.message; }
};

async function loadDemoTargets() {
  try {
    const { items } = await api("/demo-targets");
    $("demo-targets").replaceChildren(...items.map((domain) => el("option", { value: domain })));
  } catch (error) { /* the list is only a convenience */ }
}

$("scan-form").onsubmit = async (event) => {
  event.preventDefault();
  $("scan-error").textContent = "";
  const form = new FormData(event.target);
  const payload = { domain: form.get("domain").trim(), mode: "passive" };
  if (form.get("brand_label").trim()) payload.brand_label = form.get("brand_label").trim();
  const button = event.target.querySelector("button");
  button.disabled = true;
  try {
    const started = await api("/scans", { method: "POST", body: JSON.stringify(payload) });
    await poll(started.scan_id);
  } catch (error) { $("scan-error").textContent = error.message; }
  finally { button.disabled = false; }
};

async function poll(scanId) {
  for (let i = 0; i < 30; i++) {
    const status = await api(`/scans/${encodeURIComponent(scanId)}`);
    renderStatus(status);
    if (!["QUEUED", "RUNNING"].includes(status.status)) return loadLists(scanId, status);
    await new Promise((r) => setTimeout(r, 700));
  }
  throw new Error("Skan vaxtında bitmədi");
}

async function loadLists(scanId, status) {
  const id = encodeURIComponent(scanId);
  const [findings, assets, services, lookalikes] = await Promise.all(
    ["findings", "assets", "services", "lookalikes"].map((p) => api(`/scans/${id}/${p}`)));
  data = { findings: findings.items, assets: assets.items, services: services.items,
           lookalikes: lookalikes.items, excluded: status.excluded_hosts, dropped: status.dropped_services };
  show("tables-card", true);
  renderTabs();
}

const STATUS_CLASS = { COMPLETED: "s-ok", PARTIAL: "s-run", FAILED: "s-bad", QUEUED: "s-run", RUNNING: "s-run" };

const MODE_LABEL = { synthetic: "sintetik məlumat · oflayn", live: "real məlumat · passiv mənbələr" };

function renderStatus(s) {
  show("result-card", true);
  $("mode-badge").textContent = MODE_LABEL[s.data_mode] || s.data_mode;
  $("mode-badge").className = "badge " + s.data_mode;
  const meta = $("scan-meta");
  const parts = [
    el("span", {}, "Hədəf: ", el("b", {}, s.target)),
    el("span", { class: "pill " + (STATUS_CLASS[s.status] || "s-run") }, s.status),
    el("span", { class: "muted" }, "as_of: " + (s.as_of || "—")),
    el("span", { class: "muted" }, "ID: ", el("code", {}, s.scan_id)),
    ...s.sources.map((src) => el("span", { class: "muted", title: src.message || "" }, `${src.source}: `,
      el("span", { class: "pill " + (src.status === "success" ? "s-ok" : "s-bad") }, src.status),
      src.message ? ` (${src.message})` : "")),
  ];
  if (s.error) parts.push(el("span", { class: "error" }, s.error));
  meta.replaceChildren(...parts);
  const labels = { assets: "Aktivlər", services: "Xidmətlər", lookalikes: "Oxşar domenlər", findings: "Tapıntılar",
                   high: "Yüksək", medium: "Orta", low: "Aşağı", needs_review: "Yoxlama lazım" };
  $("stats").replaceChildren(...Object.entries(labels).map(([key, label]) =>
    el("div", { class: "stat" }, el("b", {}, s.summary[key]), el("span", {}, label))));
}

const TABS = {
  findings: ["Tapıntılar", ["Risk", "Ciddilik", "Başlıq / tövsiyə", "Host:port", "Faktorlar", "Sübut", "Etibar"], (f) => [
    f.risk_score ?? "—",
    f.severity ? el("span", { class: "pill s-" + f.severity }, f.severity)
               : el("span", { class: "pill s-review" }, "yoxlama: " + f.needs_review_reason),
    el("div", {}, el("div", {}, f.title), el("div", { class: "finding-action" }, f.recommended_action)),
    `${f.hostname}:${f.port}`,
    f.risk_factors ? `impact ${f.risk_factors.impact} · exposure ${f.risk_factors.exposure} · recency ${f.risk_factors.recency}` : "—",
    f.evidence.join(", "),
    f.confidence_score ?? "—",
  ]],
  assets: ["Aktivlər", ["Host", "Sahiblik", "Sahiblik sübutu", "Mənbələr", "İlk / son görülmə"], (a) => [
    a.hostname, a.ownership_status, a.ownership_evidence.join(", "), a.sources.join(", "),
    `${a.first_seen || "—"} → ${a.last_seen || "—"}`,
  ]],
  services: ["Xidmətlər", ["Host:port", "IP", "Kontekst", "Mənbə / müşahidə", "Məlum CVE-lər"], (s) => [
    `${s.hostname}:${s.port}/${s.protocol}`, s.ip || "—",
    `${s.service_context || "naməlum"}${s.context_basis ? " (" + s.context_basis + ")" : ""}`,
    `${s.source} · ${s.observed_at || (s.freshness_basis ? "həftəlik yenilənən mənbə" : "—")}`,
    s.known_vulns && s.known_vulns.length
      ? el("span", { class: "vuln" }, s.known_vulns.slice(0, 5).join(", ") + (s.known_vulns.length > 5 ? ` +${s.known_vulns.length - 5}` : ""))
      : "—",
  ]],
  lookalikes: ["Oxşar domenlər", ["Namizəd", "Üsul", "DNS", "Sertifikat", "Mənbə"], (l) => [
    l.method === "observed" ? el("b", {}, l.candidate_domain) : l.candidate_domain,
    l.method === "observed" ? el("span", { class: "pill s-high" }, "müşahidə edilib") : l.method,
    l.dns_status === "resolves" ? el("span", { class: "vuln" }, "aktivdir") : l.dns_status,
    l.certificate_evidence ? el("span", { class: "vuln" }, l.certificate_evidence.join(", ")) : "—",
    l.source,
  ]],
  excluded: ["Xaric edilənlər", ["Host", "Səbəb", "Sübut"], (e) => [e.hostname, e.reason, e.evidence.join(", ")]],
  dropped: ["Atılmış xidmətlər", ["Sübut", "Host", "Səbəb"], (d) => [d.evidence_id, d.hostname, d.reason]],
};

function renderTabs() {
  $("tabs").replaceChildren(...Object.entries(TABS).map(([key, [label]]) => {
    const button = el("button", { class: "tab" + (key === activeTab ? " active" : "") },
                      `${label} (${(data[key] || []).length})`);
    button.onclick = () => { activeTab = key; renderTabs(); };
    return button;
  }));
  const [, headers, toRow] = TABS[activeTab];
  const rows = data[activeTab] || [];
  $("table").replaceChildren(rows.length === 0
    ? el("p", { class: "muted" }, "Boşdur.")
    : el("table", {}, el("thead", {}, el("tr", {}, ...headers.map((h) => el("th", {}, h)))),
         el("tbody", {}, ...rows.map((r) => el("tr", {}, ...toRow(r).map((c) => el("td", {}, c)))))));
}
