/* Untrusted URLs and provider data are rendered as text, never as HTML. */
"use strict";

const sourceNames = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB — associated IPs",
  google_safe_browsing: "Google Safe Browsing", whois: "WHOIS / RDAP",
  dns: "Cloudflare DNS", crtsh: "crt.sh certificates", urlscan: "URLScan"
};
const labels = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL", "INCONCLUSIVE"]);

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function row(key, value) {
  const node = element("div", undefined, "kv");
  node.append(element("span", key, "key"), element("span", value ?? "Unknown", "val"));
  return node;
}

function format(value) {
  if (value === null || value === undefined) return "Unknown / unavailable";
  if (Array.isArray(value)) return value.length ? value.map(item => item !== null && typeof item === "object" ? JSON.stringify(item) : String(item)).join(", ") : "None observed";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function sourceCard(key, source) {
  const card = element("section", undefined, "collector-card");
  card.append(element("h3", sourceNames[key] || key));
  const states = new Set(["completed", "partial", "pending", "error", "skipped"]);
  const state = states.has(source.status) ? source.status : "error";
  card.append(element("p", state.toUpperCase(), `collector-state ${state}`));
  card.append(row("Collected at", source.collected_at));
  if (source.error) card.append(element("p", source.error.message, "notice"));
  const data = source.data || {};
  if (key === "virustotal") {
    const freshness = data.freshness;
    card.append(row("Last analyzed at (UTC)", freshness?.analysis_at ?? "Not recorded"));
    if (freshness) {
      card.append(row("Analysis age policy", `${freshness.max_age_days} days`),
        row("Evidence age status", freshness.status));
      if (freshness.status !== "fresh") card.append(element("p", freshness.note, "notice"));
    } else card.append(element("p", "Analysis freshness was not recorded in this saved investigation.", "notice"));
  }
  if (key === "abuseipdb") {
    card.append(row("Associated public IPs", format(data.resolved_ips)), row("Omitted by limit", format(data.omitted_ips)),
      row("Non-public addresses excluded", format(data.excluded_ips)));
    for (const [ip, check] of Object.entries(data.checks || {})) {
      card.append(row(ip, check.status === "completed" ? `${check.data.abuse_score}% abuse reputation` : check.status));
    }
  } else {
    for (const [name, value] of Object.entries(data)) {
      if (["record_errors", "queries", "screenshot", "certificates", "freshness"].includes(name)) continue;
      card.append(row(name.replaceAll("_", " "), format(value)));
    }
    if (Array.isArray(data.certificates)) card.append(row("CT records retained", data.certificates.length));
  }
  const details = element("details");
  details.append(element("summary", "View source evidence"), element("pre", JSON.stringify(source, null, 2)));
  card.append(details);
  return card;
}

function renderResults(data) {
  const results = document.getElementById("results");
  results.replaceChildren();
  const risk = data.risk;
  const label = labels.has(risk.label) ? risk.label : "INCONCLUSIVE";
  const score = element("section", undefined, "score-card");
  score.append(element("div", `${risk.score}/100`, `score-number ${label}`),
    element("div", label === "INCONCLUSIVE" ? label : `${label} RISK`, `score-label ${label}`),
    row("Target", data.url), row("Hostname", data.domain), row("Registered domain", data.root_domain ?? "Not applicable"),
    row("Associated public IPs", format(data.resolved_ips)),
    row("Source coverage", `${data.coverage.completed}/${data.coverage.applicable} applicable sources completed`),
    row("Scoring coverage", `${risk.coverage.completed}/${risk.coverage.applicable} scoring checks completed`),
    row("Assessment", risk.assessment_status), element("p", risk.explanation, "notice"));
  if (risk.coverage.missing.length) score.append(element("p", `Missing scoring evidence: ${risk.coverage.missing.join(", ")}`, "notice"));
  for (const note of risk.evidence_notes || []) score.append(element("p", note, "notice"));
  for (const flag of risk.flags) score.append(element("div", flag, "flag-item"));
  if (!risk.flags.length) score.append(element("p", "No scored warning signals were observed in the available evidence. This does not establish safety.", "notice"));
  if (data.submission.requested && !data.submission.enabled) score.append(element("p", "Fresh scans were skipped because public IP resolution was incomplete or included non-public addresses.", "notice"));
  results.append(score);
  if (data.manual_ip) {
    const manual = element("section", undefined, "collector-card");
    manual.append(element("h3", "Manually supplied IP"), row("IP", data.manual_ip.ip),
      row("Associated with target", data.manual_ip.associated_with_target),
      row("Used in target score", data.manual_ip.used_in_score));
    manual.append(element("pre", JSON.stringify(data.manual_ip.result, null, 2)));
    results.append(manual);
  }
  const grid = element("div", undefined, "grid");
  for (const [key, source] of Object.entries(data.collectors)) grid.append(sourceCard(key, source));
  results.append(grid);
  const scan = data.collectors.urlscan;
  if (scan.status === "completed" && scan.data.screenshot) {
    // Screenshots can only load from the known provider's HTTPS origin.
    const url = new URL(scan.data.screenshot);
    if (url.origin === "https://urlscan.io" && /^\/screenshots\/[0-9a-f-]+\.png$/.test(url.pathname)) {
      const card = element("section", undefined, "screenshot-card");
      const img = element("img");
      img.src = url.href;
      img.alt = "Screenshot captured by URLScan";
      img.referrerPolicy = "no-referrer";
      img.loading = "lazy";
      card.append(element("h3", "URLScan screenshot"), img);
      results.append(card);
    }
  }
  results.style.display = "block";
}

const activeStates = new Set(["queued", "running"]);
const stages = {queued: "Waiting for a worker", dns: "Resolving DNS", abuseipdb: "Checking associated IPs",
  virustotal: "Checking VirusTotal", google_safe_browsing: "Checking Safe Browsing", whois: "Checking registration",
  crtsh: "Checking certificate records", urlscan: "Checking URLScan", manual_ip: "Checking additional IP",
  assessment: "Calculating assessment", finished: "Finished"};
let selectedId = null;
let selectionVersion = 0;
let pollTimer = null;
let historyOffset = 0;
let historyVersion = 0;
let revealSelected = false;
let correlationSnapshot = null;
const historyLimit = 10;

async function api(path, options) {
  const response = await fetch(path, {cache: "no-store", ...options});
  const data = await response.json();
  if (!response.ok) {
    const message = Array.isArray(data.detail) ? data.detail.map(issue => issue.msg).join("; ") : data.detail;
    const error = new Error(message || `Request failed (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function renderJob(job) {
  const panel = document.getElementById("jobPanel");
  panel.hidden = false;
  panel.replaceChildren(element("h2", "Investigation details"), row("ID", job.id), row("Target", job.url),
    row("Job status", job.state.toUpperCase()), row("Created", job.created_at),
    row("Started", job.started_at ?? "Waiting"), row("Finished", job.finished_at ?? "In progress"));
  const progress = element("progress");
  progress.max = job.progress.total_steps;
  progress.value = job.progress.completed_steps;
  progress.setAttribute("aria-label", "Investigation steps completed");
  panel.append(progress, element("p", `${job.progress.completed_steps}/${job.progress.total_steps} steps — ${stages[job.progress.stage] || job.progress.stage}`, "notice"));
  if (job.submission_settings) panel.append(row("Saved URLScan visibility", job.submission_settings.urlscan_visibility));
  if (job.error) panel.append(element("p", job.error.message, "notice"));
  const exports = element("div", undefined, "report-actions");
  const base = `/investigations/${encodeURIComponent(job.id)}/report`;
  const preview = element("a", job.result ? "View report" : "View interim snapshot", "report-link");
  preview.href = `${base}?format=html&download=false`;
  preview.target = "_blank";
  preview.rel = "noopener noreferrer";
  exports.append(preview);
  for (const format of ["html", "json"]) {
    const link = element("a", `Download ${format.toUpperCase()}`, "report-link");
    link.href = `${base}?format=${format}`;
    link.setAttribute("download", `investigation-${job.id}.${format}`);
    exports.append(link);
  }
  panel.append(exports, element("p", "Exports contain investigated URLs and source evidence. Unfinished jobs export an interim snapshot. Exporting does not run new checks.", "notice"));
  if (job.result) {
    renderResults(job.result);
  } else {
    const results = document.getElementById("results");
    results.replaceChildren(element("h2", "Evidence collected so far"),
      element("p", "No final assessment is available yet. Saved evidence remains available if the job is interrupted.", "notice"));
    const grid = element("div", undefined, "grid");
    for (const [key, source] of Object.entries(job.progress.collectors || {})) grid.append(sourceCard(key, source));
    results.append(grid);
    results.style.display = "block";
  }
  const status = document.getElementById("status");
  if (activeStates.has(job.state)) status.textContent = `${job.state === "queued" ? "Investigation queued." : "Investigation running."} You can refresh or leave this page; the server keeps working.`;
  else if (job.state === "completed") status.textContent = job.result.status === "complete" && job.result.risk.assessment_status === "complete" ? "Investigation saved and complete." : "Investigation saved with incomplete evidence for assessment. Review source statuses, analysis age, and scoring coverage.";
  else status.textContent = `Investigation ${job.state}. Previously collected evidence is retained.`;
}

async function loadSelected(id, version) {
  try {
    const job = await api(`/investigations/${encodeURIComponent(id)}`);
    if (version !== selectionVersion) return;
    renderJob(job);
    const snapshotKey = `${job.id}:${job.updated_at}`;
    if (correlationSnapshot !== snapshotKey) {
      correlationSnapshot = snapshotKey;
      loadCorrelation(job, version, snapshotKey);
    }
    if (revealSelected) {
      revealSelected = false;
      document.getElementById("jobPanel").scrollIntoView({block: "start"});
    }
    if (activeStates.has(job.state)) {
      pollTimer = setTimeout(() => loadSelected(id, version), 1000);
    } else {
      loadHistory();
    }
  } catch (error) {
    if (version !== selectionVersion) return;
    document.getElementById("status").textContent = `Could not load investigation: ${error.message}`;
    if (error.status !== 404 && error.status !== 422) {
      pollTimer = setTimeout(() => loadSelected(id, version), 3000);
    }
  }
}

async function loadCorrelation(job, version, snapshotKey) {
  try {
    const includeRelated = !activeStates.has(job.state);
    const graph = await api(`/investigations/${encodeURIComponent(job.id)}/correlation?include_related=${includeRelated}`);
    if (version !== selectionVersion || correlationSnapshot !== snapshotKey) return;
    renderCorrelation(graph, selectInvestigation);
  } catch (error) {
    if (version !== selectionVersion || correlationSnapshot !== snapshotKey) return;
    correlationSnapshot = null;
    const panel = document.getElementById("correlationPanel");
    panel.hidden = false;
    panel.replaceChildren(element("h2", "Evidence correlation"), element("p", `Could not load correlation: ${error.message}`, "notice"));
    const retry = element("button", "Retry correlation", "relationship-button");
    retry.type = "button";
    retry.addEventListener("click", () => {
      if (version !== selectionVersion) return;
      correlationSnapshot = snapshotKey;
      loadCorrelation(job, version, snapshotKey);
    });
    panel.append(retry);
  }
}

function selectInvestigation(id) {
  clearTimeout(pollTimer);
  selectedId = id;
  correlationSnapshot = null;
  document.getElementById("correlationPanel").hidden = true;
  revealSelected = true;
  const version = ++selectionVersion;
  document.getElementById("results").style.display = "none";
  document.getElementById("jobPanel").hidden = true;
  document.getElementById("status").textContent = "Loading saved investigation…";
  const url = new URL(window.location.href);
  url.searchParams.set("investigation", id);
  window.history.replaceState(null, "", url);
  for (const button of document.querySelectorAll(".history-item")) button.setAttribute("aria-current", String(button.dataset.id === id));
  loadSelected(id, version);
}

async function loadHistory() {
  const version = ++historyVersion;
  const parameters = new URLSearchParams({limit: String(historyLimit), offset: String(historyOffset)});
  const state = document.getElementById("historyFilter").value;
  if (state) parameters.set("state", state);
  try {
    const history = await api(`/investigations?${parameters}`);
    if (version !== historyVersion) return;
    if (historyOffset > 0 && historyOffset >= history.total) {
      historyOffset = Math.max(0, Math.floor((history.total - 1) / historyLimit) * historyLimit);
      return loadHistory();
    }
    const list = document.getElementById("historyList");
    list.replaceChildren();
    for (const job of history.items) {
      const button = element("button", undefined, "history-item");
      button.type = "button";
      button.dataset.id = job.id;
      button.setAttribute("aria-current", String(job.id === selectedId));
      const assessment = job.assessment ? ` · ${job.assessment.label} (${job.assessment.score}/100) · sources ${job.assessment.evidence_status} · scoring ${job.assessment.scoring_status ?? "unrecorded"}` : "";
      button.append(element("span", job.url, "history-url"),
        element("span", `${job.state.toUpperCase()}${assessment} · ${job.created_at}`, "history-meta"));
      button.addEventListener("click", () => selectInvestigation(job.id));
      list.append(button);
    }
    document.getElementById("historyStatus").textContent = history.total ? `${history.total} saved investigation${history.total === 1 ? "" : "s"}${state ? ` with status ${state}` : ""}.` : "No saved investigations match this view.";
    document.getElementById("historyPage").textContent = history.total ? `${historyOffset + 1}–${historyOffset + history.items.length} of ${history.total}` : "0 results";
    document.getElementById("previousPage").disabled = historyOffset === 0;
    document.getElementById("nextPage").disabled = historyOffset + historyLimit >= history.total;
  } catch (error) {
    if (version === historyVersion) document.getElementById("historyStatus").textContent = `Could not load history: ${error.message}`;
  }
}

async function investigate(event) {
  event.preventDefault();
  const button = document.getElementById("investigateBtn");
  button.disabled = true;
  document.getElementById("status").textContent = "Saving investigation to the queue…";
  const payload = {url: document.getElementById("urlInput").value.trim(),
    submit_scans: document.getElementById("submitScans").checked};
  const ip = document.getElementById("ipInput").value.trim();
  if (ip) payload.ip = ip;
  try {
    const job = await api("/investigations", {method: "POST",
      headers: {"Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID()}, body: JSON.stringify(payload)});
    historyOffset = 0;
    document.getElementById("historyFilter").value = "";
    selectInvestigation(job.id);
    loadHistory();
  } catch (error) {
    document.getElementById("status").textContent = `Error: ${error.message} If the connection was lost, refresh history before submitting again.`;
  } finally {
    button.disabled = false;
  }
}

document.getElementById("investigateForm").addEventListener("submit", investigate);
document.getElementById("refreshHistory").addEventListener("click", loadHistory);
document.getElementById("historyFilter").addEventListener("change", () => { historyOffset = 0; loadHistory(); });
document.getElementById("previousPage").addEventListener("click", () => { historyOffset = Math.max(0, historyOffset - historyLimit); loadHistory(); });
document.getElementById("nextPage").addEventListener("click", () => { historyOffset += historyLimit; loadHistory(); });
loadHistory();
const initialId = new URL(window.location.href).searchParams.get("investigation");
if (initialId) selectInvestigation(initialId);
setInterval(loadHistory, 5000);
fetch("/configuration").then(response => {
  if (!response.ok) throw new Error("Configuration unavailable");
  return response.json();
}).then(configuration => {
  if (!["private", "unlisted", "public"].includes(configuration.urlscan_visibility)) throw new Error("Invalid visibility");
  document.getElementById("submissionNotice").textContent = `Lookups share the target with intelligence providers. Fresh scans are off by default and may visit the site. If enabled, URLScan visibility is ${configuration.urlscan_visibility.toUpperCase()}. Avoid submitting sensitive URLs.`;
  document.getElementById("submitScans").disabled = false;
}).catch(() => {
  document.getElementById("submissionNotice").textContent = "Could not verify scan visibility. Fresh scan submissions are disabled; existing reputation lookups remain available.";
});
