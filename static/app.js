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
  if (Array.isArray(value)) return value.length ? value.join(", ") : "None observed";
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
  if (key === "abuseipdb") {
    card.append(row("Associated public IPs", format(data.resolved_ips)), row("Omitted by limit", format(data.omitted_ips)),
      row("Non-public addresses excluded", format(data.excluded_ips)));
    for (const [ip, check] of Object.entries(data.checks || {})) {
      card.append(row(ip, check.status === "completed" ? `${check.data.abuse_score}% abuse reputation` : check.status));
    }
  } else {
    for (const [name, value] of Object.entries(data)) {
      if (["record_errors", "queries", "screenshot"].includes(name)) continue;
      card.append(row(name.replaceAll("_", " "), format(value)));
    }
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

async function investigate(event) {
  event.preventDefault();
  const button = document.getElementById("investigateBtn");
  const status = document.getElementById("status");
  const results = document.getElementById("results");
  button.disabled = true;
  results.style.display = "none";
  status.textContent = "Resolving the target and collecting intelligence. Providers have individual timeouts; fresh scans may remain pending.";
  const payload = {url: document.getElementById("urlInput").value.trim(),
    submit_scans: document.getElementById("submitScans").checked};
  const ip = document.getElementById("ipInput").value.trim();
  if (ip) payload.ip = ip;
  try {
    const response = await fetch("/investigate", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)});
    const data = await response.json();
    if (!response.ok) {
      const message = Array.isArray(data.detail) ? data.detail.map(issue => issue.msg).join("; ") : data.detail;
      throw new Error(message || `Investigation failed (HTTP ${response.status}).`);
    }
    renderResults(data);
    status.textContent = data.status === "complete" ? "Investigation complete." : "Investigation returned partial evidence. Review source statuses and scoring coverage.";
  } catch (error) {
    status.textContent = `Error: ${error.message || "Could not complete the investigation."}`;
  } finally {
    button.disabled = false;
  }
}

document.getElementById("investigateForm").addEventListener("submit", investigate);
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
