/* Native SVG graph: no remote dependencies or HTML interpretation of evidence. */
"use strict";

const graphKinds = {url: "Target URL", hostname: "Hostname", domain: "Registered domain",
  ip: "IP address", ct_entry: "CT record", certificate_name: "Recorded certificate name"};
let graphSelection = {job: null, filter: "all", selected: null};

function svgElement(tag, attributes = {}, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value));
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function renderCorrelation(graph, openRelated) {
  const panel = document.getElementById("correlationPanel");
  panel.hidden = false;
  if (graphSelection.job !== graph.investigation_id) graphSelection = {job: graph.investigation_id, filter: "all", selected: null};
  panel.replaceChildren(element("h2", "Evidence correlation"),
    element("p", "Select a node or relationship to inspect its source evidence. Scroll within the graph to see other nodes, or use a filter. Lines show observations or context; they do not establish ownership or a phishing campaign.", "notice"),
    row("Snapshot updated", graph.snapshot_updated_at), row("Correlation version", graph.version));
  const toolbar = element("div", undefined, "graph-toolbar");
  const label = element("label", "Show relationships");
  label.htmlFor = "graphFilter";
  const filter = element("select");
  filter.id = "graphFilter";
  for (const [value, title] of [["all", "All evidence"], ["ip", "IP associations"], ["certificates", "Certificate records"]]) {
    const option = element("option", title);
    option.value = value;
    filter.append(option);
  }
  filter.value = graphSelection.filter;
  toolbar.append(label, filter);
  const refresh = element("button", "Refresh comparisons", "graph-refresh");
  refresh.type = "button";
  refresh.addEventListener("click", () => openRelated(graph.investigation_id));
  toolbar.append(refresh);
  panel.append(toolbar);
  const certificates = graph.certificate_coverage;
  panel.append(element("p", `Certificate evidence: ${certificates.records_retained} CT records retained; source status ${certificates.source_status}.`, "notice"));
  if (certificates.legacy_summary_only) panel.append(element("p", "This older investigation saved only a certificate summary. No certificate IDs or names can be inferred from it.", "notice"));
  if (certificates.records_truncated || certificates.name_samples_truncated) panel.append(element("p", "Certificate records or name lists are truncated samples; absent matches do not rule out other associations.", "notice"));
  const canvas = element("div", undefined, "graph-canvas");
  const inspector = element("div", undefined, "graph-inspector");
  const relationships = element("details");
  relationships.append(element("summary", "Browse evidence relationships"));
  const relationshipList = element("div", undefined, "relationship-list");
  relationships.append(relationshipList);
  panel.append(canvas, inspector, relationships);

  function inspect(title, explanation, evidence, extra) {
    inspector.replaceChildren(element("h3", title), element("p", explanation, "notice"));
    if (extra) inspector.append(element("pre", JSON.stringify(extra, null, 2)));
    for (const reference of evidence) {
      inspector.append(row("Source", reference.source), row("Observed at", reference.observed_at),
        row("Evidence path", reference.path), element("pre", JSON.stringify(reference.value, null, 2)));
    }
  }

  function draw() {
    canvas.replaceChildren();
    relationshipList.replaceChildren();
    const permitted = graphSelection.filter === "ip" ? new Set(["url", "hostname", "domain", "ip"])
      : graphSelection.filter === "certificates" ? new Set(["url", "hostname", "domain", "ct_entry", "certificate_name"])
      : new Set(Object.keys(graphKinds));
    const nodes = graph.nodes.filter(node => permitted.has(node.type));
    const byId = new Map(nodes.map(node => [node.id, node]));
    const edges = graph.edges.filter(edge => byId.has(edge.source) && byId.has(edge.target));
    const columns = [[], [], [], [], []];
    for (const node of nodes) {
      const column = node.type === "url" ? 0 : ["hostname", "domain"].includes(node.type) ? 1 : node.type === "ip" ? 2 : node.type === "ct_entry" ? 3 : 4;
      columns[column].push(node);
    }
    const occupiedColumns = columns.filter(column => column.length);
    const width = Math.max(300, occupiedColumns.length * 290 + 10);
    const height = Math.max(230, Math.max(...occupiedColumns.map(column => column.length)) * 94 + 50);
    const svg = svgElement("svg", {viewBox: `0 0 ${width} ${height}`, width, height, role: "group", "aria-label": "Observed evidence relationship graph"});
    const coordinates = new Map();
    occupiedColumns.forEach((column, columnIndex) => column.forEach((node, index) => coordinates.set(node.id, {x: 20 + columnIndex * 290, y: 30 + index * 94})));

    function highlight(identifier) {
      for (const group of svg.querySelectorAll(".graph-node")) group.classList.toggle("selected", group.dataset.node === identifier);
      for (const path of svg.querySelectorAll(".graph-edge")) path.classList.toggle("selected", path.dataset.source === identifier || path.dataset.target === identifier);
    }

    for (const edge of edges) {
      const start = coordinates.get(edge.source);
      const end = coordinates.get(edge.target);
      const sameColumn = start.x === end.x;
      const x1 = sameColumn ? start.x : start.x + 250;
      const x2 = end.x;
      const path = svgElement("path", {d: `M ${x1} ${start.y + 32} C ${sameColumn ? x1 - 35 : x1 + 35} ${start.y + 32}, ${x2 - 35} ${end.y + 32}, ${x2} ${end.y + 32}`,
        class: `graph-edge ${edge.basis === "context" ? "context" : ""}`});
      path.dataset.source = edge.source;
      path.dataset.target = edge.target;
      path.append(svgElement("title", {}, edge.label));
      svg.append(path);
      const relation = element("button", `${edge.label}: ${byId.get(edge.source).value} → ${byId.get(edge.target).value}`, "relationship-button");
      relation.type = "button";
      relation.addEventListener("click", () => {
        highlight(edge.source);
        inspect(edge.label, edge.explanation, edge.evidence, {basis: edge.basis});
      });
      relationshipList.append(relation);
    }
    for (const node of nodes) {
      const point = coordinates.get(node.id);
      const group = svgElement("g", {class: "graph-node", transform: `translate(${point.x},${point.y})`,
        role: "button", tabindex: 0, "aria-label": `${graphKinds[node.type]}: ${node.value}`});
      group.dataset.node = node.id;
      group.append(svgElement("title", {}, node.value), svgElement("rect", {width: 250, height: 64, rx: 8}),
        svgElement("text", {x: 12, y: 23, class: "graph-kind"}, graphKinds[node.type]),
        svgElement("text", {x: 12, y: 46, class: "graph-value"}, node.value.length > 29 ? node.value.slice(0, 28) + "…" : node.value));
      function choose() {
        graphSelection.selected = node.id;
        highlight(node.id);
        const links = edges.filter(edge => edge.source === node.id || edge.target === node.id);
        inspect(graphKinds[node.type], node.value, node.evidence,
          {relationships: links.map(edge => ({relationship: edge.label, basis: edge.basis, explanation: edge.explanation})),
            ...(node.reputation ? {saved_ip_reputation: node.reputation} : {}),
            ...(node.certificate ? {saved_ct_record: node.certificate} : {})});
      }
      group.addEventListener("click", choose);
      group.addEventListener("keydown", event => { if (["Enter", " "].includes(event.key)) { event.preventDefault(); choose(); } });
      svg.append(group);
    }
    canvas.append(svg);
    highlight(graphSelection.selected);
    inspector.replaceChildren(element("p", "Choose a node or use the relationship list to inspect provenance. Dashed lines represent contextual links.", "notice"));
  }
  filter.addEventListener("change", () => { graphSelection.filter = filter.value; draw(); });
  draw();
  const omitted = graph.truncation;
  if (omitted.omitted_nodes || omitted.omitted_edges) panel.append(element("p", `The graph omitted ${omitted.omitted_nodes} nodes and ${omitted.omitted_edges} relationships to keep this view manageable. Full saved data remains in source evidence.`, "notice"));
  panel.append(element("h3", "Linked findings"));
  if (!graph.findings.length) panel.append(element("p", "No correlation rule matched the available evidence. This does not establish safety.", "notice"));
  for (const finding of graph.findings) {
    const card = element("details", undefined, "correlation-finding");
    card.append(element("summary", finding.title), element("p", finding.explanation, "notice"),
      element("p", "Context only — no additional risk points.", "notice"), element("pre", JSON.stringify(finding.evidence, null, 2)));
    panel.append(card);
  }
  panel.append(element("h3", "Related saved investigations"));
  if (!graph.history_scope) {
    panel.append(element("p", "History comparisons load after this investigation finishes.", "notice"));
  } else {
    const scope = graph.history_scope;
    panel.append(element("p", `Compared ${scope.compared} of ${scope.available} other completed investigations, limited to the latest ${scope.limit}. Exact matches are review leads, not campaign verdicts.`, "notice"));
    if (scope.truncated) panel.append(element("p", "Older investigations outside this comparison window were not checked.", "notice"));
    if (!graph.related_investigations.length) panel.append(element("p", "No exact public-IP or certificate-log-entry match was found in this comparison window.", "notice"));
    const relatedList = element("div", undefined, "related-investigations");
    for (const related of graph.related_investigations) {
      const button = element("button", `${related.url} — ${related.shared_observations.map(observation => `${observation.type}: ${observation.value}`).join(", ")}`, "relationship-button");
      button.type = "button";
      button.addEventListener("click", () => openRelated(related.id));
      const detail = element("details");
      detail.append(element("summary", "Inspect match evidence"), element("p", related.explanation, "notice"),
        element("pre", JSON.stringify(related.shared_observations, null, 2)));
      relatedList.append(button, detail);
    }
    panel.append(relatedList);
  }
  const limitations = element("details");
  limitations.append(element("summary", "Correlation limitations"));
  for (const limitation of graph.limitations) limitations.append(element("p", limitation, "notice"));
  panel.append(limitations);
}
