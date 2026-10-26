/* Page controllers: shared browser demo records + optional real backend sign-in. */
(function () {
  "use strict";
  const C = window.DLP,
    $ = (s) => document.querySelector(s),
    app = $("#app"),
    dialog = $("#workflow-dialog"),
    page = document.body.dataset.page;
  const esc = (x) =>
    String(x ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  const fmt = (x) =>
      new Date(x).toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "short",
      }),
    size = (x) =>
      x < 1048576
        ? (x / 1024).toFixed(1) + " KB"
        : (x / 1048576).toFixed(1) + " MB";
  const badge = (x) =>
    `<span class="badge ${["Low", "Medium", "High", "Critical", "Allow", "Warn", "Block"].includes(x) ? x.toLowerCase() : ""}">${esc(x)}</span>`;
  const options = (values, current = "") =>
    values
      .map(
        (x) =>
          `<option value="${esc(x)}" ${x === current ? "selected" : ""}>${esc(x)}</option>`,
      )
      .join("");
  const apiBase =
    location.port === "8000" ? location.origin : "http://127.0.0.1:8000";
  let state,
    session = null,
    storageMessage = "",
    recoveredState = false,
    selectedFile = null,
    scenario = "public",
    latestId = null,
    scanBusy = false,
    transferBusy = false,
    transferDone = false,
    reviewId = null,
    toastTimer;
  try {
    const raw = localStorage.getItem(C.KEY);
    state = raw ? C.restore(raw) : C.seed();
    if (!raw) save();
  } catch (err) {
    state = C.seed();
    recoveredState = true;
    storageMessage =
      "Saved demo records could not be read. Safe samples are loaded. Reset Demo Data to replace the damaged copy.";
  }
  function save() {
    try {
      localStorage.setItem(C.KEY, JSON.stringify(state));
      storageMessage = recoveredState
        ? "Saved demo records could not be read. Safe sample records have been restored."
        : "";
      return true;
    } catch (err) {
      storageMessage =
        "Browser storage is unavailable or full. This page works in memory, but navigation or refresh may discard changes.";
      showStorageWarning();
      return false;
    }
  }
  function showStorageWarning() {
    const el = $("#storage-warning");
    if (el)
      el.innerHTML = storageMessage
        ? `<div class="demo-notice warning" role="status">${esc(storageMessage)}</div>`
        : "";
  }
  function setSession(value) {
    session = value;
    try {
      if (value) sessionStorage.setItem(C.SESSION, JSON.stringify(value));
      else {
        sessionStorage.removeItem(C.SESSION);
        sessionStorage.removeItem("employeeName");
      }
    } catch (err) {
      toast(
        "Browser session storage is unavailable. Demo entry cannot survive navigation.",
      );
      return false;
    }
    return true;
  }
  function toast(text) {
    clearTimeout(toastTimer);
    $("#toast").textContent = text;
    toastTimer = setTimeout(() => ($("#toast").textContent = ""), 5000);
  }
  const isAdmin = () => session?.role === "admin",
    permitted = () =>
      isAdmin()
        ? state.scans
        : state.scans.filter((r) => r.userId === session.id),
    mine = () => state.scans.filter((r) => r.userId === session.id);
  const scanLink = (file, id) => file + "?scan=" + encodeURIComponent(id);
  const selectedScan = () => {
    const id = new URLSearchParams(location.search).get("scan");
    return (
      permitted().find((r) => r.id === id) || (!id ? permitted()[0] : null)
    );
  };
  function head(title, description, actions = "") {
    return `<div class="page-title-row"><div><h1>${esc(title)}</h1><p>${esc(description)}</p></div><div class="actions">${actions}</div></div>`;
  }
  function shell() {
    const admin = isAdmin(),
      employeeSection = location.hash.slice(1) || "status";
    const links = [
      ["employee.html", "Employee Status", "employee"],
      ["employee.html#activity", "My Activity", "activity"],
      ["file-scan.html", "File Scan", "file-scan"],
      ["risk-analysis.html", "Risk Analysis", "risk-analysis"],
      ["transfer.html", "Share / Transfer", "transfer"],
      ...(admin
        ? [
            ["dashboard.html", "Dashboard", "dashboard"],
            ["incidents.html", "Incidents", "incidents"],
          ]
        : []),
      ["employee.html#about", "About / Scope", "about"],
    ];
    const active =
      page === "employee"
        ? employeeSection === "status"
          ? "employee"
          : employeeSection
        : page;
    app.innerHTML = `<header class="agent-header"><div class="brand"><span class="brand-icon" aria-hidden="true">🛡️</span><div><h2>Company Data Protection</h2><small>${esc(session.name)} · ${admin ? "Administrator" : "Employee"} · ${session.mode === "demo" ? "Demo entry" : "Backend sign-in"}</small></div></div><button class="logout-btn" data-action="logout">Logout</button></header><div class="agent-layout"><nav class="agent-sidebar" aria-label="Project navigation">${links.map(([url, label, key]) => `<a class="nav-item ${key === active ? "active" : ""}" ${key === active ? 'aria-current="page"' : ""} href="${url}">${label}</a>`).join("")}</nav><main class="agent-content" id="content" tabindex="-1"><div id="storage-warning"></div><div id="page-content">${content()}</div><footer>Phase I prototype: scans use predefined fictional scenarios and illustrative policy scores. No file contents are read, uploaded, or saved. No email, cloud upload, real transfer interception, operating-system monitoring, or network monitoring occurs.</footer></main></div>`;
    showStorageWarning();
    bindPage();
  }
  function content() {
    switch (page) {
      case "employee":
        return employee();
      case "dashboard":
        return dashboard();
      case "file-scan":
        return scanPage();
      case "risk-analysis":
        return riskPage();
      case "incidents":
        return incidentPage();
      case "transfer":
        return transferPage();
      case "blocked":
        return blockedPage();
      default:
        return "";
    }
  }
  function stats(rows) {
    const t = C.totals(rows);
    return `<section class="stats-grid" aria-label="Scan decision totals">${[
      ["Files scanned", t.scans, "One final decision per scan", ""],
      ["Allowed", t.Allow, "Low risk", "allow"],
      ["Warnings", t.Warn, "Medium risk", "warn"],
      ["Blocked", t.Block, "High + Critical", "block"],
    ]
      .map(
        ([label, count, hint, style]) =>
          `<article class="stat-card ${style}"><h3>${label}</h3><div class="stat-number" data-count="${label}">${count}</div><small>${hint}</small></article>`,
      )
      .join("")}</section>`;
  }
  function scanTable(rows) {
    return rows.length
      ? `<div class="table-wrapper"><table><thead><tr><th scope="col">File / scan</th><th scope="col">Employee / time</th><th scope="col">Risk</th><th scope="col">Decision</th><th scope="col">Details</th></tr></thead><tbody>${rows
          .map((r) => {
            const p = C.policy(r.score);
            return `<tr><td>${esc(r.filename)}<small>${esc(r.type)} · ${size(r.size)}</small><small class="mono" title="${esc(r.id)}">SCN-${esc(r.id.slice(-8))}</small></td><td>${esc(r.userId)}<small>${esc(fmt(r.time))}</small></td><td>${badge(p.level)}<small>${r.score}/100</small></td><td>${badge(p.decision)}</td><td><a class="secondary-btn" href="${scanLink("risk-analysis.html", r.id)}">Details</a></td></tr>`;
          })
          .join("")}</tbody></table></div>`
      : '<p class="empty">No scan records yet. Run a demo scan to begin.</p>';
  }
  function riskDistribution(rows) {
    const t = C.totals(rows);
    return `<section class="info-card"><h2>Risk distribution</h2><div class="risk-rows">${["Low", "Medium", "High", "Critical"].map((level) => `<div class="risk-row"><span>${level}</span><div class="risk-track" role="img" aria-label="${level}: ${t[level]} scans"><div class="risk-fill ${level.toLowerCase()}" style="width:${t.scans ? (t[level] / t.scans) * 100 : 0}%"></div></div><strong>${t[level]}</strong></div>`).join("")}</div><p class="help" style="margin-top:15px">Critical notifications are separate from scan totals.</p></section>`;
  }
  function notifications() {
    const rows = isAdmin()
      ? state.notifications.slice(0, 6)
      : state.incidents
          .filter((i) => mine().some((r) => r.id === i.scanId))
          .slice(0, 6)
          .map((i) => {
            const r = state.scans.find((r) => r.id === i.scanId);
            return {
              scanId: r.id,
              time: r.time,
              text: C.SCENARIOS[r.scenario].reason,
            };
          });
    return `<section class="info-card"><h2>${isAdmin() ? "Critical notifications" : "Recent notifications"}</h2>${rows.length ? `<ul class="notification-list">${rows.map((n) => `<li><p>${esc(n.text)}</p><small>${esc(state.scans.find((r) => r.id === n.scanId)?.filename)} · ${esc(fmt(n.time))}</small></li>`).join("")}</ul>` : '<p class="empty">No notifications yet.</p>'}</section>`;
  }
  function employee() {
    const section = location.hash.slice(1) || "status";
    if (section === "activity") {
      const rows = state.activities.filter((a) => a.userId === session.id);
      return (
        head(
          "My Activity",
          "Your scans, confirmed warnings, simulated transfers, and blocked attempts.",
        ) +
        `<section class="info-card">${
          rows.length
            ? `<ul class="notification-list">${rows
                .map((a) => {
                  const r = state.scans.find((r) => r.id === a.scanId),
                    p = C.policy(r.score),
                    label = {
                      scan: "Demo scan completed",
                      transfer: "Simulated transfer completed",
                      "warning-confirmed":
                        "Warning confirmed; simulated transfer completed",
                      blocked: "Simulated transfer blocked",
                    }[a.type];
                  return `<li><p><strong>${label}</strong> · ${esc(r.filename)}</p><small>${esc(fmt(a.time))}${a.destination ? " · " + esc(a.destination) : ""}</small><span>${badge(p.level)} ${badge(p.decision)}</span></li>`;
                })
                .join("")}</ul>`
            : '<p class="empty">No activity yet. Run a demo scan first.</p>'
        }</section>`
      );
    }
    if (section === "about" || section === "settings")
      return (
        head(
          "About this prototype",
          "Implemented frontend workflow and future development.",
        ) +
        `<section class="info-card"><h2>What works now</h2><p>Demo entry, four deterministic scan scenarios, linked records, policy decisions, simulated transfers, persistent local reviews, and metadata reports.</p><h2>Scope and limits</h2><p>This is a browser demonstration, not endpoint security software. No USB, application, device, or network activity is monitored. No real transfer is blocked.</p><p>Real backend sign-in is available separately. Scan and review records remain local fictional metadata, even after backend sign-in. Frontend role separation is not a security boundary.</p><h2>Planned work</h2><p>Regex/NLP content detection, evaluated behaviour models, validated thresholds, server-side scan/review permissions, and approved transfer integrations.</p></section>`
      );
    return (
      head(
        "Employee workspace",
        "Welcome, " +
          session.name +
          ". Follow a demo file from scan to policy decision.",
        `<a class="primary-btn" href="file-scan.html">Run Demo Scan</a>`,
      ) +
      `<div class="demo-notice">Demo workspace ready. Your device is not being secured or monitored by this website.</div>` +
      stats(mine()) +
      `<div class="two-column"><section class="info-card"><div class="panel-head"><h2>Recent scans</h2><a href="risk-analysis.html">View scan history</a></div>${scanTable(mine().slice(0, 5))}</section>${notifications()}</div>` +
      riskDistribution(mine())
    );
  }
  function dashboard() {
    return (
      head(
        "Administrator dashboard",
        "Totals and incidents use the same shared demo records.",
        `<button class="secondary-btn" data-action="refresh">Refresh Records</button><button class="secondary-btn" data-action="export">Export CSV</button>`,
      ) +
      stats(state.scans) +
      `<div class="demo-notice">${state.users.filter((u) => u.role === "employee").length} fictional employee accounts · ${state.incidents.length} incidents · ${state.incidents.filter((i) => i.status !== "Resolved").length} pending reviews. Feedback never changes the original scan decision.</div><div class="two-column"><section class="info-card"><div class="panel-head"><h2>Recent scans</h2><a href="incidents.html">Review incidents</a></div>${scanTable(state.scans.slice(0, 5))}</section>${notifications()}</div>` +
      riskDistribution(state.scans) +
      `<section class="info-card"><h2>Demo data controls</h2><p class="help">CSV contains metadata and fictional review notes only. Keep notes non-sensitive.</p><div class="actions"><button class="danger-btn" data-action="clear">Clear Scan Records</button><button class="danger-btn" data-action="reset">Reset Demo Data</button></div></section>`
    );
  }
  function result(r) {
    const p = C.policy(r.score),
      d = C.SCENARIOS[r.scenario];
    return `<div class="score-number">${r.score}<small> / 100</small></div>${badge(p.level)} ${badge(p.decision)}<p class="help">Illustrative policy score</p><dl class="detail-grid"><div><dt>Scan ID</dt><dd class="mono">${esc(r.id)}</dd></div><div><dt>Time</dt><dd>${esc(fmt(r.time))}</dd></div><div><dt>File details</dt><dd>${esc(r.filename)} · ${size(r.size)} · ${esc(r.type)}</dd></div><div><dt>Selected scenario</dt><dd>${esc(d.title)}</dd></div><div><dt>Scenario findings</dt><dd>${d.categories.map(esc).join("<br>")}</dd></div><div><dt>Decision explanation</dt><dd>${esc(d.reason)}</dd></div></dl><div class="demo-notice"><strong>Suggested action</strong><br>${esc(d.suggestion)}${p.level === "Critical" ? "<br>A demo administrator notification was created." : ""}</div><p class="help">The scenario supplies these findings. No file content was inspected and no AI inference occurred.</p>`;
  }
  function scanPage() {
    const r = mine().find((r) => r.id === latestId);
    return (
      head(
        "File Scan & Data Detection",
        "Choose file metadata and a labelled scenario. Results are deterministic demonstrations.",
      ) +
      `<div class="two-column"><section class="info-card"><h2>Prepare a demo scan</h2><form id="scan-form"><div class="upload-box" id="dropzone"><div class="upload-icon" aria-hidden="true">📂</div><h3>Drop one file here or browse</h3><label for="fileInput" class="help">TXT, CSV, PDF, DOCX, XLSX · maximum 50 MB</label><input type="file" id="fileInput" accept=".txt,.csv,.pdf,.docx,.xlsx" ${scanBusy ? "disabled" : ""}><p class="help">Only filename, size, and extension are used.</p></div><p class="selection" id="selectedFile">${selectedFile ? fileLabel() : "No file selected."}</p><label class="field">Demo scenario<select id="scenario" ${scanBusy ? "disabled" : ""}>${Object.entries(
        C.SCENARIOS,
      )
        .map(
          ([key, d]) =>
            `<option value="${key}" ${key === scenario ? "selected" : ""}>${esc(d.title)} — ${C.policy(d.score).level} (${d.score}/100)</option>`,
        )
        .join(
          "",
        )}</select></label><div class="actions"><button class="secondary-btn" type="button" data-action="sample" ${scanBusy ? "disabled" : ""}>Use Sample Metadata</button><button class="primary-btn" id="scanButton" ${scanBusy ? "disabled" : ""}>${scanBusy ? "Running Demo Scan…" : "Run Demo Scan"}</button></div><div id="scanMessage" role="alert"></div><div id="scan-progress" role="status" aria-live="polite">${scanBusy ? '<div class="operation-progress"></div>Applying predefined scenario findings…' : ""}</div></form><div class="demo-notice">No file contents are read, uploaded, or persisted. The selected scenario determines the result, regardless of filename or content.</div></section><section class="info-card" id="scanResults" aria-live="polite"><h2>Scan result</h2>${r ? result(r) + `<div class="actions"><a class="primary-btn" href="${scanLink("transfer.html", r.id)}">Simulate Transfer</a><a class="secondary-btn" href="${scanLink("risk-analysis.html", r.id)}">View Risk Analysis</a></div>` : '<p class="empty">Your scan result will appear here.</p>'}</section></div>`
    );
  }
  function fileLabel() {
    return (
      esc(selectedFile.name) +
      " · " +
      size(selectedFile.size) +
      " · " +
      esc(selectedFile.name.split(".").pop().toUpperCase()) +
      (selectedFile.sample ? " · fictional sample metadata" : "")
    );
  }
  function policyTable() {
    return `<section class="info-card"><h2>Shared demonstration policy</h2><div class="table-wrapper"><table><thead><tr><th>Inclusive score range</th><th>Risk level</th><th>Decision</th></tr></thead><tbody>${[
      ["0–30", "Low", "Allow"],
      ["31–60", "Medium", "Warn"],
      ["61–80", "High", "Block"],
      ["81–100", "Critical", "Block + Admin Alert"],
    ]
      .map((row) => `<tr>${row.map((x) => `<td>${esc(x)}</td>`).join("")}</tr>`)
      .join(
        "",
      )}</tbody></table></div><p class="help" style="margin-top:14px">Illustrative policy thresholds requiring future validation. These are not measured model predictions.</p></section>`;
  }
  function riskPage() {
    const rows = permitted(),
      r = selectedScan();
    return (
      head(
        "Risk Analysis & Assessment",
        "Inspect a saved scan. Changing pages never recalculates its score.",
      ) +
      `<section class="info-card"><label class="field">Saved scan<select id="risk-scan"><option value="">Choose a scan</option>${rows.map((s) => `<option value="${esc(s.id)}" ${s.id === r?.id ? "selected" : ""}>${esc(s.filename)} · ${s.score}/100 · ${esc(s.id.slice(-8))}</option>`).join("")}</select></label></section>${r ? `<div class="two-column"><section class="info-card"><h2>Original scan assessment</h2>${result(r)}<a class="primary-btn" href="${scanLink("transfer.html", r.id)}">Simulate Transfer</a></section><section class="info-card"><h2>Scenario factor breakdown</h2><p class="help">Fixed fictional inputs, not observed user behaviour or threat probabilities.</p><div class="risk-breakdown">${C.SCENARIOS[r.scenario].factors.map((value, i) => `<div class="breakdown-card"><h3>${C.FACTORS[i]}</h3><div class="breakdown-value"><span>Illustrative input</span><strong>${value}/100</strong></div><div class="progress-track"><div class="progress-fill" style="width:${value}%"></div></div></div>`).join("")}</div><h3 style="margin-top:20px">Weighted calculation</h3><div class="table-wrapper"><table><thead><tr><th>Factor</th><th>Weight</th><th>Input</th><th>Contribution</th></tr></thead><tbody>${C.SCENARIOS[r.scenario].factors.map((value, i) => `<tr><td>${C.FACTORS[i]}</td><td>${C.WEIGHTS[i] * 100}%</td><td>${value}</td><td>${(value * C.WEIGHTS[i]).toFixed(2)}</td></tr>`).join("")}</tbody></table></div><p class="help" style="margin-top:15px">Rounded weighted sum = ${r.score}/100. No randomness or ML inference.</p></section></div>` : '<p class="empty">No accessible scan selected. Run a demo scan first.</p>'}${policyTable()}<section class="info-card"><h2>Scan history</h2>${searchFilters(false)}<div id="history-results">${scanTable(rows)}</div></section>`
    );
  }
  function searchFilters(incidents) {
    return `<div class="filters"><label class="field">${incidents ? "Search file, employee, or incident" : "Search filename"}<input type="search" id="search" maxlength="240" placeholder="Search…"></label><label class="field">Risk<select id="risk-filter">${options(["All risks", "Low", "Medium", "High", "Critical"])}</select></label><label class="field">Decision<select id="decision-filter">${options(["All decisions", "Allow", "Warn", "Block"])}</select></label>${incidents ? `<label class="field">Status<select id="status-filter">${options(["All statuses", "Open", "Under Review", "Resolved"])}</select></label><label class="field">Review<select id="feedback-filter">${options(["All reviews", "Pending review", "Genuine threat", "False alarm"])}</select></label>` : ""}<label class="field">Sort<select id="sort">${options(["Newest first", "Oldest first"])}</select></label></div><p class="help" id="result-count" aria-live="polite"></p>`;
  }
  function incidentTable(rows) {
    return rows.length
      ? `<div class="table-wrapper"><table><thead><tr><th>Incident / file</th><th>Employee / event time</th><th>Risk / decision</th><th>Status / review</th><th>Details</th></tr></thead><tbody>${rows
          .map((i) => {
            const r = state.scans.find((r) => r.id === i.scanId),
              p = C.policy(r.score);
            return `<tr><td><span class="mono" title="${esc(i.id)}">INC-${esc(i.id.slice(-8))}</span><small>${esc(r.filename)}</small></td><td>${esc(r.userId)}<small>${esc(fmt(r.time))}</small></td><td>${badge(p.level)} ${r.score}/100<small>${badge(p.decision)}</small></td><td>${badge(i.status)}<small>${esc(i.feedback)}</small></td><td><button class="secondary-btn" data-review="${esc(i.id)}">Review</button></td></tr>`;
          })
          .join("")}</tbody></table></div>`
      : '<p class="empty">No matching incidents.</p>';
  }
  function incidentPage() {
    return (
      head(
        "Incident Management",
        "Review linked scans. Feedback and status persist locally; original policy decisions remain unchanged.",
        `<button class="secondary-btn" data-action="export">Export CSV</button>`,
      ) +
      `<div class="stats-grid">${[
        ["Total incidents", state.incidents.length],
        ["Open", state.incidents.filter((i) => i.status === "Open").length],
        [
          "Under Review",
          state.incidents.filter((i) => i.status === "Under Review").length,
        ],
        [
          "Resolved",
          state.incidents.filter((i) => i.status === "Resolved").length,
        ],
      ]
        .map(
          ([name, value]) =>
            `<article class="stat-card"><h3>${name}</h3><div class="stat-number">${value}</div></article>`,
        )
        .join(
          "",
        )}</div><section class="info-card">${searchFilters(true)}<div id="incident-results">${incidentTable(state.incidents)}</div></section>`
    );
  }
  function transferPage() {
    const rows = mine(),
      id = new URLSearchParams(location.search).get("scan"),
      r = rows.find((r) => r.id === id);
    return (
      head(
        "Share / Transfer",
        "Every simulated transfer follows the selected scan’s original policy.",
      ) +
      `<div class="two-column"><section class="info-card"><h2>Simulate a transfer</h2><div class="demo-notice">Demo transfer only — no file leaves this application.</div><form id="transfer-form"><label class="field">Your scanned record<select id="transfer-scan" required><option value="">Choose a scanned file</option>${rows.map((s) => `<option value="${esc(s.id)}" ${s.id === r?.id ? "selected" : ""}>${esc(s.filename)} · ${C.policy(s.score).decision} · ${esc(s.id.slice(-8))}</option>`).join("")}</select></label><label class="field">Fictional destination<select id="destination">${options(C.DESTINATIONS)}</select></label><button class="primary-btn" id="transfer-button" ${rows.length ? "" : "disabled"}>Simulate Transfer</button><div id="transfer-result" role="status" aria-live="polite"></div></form>${rows.length ? "" : '<p class="empty">No scanned records. Run a demo scan first.</p>'}</section><section class="info-card"><h2>Decision preview</h2><div id="transfer-preview">${r ? result(r) : '<p class="empty">Choose a scanned record to see its policy.</p>'}</div></section></div>`
    );
  }
  function blockedPage() {
    const r = selectedScan();
    return (
      head(
        "Blocked transfer explanation",
        "“Blocked” means the demonstration prevents its own simulated transfer.",
      ) +
      `<section class="info-card">${r && C.policy(r.score).decision === "Block" ? result(r) : '<p class="empty">No accessible blocked scan was selected.</p>'}<div class="actions"><a class="primary-btn" href="file-scan.html">Run Another Demo Scan</a><a class="secondary-btn" href="employee.html">Employee Workspace</a></div></section>`
    );
  }
  function filterRows() {
    const inc = page === "incidents",
      search = $("#search").value.toLowerCase(),
      risk = $("#risk-filter").value,
      decision = $("#decision-filter").value;
    let rows = (
      inc
        ? state.incidents.map((i) => ({
            i,
            r: state.scans.find((r) => r.id === i.scanId),
          }))
        : permitted().map((r) => ({ r }))
    ).filter(({ i, r }) => {
      const p = C.policy(r.score),
        text = inc ? r.filename + " " + r.userId + " " + i.id : r.filename;
      return (
        text.toLowerCase().includes(search) &&
        (risk === "All risks" || p.level === risk) &&
        (decision === "All decisions" || p.decision === decision) &&
        (!inc ||
          (($("#status-filter").value === "All statuses" ||
            i.status === $("#status-filter").value) &&
            ($("#feedback-filter").value === "All reviews" ||
              i.feedback === $("#feedback-filter").value)))
      );
    });
    rows.sort(
      (a, b) =>
        (Date.parse(a.r.time) - Date.parse(b.r.time)) *
        ($("#sort").value === "Newest first" ? -1 : 1),
    );
    $("#result-count").textContent =
      rows.length + " matching " + (inc ? "incidents" : "scans");
    $(inc ? "#incident-results" : "#history-results").innerHTML = inc
      ? incidentTable(rows.map((x) => x.i))
      : scanTable(rows.map((x) => x.r));
  }
  function showDialog(html) {
    if (dialog.open) dialog.close();
    dialog.innerHTML = html;
    dialog.showModal();
  }
  function reviewModal(id) {
    if (!isAdmin()) return;
    const i = state.incidents.find((i) => i.id === id);
    if (!i) return;
    reviewId = id;
    const r = state.scans.find((r) => r.id === i.scanId);
    showDialog(
      `<h2 id="dialog-title">Administrator incident review</h2><p class="mono">${esc(i.id)}</p><p>Employee: ${esc(r.userId)}</p>${result(r)}<form id="review-form"><label class="field">Review classification<select name="feedback">${options(["Pending review", "Genuine threat", "False alarm"], i.feedback)}</select></label><label class="field">Incident status<select name="status">${options(["Open", "Under Review", "Resolved"], i.status)}</select></label><label class="field">Optional non-sensitive review note<textarea name="note" maxlength="500" placeholder="Fictional review notes only">${esc(i.note)}</textarea><small>Up to 500 characters. No personal data or secrets.</small></label><div id="review-error" role="alert"></div><div class="actions"><button class="secondary-btn" type="button" data-close>Cancel</button><button class="primary-btn">Save Feedback</button></div></form>`,
    );
  }
  function confirmAction(title, text, run) {
    showDialog(
      `<h2 id="dialog-title">${esc(title)}</h2><p>${esc(text)}</p><div class="actions"><button class="secondary-btn" data-close>Cancel</button><button class="danger-btn" id="confirm-action">Confirm</button></div>`,
    );
    $("#confirm-action").onclick = () => {
      dialog.close();
      run();
    };
  }
  function chooseFile(file, sample = false) {
    if (scanBusy) return;
    selectedFile = file ? { name: file.name, size: file.size, sample } : null;
    $("#selectedFile").textContent = selectedFile
      ? selectedFile.name +
        " · " +
        size(selectedFile.size) +
        " · " +
        selectedFile.name.split(".").pop().toUpperCase() +
        (sample ? " · fictional sample metadata" : "")
      : "No file selected.";
    const error = C.validateFile(selectedFile);
    $("#scanMessage").innerHTML = error
      ? `<div class="demo-notice error">${esc(error)}</div>`
      : "";
  }
  function finishTransfer(id, destination, confirmed) {
    try {
      const outcome = C.transfer(state, session.id, id, destination, confirmed);
      save();
      transferDone = true;
      const r = state.scans.find((r) => r.id === id);
      $("#transfer-result").innerHTML =
        `<div class="demo-notice ${outcome === "blocked" ? "error" : ""}">${outcome === "blocked" ? "Simulated transfer blocked. " + esc(C.SCENARIOS[r.scenario].reason) : "Simulated transfer completed inside this prototype."}${r.score > 80 ? " A demo administrator notification was created." : ""}<br>No file left this application.</div>${outcome === "blocked" ? `<a class="secondary-btn" href="${scanLink("blocked.html", id)}">View Block Explanation</a>` : ""}`;
    } catch (err) {
      toast(err.message);
      $("#transfer-button").disabled = false;
    } finally {
      transferBusy = false;
    }
  }
  function bindPage() {
    if (page === "file-scan") {
      $("#scenario").onchange = (e) => {
        scenario = e.target.value;
        if (selectedFile?.sample) {
          selectedFile = null;
          $("#selectedFile").textContent =
            "Scenario changed. Load its sample metadata or choose a file.";
        }
      };
      $("#fileInput").onchange = (e) => chooseFile(e.target.files[0]);
      const drop = $("#dropzone");
      ["dragenter", "dragover"].forEach((type) =>
        drop.addEventListener(type, (e) => {
          e.preventDefault();
          drop.classList.add("drag");
        }),
      );
      ["dragleave", "drop"].forEach((type) =>
        drop.addEventListener(type, (e) => {
          e.preventDefault();
          drop.classList.remove("drag");
        }),
      );
      drop.addEventListener("drop", (e) => {
        if (e.dataTransfer.files.length !== 1) {
          $("#scanMessage").innerHTML =
            '<div class="demo-notice error">Drop exactly one file.</div>';
          return;
        }
        chooseFile(e.dataTransfer.files[0]);
      });
      $("#scan-form").onsubmit = async (e) => {
        e.preventDefault();
        if (scanBusy) return;
        const error = C.validateFile(selectedFile);
        if (error) {
          $("#scanMessage").innerHTML =
            `<div class="demo-notice error">${esc(error)}</div>`;
          return;
        }
        const file = { ...selectedFile },
          chosen = scenario;
        scanBusy = true;
        shell();
        await new Promise((resolve) => setTimeout(resolve, 650));
        try {
          syncBeforeMutation();
          C.ensureUser(state, session);
          const r = C.addScan(state, session.id, file, chosen);
          latestId = r.id;
          save();
          toast(
            "Demo scan complete. Findings came from the selected scenario.",
          );
        } catch (err) {
          toast(err.message);
        } finally {
          scanBusy = false;
          shell();
        }
      };
    }
    if (page === "risk-analysis")
      $("#risk-scan").onchange = (e) => {
        const url = new URL(location.href);
        if (e.target.value) url.searchParams.set("scan", e.target.value);
        else url.searchParams.delete("scan");
        history.replaceState(null, "", url);
        shell();
      };
    if (page === "incidents" || page === "risk-analysis") {
      [
        "search",
        "risk-filter",
        "decision-filter",
        "status-filter",
        "feedback-filter",
        "sort",
      ].forEach((id) => {
        const el = $("#" + id);
        if (el)
          el.addEventListener(id === "search" ? "input" : "change", filterRows);
      });
      filterRows();
    }
    if (page === "transfer") {
      $("#transfer-scan").onchange = () => {
        transferDone = false;
        $("#transfer-button").disabled = false;
        $("#transfer-result").innerHTML = "";
        const r = mine().find((r) => r.id === $("#transfer-scan").value);
        $("#transfer-preview").innerHTML = r
          ? result(r)
          : '<p class="empty">Choose a scanned record.</p>';
      };
      $("#destination").onchange = () => {
        transferDone = false;
        $("#transfer-button").disabled = !mine().length;
        $("#transfer-result").innerHTML = "";
      };
      $("#transfer-form").onsubmit = (e) => {
        e.preventDefault();
        if (transferBusy || transferDone) return;
        syncBeforeMutation();
        const id = $("#transfer-scan").value,
          destination = $("#destination").value,
          r = mine().find((r) => r.id === id);
        if (!r) {
          toast("Choose one of your scanned records first.");
          return;
        }
        transferBusy = true;
        $("#transfer-button").disabled = true;
        if (C.policy(r.score).decision === "Warn") {
          showDialog(
            `<h2 id="dialog-title">Confirm warning</h2><p>${esc(C.SCENARIOS[r.scenario].reason)}</p><div class="demo-notice warning">${esc(r.filename)} → ${esc(destination)}<br>${esc(C.SCENARIOS[r.scenario].suggestion)}</div><p>Demo transfer only — no file leaves this application.</p><div class="actions"><button class="secondary-btn" data-close>Cancel</button><button class="primary-btn" id="confirm-transfer">Confirm Demo Transfer</button></div>`,
          );
          $("#confirm-transfer").onclick = () => {
            syncBeforeMutation();
            finishTransfer(id, destination, true);
            dialog.close();
          };
        } else finishTransfer(id, destination, false);
      };
    }
  }
  function syncBeforeMutation() {
    try {
      const raw = localStorage.getItem(C.KEY);
      if (raw) state = C.restore(raw);
    } catch (err) {
      /* Continue with validated in-memory metadata and show storage notices on save. */
    }
  }
  function loginPage() {
    app.innerHTML = `<main id="content" class="entry-wrap"><section class="login-card"><div class="shield" aria-hidden="true">🛡️</div><h1>Company Data Protection</h1><p>Choose a role to explore the connected Phase I demonstration.</p><div class="actions"><button class="primary-btn" data-enter="employee">Enter Employee Demo</button><button class="secondary-btn" data-enter="admin">Enter Admin Demo</button></div><div class="demo-notice">Demo entry does not authenticate an account. Findings, transfers, and local reviews are fictional.</div><details id="backend-access"><summary>Backend sign-in / registration</summary><p class="help" style="margin-top:12px">Uses the real local FastAPI authentication endpoints. Scan and review data still remain a browser demo.</p><p class="help">Start the backend, then <a href="http://127.0.0.1:8000/app">open the local backend website</a> to register or sign in. Demo entry works without it.</p><form id="loginForm"><label class="field">Action<select id="auth-mode">${options(["Sign in", "Register"])}</select></label><label class="field">Username<input id="employeeId" name="username" required minlength="3" maxlength="100" autocomplete="username"></label><label class="field" id="email-field" hidden>Email<input id="email" name="email" type="email" maxlength="150" autocomplete="email"></label><label class="field">Password<input id="password" name="password" type="password" required maxlength="72" autocomplete="current-password"></label><p class="help" id="password-help">Your password goes only to your local backend and is never saved in browser storage.</p><button class="primary-btn" id="loginButton">Sign in to Backend</button><div id="loginMessage" role="status" aria-live="polite"></div></form></details><div id="storage-warning"></div><p class="help" style="margin-top:20px">No device monitoring or real transfer blocking occurs.</p><button class="danger-btn" data-action="reset">Reset Demo Data</button></section></main>`;
    showStorageWarning();
    $("#auth-mode").onchange = () => {
      const register = $("#auth-mode").value === "Register";
      $("#email-field").hidden = !register;
      $("#email").required = register;
      $("#password").minLength = register ? 8 : 1;
      $("#password").autocomplete = register
        ? "new-password"
        : "current-password";
      $("#password-help").textContent = register
        ? "Use 8–72 characters, including uppercase, lowercase, a number, and a symbol. Maximum 72 UTF-8 bytes."
        : "Your password goes only to your local backend and is never saved in browser storage.";
      $("#loginButton").textContent = register
        ? "Create Backend Account"
        : "Sign in to Backend";
      $("#loginMessage").textContent = "";
    };
    $("#loginForm").onsubmit = backendAuth;
  }
  let authBusy = false;
  async function api(path, method = "GET", data = null, token = null) {
    const controller = new AbortController(),
      timer = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(apiBase + path, {
        method,
        headers: {
          ...(data ? { "Content-Type": "application/json" } : {}),
          ...(token ? { Authorization: "Bearer " + token } : {}),
        },
        body: data ? JSON.stringify(data) : undefined,
        signal: controller.signal,
      });
      const body = await response.json();
      if (!response.ok)
        throw Error(
          typeof body.detail === "string"
            ? body.detail
            : Array.isArray(body.detail)
              ? body.detail.map((x) => x.msg).join(" ")
              : "Backend request failed.",
        );
      return body;
    } catch (err) {
      if (err.name === "AbortError" || err instanceof TypeError)
        throw Error(
          "Could not reach the local backend. Start it using README instructions, or use demo entry.",
        );
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
  async function backendAuth(e) {
    e.preventDefault();
    if (authBusy) return;
    authBusy = true;
    const register = $("#auth-mode").value === "Register",
      button = $("#loginButton"),
      password = $("#password").value;
    button.disabled = true;
    $("#auth-mode").disabled = true;
    $("#loginMessage").textContent = register
      ? "Creating account…"
      : "Signing in…";
    try {
      if (new TextEncoder().encode(password).length > 72)
        throw Error("Password exceeds the 72 UTF-8 byte limit.");
      const data = { username: $("#employeeId").value.trim(), password };
      if (register) {
        data.email = $("#email").value.trim();
        await api("/api/register", "POST", data);
        $("#password").value = "";
        $("#auth-mode").value = "Sign in";
        $("#auth-mode").dispatchEvent(new Event("change"));
        $("#loginMessage").textContent =
          "Account created. Sign in with the same username and password. New accounts are employees.";
      } else {
        const response = await api("/api/login", "POST", data);
        const user = await api("/api/me", "GET", null, response.access_token);
        const value = {
          id: "API-" + user.id,
          name: user.username,
          role: user.role,
          mode: "backend",
          token: response.access_token,
        };
        C.ensureUser(state, value);
        save();
        $("#password").value = "";
        if (setSession(value))
          location.href =
            user.role === "admin" ? "dashboard.html" : "employee.html";
      }
    } catch (err) {
      $("#loginMessage").textContent = err.message;
    } finally {
      authBusy = false;
      button.disabled = false;
      $("#auth-mode").disabled = false;
    }
  }
  async function boot() {
    if (page === "login") {
      loginPage();
      return;
    }
    try {
      const raw = sessionStorage.getItem(C.SESSION);
      if (raw) session = JSON.parse(raw);
    } catch (err) {}
    if (!session || !["demo", "backend"].includes(session.mode)) {
      setSession(null);
      location.replace("login.html");
      return;
    }
    if (session.mode === "demo") {
      const user = state.users.find(
        (u) => u.id === session.id && ["EMP001", "ADMIN001"].includes(u.id),
      );
      if (!user) {
        setSession(null);
        location.replace("login.html");
        return;
      }
      session = { id: user.id, name: user.name, role: user.role, mode: "demo" };
    } else {
      try {
        const user = await api("/api/me", "GET", null, session.token);
        session = {
          id: "API-" + user.id,
          name: user.username,
          role: user.role,
          mode: "backend",
          token: session.token,
        };
        setSession(session);
      } catch (err) {
        setSession(null);
        location.replace("login.html#backend");
        return;
      }
    }
    C.ensureUser(state, session);
    save();
    if (["dashboard", "incidents"].includes(page) && !isAdmin()) {
      location.replace("employee.html");
      return;
    }
    shell();
  }
  dialog.addEventListener("close", () => {
    if (transferBusy) {
      transferBusy = false;
      if ($("#transfer-button")) $("#transfer-button").disabled = false;
      toast("Warning cancelled. No simulated transfer was recorded.");
    }
  });
  dialog.addEventListener("submit", (e) => {
    if (e.target.id !== "review-form") return;
    e.preventDefault();
    if (!isAdmin()) return;
    const f = new FormData(e.target);
    try {
      syncBeforeMutation();
      C.review(
        state,
        reviewId,
        f.get("feedback"),
        f.get("note"),
        f.get("status"),
      );
      save();
      dialog.close();
      shell();
      toast("Feedback saved locally. Original scan decision is unchanged.");
    } catch (err) {
      $("#review-error").innerHTML =
        `<div class="demo-notice error">${esc(err.message)}</div>`;
    }
  });
  document.addEventListener("click", (e) => {
    const anchor = e.target.closest("a");
    if (anchor && (scanBusy || transferBusy || authBusy)) {
      e.preventDefault();
      toast("Wait for the current operation to finish.");
      return;
    }
    const b = e.target.closest("button");
    if (!b || b.disabled) return;
    if (b.hasAttribute("data-close")) {
      dialog.close();
      return;
    }
    if (scanBusy || transferBusy || authBusy) {
      if (b.id !== "confirm-transfer" && b.id !== "loginButton")
        toast("Wait for the current operation to finish.");
      return;
    }
    if (b.dataset.enter) {
      const user = state.users.find(
        (u) => u.id === (b.dataset.enter === "admin" ? "ADMIN001" : "EMP001"),
      );
      if (setSession({ ...user, mode: "demo" }))
        location.href =
          user.role === "admin" ? "dashboard.html" : "employee.html";
      return;
    }
    if (b.dataset.review) {
      reviewModal(b.dataset.review);
      return;
    }
    const action = b.dataset.action;
    if (action === "sample") {
      $("#fileInput").value = "";
      chooseFile({ name: C.SCENARIOS[scenario].filename, size: 8192 }, true);
    }
    if (action === "logout") {
      setSession(null);
      location.href = "login.html";
    }
    if (action === "refresh") {
      syncBeforeMutation();
      shell();
      toast(
        "Dashboard refreshed from shared records. No values were invented.",
      );
    }
    if (action === "reset" && (page === "login" || isAdmin()))
      confirmAction(
        "Reset Demo Data?",
        "Replace all local demo scans, reviews, activity, notifications, and fictional accounts with four safe sample scans. Backend accounts are not deleted. You will be logged out.",
        () => {
          recoveredState = false;
          state = C.seed();
          save();
          setSession(null);
          location.href = "login.html";
        },
      );
    if (action === "clear" && isAdmin())
      confirmAction(
        "Clear Scan Records?",
        "Remove local demo scans and their incidents, reviews, notifications, and activity. Fictional accounts and backend accounts remain.",
        () => {
          state.scans = [];
          state.incidents = [];
          state.activities = [];
          state.notifications = [];
          save();
          shell();
          toast("Local scan records cleared.");
        },
      );
    if (action === "export" && isAdmin()) {
      const blob = new Blob([C.csv(state)], { type: "text/csv;charset=utf-8" }),
        url = URL.createObjectURL(blob),
        a = document.createElement("a");
      a.href = url;
      a.download = "dlp-demo-report.csv";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("Demo metadata CSV generated.");
    }
  });
  window.addEventListener("hashchange", () => {
    if (page === "employee" && session) shell();
  });
  window.addEventListener("storage", (e) => {
    if (e.key !== C.KEY || scanBusy || transferBusy || authBusy) return;
    try {
      state = e.newValue ? C.restore(e.newValue) : C.seed();
      if (dialog.open) dialog.close();
      if (page === "login") loginPage();
      else if (session) shell();
      toast("Shared demo records updated from another tab.");
    } catch (err) {
      toast("Invalid saved data from another tab was ignored.");
    }
  });
  boot()
    .then(() => {
      if (page === "login" && location.hash === "#backend") {
        $("#backend-access").open = true;
        $("#loginMessage").textContent =
          "Your backend session ended or the server is unavailable. Sign in again, or choose demo entry.";
      }
    })
    .catch((err) => {
      app.innerHTML = `<main class="entry-wrap"><section class="login-card"><h1>Could not open workspace</h1><p>${esc(err.message)}</p><a href="login.html">Return to project entry</a></section></main>`;
    });
})();
