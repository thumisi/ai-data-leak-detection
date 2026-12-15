(() => {
  "use strict";
  const $ = (selector) => document.querySelector(selector);
  const app = $("#app");
  const page = document.body.dataset.page;
  const adminArea = page === "admin" || page === "incidents" || page === "admin-login";
  const signInPath = adminArea ? "admin-login.html" : "login.html";
  const sessionKey = "team-dlp-session-v1";
  const themeKey = "team-dlp-theme";
  const themes = ["dark", "light"];
  let token;

  function setTheme(theme) {
    document.documentElement.dataset.theme = themes.includes(theme) ? theme : "dark";
  }

  try {
    setTheme(localStorage.getItem(themeKey));
  } catch {
    setTheme("dark");
  }

  document.addEventListener("change", (event) => {
    if (!event.target.matches("#appearance")) return;
    const theme = event.target.value;
    setTheme(theme);
    try {
      localStorage.setItem(themeKey, theme);
    } catch {
      // The selected theme still applies to the current page.
    }
  });

  function appearanceControl() {
    const current = document.documentElement.dataset.theme;
    return `<label class="appearance">Theme
      <select id="appearance">
        ${themes.map((theme) => `<option value="${theme}" ${theme === current ? "selected" : ""}>${theme[0].toUpperCase() + theme.slice(1)}</option>`).join("")}
      </select>
    </label>`;
  }

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[character]);
  }

  async function api(path, { method = "GET", data, authenticated = false } = {}) {
    const file = data instanceof File;
    const headers = {};
    if (data !== undefined) headers["Content-Type"] = file ? "application/octet-stream" : "application/json";
    if (authenticated) headers.Authorization = "Bearer " + token;
    let response;
    try {
      response = await fetch(path, {
        method, headers,
        body: file ? data : data === undefined ? undefined : JSON.stringify(data),
        signal: AbortSignal.timeout(20000),
      });
    } catch {
      throw new Error("Could not reach the server. Check that the backend is running and try again.");
    }
    const result = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = result?.detail;
      if (authenticated && response.status === 401) {
        clearSession();
        location.replace(signInPath + "#backend");
      }
      throw new Error(typeof detail === "string" ? detail
        : Array.isArray(detail) ? detail.map((item) => item.msg).join(" ")
        : "The server could not complete the request.");
    }
    if (!result) throw new Error("The server returned an unexpected response.");
    return result;
  }

  function clearSession() {
    token = undefined;
    try {
      sessionStorage.removeItem(sessionKey);
    } catch {
      // Storage may be disabled.
    }
  }

  function loginPage(cloud, adminOnly) {
    const title = adminOnly ? "Admin Sign In" : "Sign in";
    app.innerHTML = `
      <main class="entry" id="content">
        <section class="intro">
          <p class="eyebrow"><span class="signal"></span> Data protection</p>
          <h1>Company data<br><span>protection.</span></h1>
          <p class="intro-copy">Scan documents for exposed credentials and contact lists, plus delivery and payroll records in spreadsheets. See which findings contribute to the risk score.</p>
          <dl class="facts">
            <div><dt>File formats</dt><dd>5</dd></div>
            <div><dt>Limit per file</dt><dd>1 MiB</dd></div>
            <div><dt>Score range</dt><dd>0–100</dd></div>
          </dl>
        </section>

        <section class="panel auth-panel" aria-labelledby="auth-title">
          <div class="panel-heading"><h2 id="auth-title">${title}</h2>${appearanceControl()}</div>
          <form id="loginForm">
            ${adminOnly ? "" : `<label class="field">Action
              <select id="auth-mode"><option value="signin">Sign in</option><option value="register">Register</option></select>
            </label>`}
            <label class="field" id="username-field">Username
              <input id="employeeId" name="username" minlength="3" maxlength="100" pattern="[A-Za-z0-9_.\\-]+" autocomplete="username">
            </label>
            <label class="field" id="email-field" hidden>Email
              <input id="email" name="email" type="email" maxlength="150" autocomplete="${cloud ? "username" : "email"}">
            </label>
            <label class="field">Password
              <input id="password" name="password" type="password" maxlength="72" required autocomplete="current-password">
            </label>
            <p class="help" id="password-help" hidden>Use at least six characters.</p>
            <button type="submit" class="button button-primary" id="loginButton">Sign in</button>
            <p class="status" id="loginMessage" role="status"></p>
          </form>
          <div class="auth-links">
            ${adminOnly ? '<a class="text-link" href="login.html">Employee Sign In</a>'
              : '<a class="text-link" href="admin-login.html">Admin Sign In</a>'}
          </div>
        </section>
      </main>`;

    const mode = $("#auth-mode");
    const username = $("#employeeId");
    const email = $("#email");
    const password = $("#password");
    const button = $("#loginButton");
    const status = $("#loginMessage");

    function updateForm() {
      const register = mode?.value === "register";
      username.required = !cloud || register;
      email.required = cloud || register;
      $("#username-field").hidden = !username.required;
      $("#email-field").hidden = !email.required;
      password.minLength = register ? 6 : 1;
      password.autocomplete = register ? "new-password" : "current-password";
      $("#password-help").hidden = !register;
      $("#auth-title").textContent = register ? "Create an account" : title;
      button.textContent = register ? "Create account" : "Sign in";
      status.textContent = "";
    }

    mode?.addEventListener("change", updateForm);
    updateForm();
    if (location.hash === "#backend") status.textContent = "Your session ended. Sign in again to continue.";

    $("#loginForm").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      const register = mode?.value === "register";
      const values = { username: username.value.trim(), email: email.value.trim(), password: password.value };
      if (mode) mode.disabled = true;
      button.disabled = true;
      status.textContent = register ? "Creating account…" : "Signing in…";
      try {
        if (new TextEncoder().encode(values.password).length > 72) {
          throw new Error("Password exceeds the 72 UTF-8 byte limit.");
        }
        if (register) {
          await api(cloud ? "/api/auth/signup" : "/api/register", { method: "POST", data: values });
          mode.value = "signin";
          password.value = "";
          updateForm();
          status.textContent = cloud
            ? "Check your inbox if email confirmation is required, then sign in."
            : "Registration request received. Try signing in. If it fails, try registering with a different username and email.";
          password.focus();
        } else {
          const data = cloud ? { email: values.email, password: values.password }
            : { username: values.username, password: values.password };
          const endpoint = adminOnly ? "/api/admin/login" : cloud ? "/api/auth/signin" : "/api/login";
          const result = await api(endpoint, { method: "POST", data });
          try {
            sessionStorage.setItem(sessionKey, JSON.stringify({ mode: "backend", token: result.access_token }));
          } catch {
            throw new Error("Allow browser session storage to sign in.");
          }
          location.assign(adminOnly ? "admin.html" : "overview.html");
        }
      } catch (error) {
        status.textContent = error.message;
      } finally {
        if (mode) mode.disabled = false;
        button.disabled = false;
      }
    });
  }

  const riskLevels = ["Low", "Medium", "High", "Critical"];

  function riskBadge(level) {
    const tone = riskLevels.includes(level) ? level.toLowerCase() : "";
    return `<span class="risk-level ${tone}">${escapeHtml(level)}</span>`;
  }

  function riskReasons(reasons) {
    return reasons.length ? `<ul class="findings">${reasons.map((reason) => `
      <li><div><strong>${escapeHtml(reason.label)}</strong>
        <span>${escapeHtml(reason.count)} ${reason.count === 1 ? "match" : "matches"}</span></div>
        <span class="points">+${escapeHtml(reason.points)} pts</span></li>`).join("")}</ul>`
      : '<p class="help">No findings matched the current rules.</p>';
  }

  function renderRisk(target, result) {
    const { filename, risk } = result;
    target.innerHTML = `
      <p class="filename">${escapeHtml(filename)}</p>
      <div class="score-row"><p class="score">${escapeHtml(risk.score)}<small> / 100</small></p>
        ${riskBadge(risk.level)}</div>
      <meter min="0" max="100" value="${escapeHtml(risk.score)}" aria-label="Risk score out of 100"></meter>
      ${riskReasons(risk.reasons)}`;
  }

  async function showActivityAlert(scanId) {
    const target = $("#activity-alert");
    target.hidden = true;
    try {
      const { alert } = await api("/api/scans/" + scanId + "/activity", { authenticated: true });
      if (alert) {
        target.innerHTML = `<strong>Unusual activity</strong>
          <p>This account completed ${escapeHtml(alert.scan_count)} scans in the
          ${escapeHtml(alert.window_minutes)} minutes ending with this scan.</p>`;
        target.hidden = false;
      }
    } catch (error) {
      target.textContent = "Could not check scan activity. " + error.message;
      target.hidden = false;
    }
  }

  function scanPage() {
    $("#workspace-content").innerHTML = `
      <header class="page-heading">
        <div><h1>File Scan</h1><p>Check for exposed credentials, contact lists, and sensitive spreadsheet records.</p></div>
      </header>
      <div class="work-grid">
        <section class="panel" aria-labelledby="scan-title">
          <div class="panel-heading"><h2 id="scan-title">Upload documents</h2></div>
          <p class="help">Supported formats are TXT, CSV, PDF, DOCX and XLSX.</p>
          <form id="backend-scan-form">
            <label class="file-field" for="fileInput">Choose files <small>Up to 1 MiB per file</small></label>
            <input id="fileInput" name="file" type="file" accept=".txt,.csv,.pdf,.docx,.xlsx" multiple required>
            <button class="button button-primary" type="submit">Scan files</button>
          </form>
        </section>
        <section class="panel result-panel" aria-labelledby="result-title">
          <div class="panel-heading"><h2 id="result-title">Scan results</h2></div>
          <p class="help" id="scan-progress" role="status">Each file gets its own score and findings.</p>
          <div id="backend-scan-status"></div>
          <aside class="activity-alert" id="activity-alert" role="status" hidden></aside>
        </section>
      </div>`;

    const form = $("#backend-scan-form");
    const results = $("#backend-scan-status");
    const progress = $("#scan-progress");
    const button = form.querySelector("button");
    const input = $("#fileInput");

    function resetResults() {
      results.replaceChildren();
      $("#activity-alert").hidden = true;
    }

    input.addEventListener("change", () => {
      resetResults();
      const count = input.files.length;
      progress.textContent = count
        ? `${count} ${count === 1 ? "file" : "files"} selected.`
        : "Each file gets its own score and findings.";
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled || !input.files.length) return;
      const files = Array.from(input.files);
      input.disabled = button.disabled = true;
      resetResults();
      let savedCount = 0;
      let latestScanId;
      try {
        for (const [index, file] of files.entries()) {
          if (!token) break;
          progress.textContent = `Scanning file ${index + 1} of ${files.length}…`;
          const row = document.createElement("article");
          row.className = "scan-result";
          results.append(row);
          try {
            if (!/\.(txt|csv|pdf|docx|xlsx)$/i.test(file.name) || !file.size || file.size > 1048576) {
              throw new Error("Choose a non-empty TXT, CSV, PDF, DOCX or XLSX file up to 1 MiB.");
            }
            const query = new URLSearchParams({ filename: file.name });
            const result = await api("/api/scans?" + query, {
              method: "POST", data: file, authenticated: true,
            });
            latestScanId = result.id;
            savedCount++;
            renderRisk(row, result);
            const link = document.createElement("a");
            link.className = "button button-secondary result-action";
            link.href = "risk-analysis.html?" + new URLSearchParams({ scan: result.id });
            link.textContent = "View saved risk assessment";
            link.setAttribute("aria-label", `View saved risk assessment for ${result.filename}`);
            row.append(link);
          } catch (error) {
            row.innerHTML = `<p class="filename">${escapeHtml(file.name)}</p><p class="help">${escapeHtml(error.message)}</p>`;
          }
        }
        if (!token) return;
        progress.textContent = `${savedCount} of ${files.length} ${files.length === 1 ? "file" : "files"} scanned.`;
        if (latestScanId !== undefined) await showActivityAlert(latestScanId);
      } finally {
        input.disabled = button.disabled = false;
      }
    });
  }

  async function riskPage() {
    $("#workspace-content").innerHTML = `
      <header class="page-heading">
        <div><h1>Risk Analysis</h1><p>See which findings contributed to the file’s score.</p></div>
        <a class="button button-secondary" href="file-scan.html">Scan another file</a>
      </header>
      <div class="work-grid">
        <section class="panel result-panel" aria-labelledby="result-title">
          <div class="panel-heading"><h2 id="result-title">Risk assessment</h2></div>
          <div id="backend-risk-result" role="status">Loading…</div>
          <a class="button button-secondary result-action" id="scan-policy" hidden>Check transfer policy</a>
          <aside class="activity-alert" id="activity-alert" role="status" hidden></aside>
        </section>
      </div>`;
    const target = $("#backend-risk-result");
    const id = new URLSearchParams(location.search).get("scan");
    if (!id || !/^\d+$/.test(id)) {
      target.textContent = "Scan a file and open its saved assessment to view it here.";
      return;
    }
    try {
      const scan = await api("/api/scans/" + id, { authenticated: true });
      renderRisk(target, scan);
      if (["High", "Critical"].includes(scan.risk.level)) {
        const status = document.createElement("p");
        status.className = "help";
        status.textContent = "Incident review: " + (reviewLabels[scan.review_status] ?? "Needs review");
        target.append(status);
      }
      const policyLink = $("#scan-policy");
      policyLink.href = "transfer.html?" + new URLSearchParams({ scan: id });
      policyLink.hidden = false;
      await showActivityAlert(id);
    } catch (error) {
      target.textContent = error.message;
    }
  }

  const scanDate = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

  function scanRows(items) {
    return items.map((item) => `
      <li><div><a href="risk-analysis.html?scan=${encodeURIComponent(item.id)}">${escapeHtml(item.filename)}</a>
        <span>${escapeHtml(scanDate.format(new Date(item.created_at)))}</span></div>
        <div class="row-risk"><span class="row-score">${escapeHtml(item.score)} / 100</span>${riskBadge(item.level)}</div></li>`).join("");
  }

  async function overviewPage() {
    $("#workspace-content").innerHTML = `
      <header class="page-heading">
        <div><h1>Overview</h1><p>Your latest 20 completed scans.</p></div>
        <a class="button button-primary" href="file-scan.html">Scan a file</a>
      </header>
      <dl class="metrics" aria-label="Recent scan summary">
        <div class="metric"><dt>Completed scans</dt><dd id="scan-count">—</dd></div>
        <div class="metric"><dt>High or Critical</dt><dd id="flagged-count">—</dd></div>
        <div class="metric"><dt>Latest risk score</dt><dd id="latest-score">—</dd></div>
      </dl>
      <div class="overview-grid">
        <section class="panel trend-panel" aria-labelledby="trend-title">
          <div class="panel-heading"><div><h2 id="trend-title">Risk score by scan</h2>
            <p class="chart-caption">Up to 10 recent scans, oldest to newest</p></div></div>
          <div id="scan-trend"><p class="help">Loading scan scores…</p></div>
        </section>
        <section class="panel mix-panel" aria-labelledby="risk-mix-title">
          <div class="panel-heading"><h2 id="risk-mix-title">Risk distribution</h2></div>
          <div class="risk-ring" id="risk-ring" hidden aria-hidden="true"></div>
          <ul class="risk-mix" id="risk-mix"></ul>
          <p class="help" id="risk-mix-empty">Risk levels appear after your first scan.</p>
        </section>
        <section class="panel recent-panel" aria-labelledby="recent-title">
          <div class="panel-heading"><h2 id="recent-title">Recent scans</h2>
            <a class="text-link" href="scan-history.html">View history</a></div>
          <p class="status" id="recent-status" role="status">Loading your scans…</p>
          <ul class="findings history-list" id="recent-scans"></ul>
        </section>
      </div>`;

    const status = $("#recent-status");
    try {
      const { items } = await api("/api/scans", { authenticated: true });
      $("#recent-scans").innerHTML = scanRows(items.slice(0, 5));
      const counts = Object.fromEntries(riskLevels.map((level) => [level, 0]));
      for (const item of items) counts[item.level]++;
      $("#scan-count").textContent = items.length;
      $("#flagged-count").textContent = counts.High + counts.Critical;
      $("#latest-score").textContent = items.length ? `${items[0].score} / 100` : "—";
      const trend = $("#scan-trend");
      trend.textContent = "";
      if (items.length) {
        const bars = items.slice(0, 10).reverse().map((item) => {
          const label = escapeHtml(`${item.filename}, scan ${item.id}, score ${item.score} out of 100. ${scanDate.format(new Date(item.created_at))}`);
          return `<li><a href="risk-analysis.html?scan=${encodeURIComponent(item.id)}" title="${label}" aria-label="${label}">
            <span class="trend-plot" aria-hidden="true"><span class="trend-fill" style="--score:${item.score}%"><span>${item.score}</span></span></span>
            <span class="trend-id" aria-hidden="true">#${escapeHtml(item.id)}</span>
          </a></li>`;
        }).join("");
        trend.innerHTML = `<div class="trend-chart">
          <div class="trend-axis" aria-hidden="true"><span>100</span><span>75</span><span>50</span><span>25</span><span>0</span></div>
          <ul class="trend-bars">${bars}</ul>
        </div>`;
        $("#risk-mix-empty").hidden = true;
        const ring = $("#risk-ring");
        let offset = 0;
        ring.style.background = `conic-gradient(${riskLevels.map((level) => {
          const start = offset;
          offset += counts[level] / items.length * 100;
          return `var(--chart-${level.toLowerCase()}) ${start}% ${offset}%`;
        }).join(", ")})`;
        ring.innerHTML = `<div><strong>${items.length}</strong><span>Scans</span></div>`;
        ring.hidden = false;
        $("#risk-mix").innerHTML = riskLevels.map((level) => `
          <li class="${level.toLowerCase()}"><span><i aria-hidden="true"></i>${level}</span><strong>${counts[level]}</strong></li>`).join("");
      } else {
        trend.innerHTML = '<p class="help chart-empty">Scan a file to see its score here.</p>';
      }
      status.textContent = items.length ? "" : "Your completed scans will appear here.";
    } catch (error) {
      $("#scan-trend").textContent = "Scan scores are unavailable.";
      $("#risk-mix-empty").textContent = "Risk distribution is unavailable.";
      status.textContent = error.message;
    }
  }

  function exportScanRows(items) {
    const rows = [
      ["Filename", "Scanned at (UTC)", "File risk score", "Risk level"],
      ...items.map(({ filename, created_at, score, level }) => [
        filename, new Date(created_at).toISOString(), score, level,
      ]),
    ];
    const csv = rows.map((row) => row.map((value) => {
      let cell = String(value);
      if (/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(cell)) cell = "'" + cell;
      return '"' + cell.replaceAll('"', '""') + '"';
    }).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "scan-history.csv";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function historyPage() {
    $("#workspace-content").innerHTML = `
      <header class="page-heading">
        <div><h1>Scan History</h1><p>Reopen and export your completed scans.</p></div>
        <a class="button button-primary" href="file-scan.html">Scan a file</a>
      </header>
      <section class="panel" aria-label="Saved scans">
        <p class="status" id="history-status" role="status">Loading your scans…</p>
        <ul class="findings history-list" id="history-list"></ul>
        <div class="history-actions">
          <button class="button button-secondary" type="button" id="history-more" hidden>Load older scans</button>
          <button class="button button-secondary" type="button" id="history-export" disabled>Export loaded scans as CSV</button>
        </div>
      </section>`;

    const list = $("#history-list");
    const more = $("#history-more");
    const status = $("#history-status");
    const exportButton = $("#history-export");
    const loadedScans = [];
    let cursor = null;

    async function load() {
      more.disabled = true;
      status.textContent = "Loading your scans…";
      try {
        const query = cursor === null ? "" : "?" + new URLSearchParams({ before: cursor });
        const { items, next_before } = await api("/api/scans" + query, { authenticated: true });
        list.insertAdjacentHTML("beforeend", scanRows(items));
        loadedScans.push(...items);
        exportButton.disabled = loadedScans.length === 0;
        cursor = next_before;
        more.hidden = cursor === null;
        status.textContent = list.childElementCount ? "" : "Your completed scans will appear here.";
      } catch (error) {
        status.textContent = error.message;
        more.textContent = "Retry";
        more.hidden = false;
      } finally {
        if (!status.textContent || more.hidden) more.textContent = "Load older scans";
        more.disabled = false;
      }
    }

    more.addEventListener("click", load);
    exportButton.addEventListener("click", () => exportScanRows(loadedScans));
    await load();
  }

  async function transferPage() {
    $("#workspace-content").innerHTML = `
      <header class="page-heading">
        <div><h1>Transfer Policy</h1><p>Check the policy decision for a saved scan before sharing its file.</p></div>
      </header>
      <div class="work-grid">
        <section class="panel" aria-labelledby="transfer-title">
          <div class="panel-heading"><h2 id="transfer-title">Choose a scan</h2></div>
          <form action="transfer.html" method="get">
            <label class="field">Saved scan
              <select name="scan" id="transfer-scan" required><option value="">Select a file</option></select>
            </label>
            <div class="actions">
              <button class="button button-primary" id="check-policy" type="submit" disabled>Check policy</button>
              <button class="button button-secondary" id="older-policy-scans" type="button" hidden>Load older scans</button>
            </div>
            <p class="status" id="transfer-options-status" role="status">Loading your scans…</p>
          </form>
          <p class="help transfer-scope">Allow below 60, Warn from 60 to 79, and Block from 80. File transfers happen outside this app.</p>
        </section>
        <section class="panel result-panel" aria-labelledby="decision-title">
          <div class="panel-heading"><h2 id="decision-title">Policy decision</h2></div>
          <div id="transfer-result" role="status"><p class="help">Choose a scan to see its policy decision.</p></div>
          <a class="button button-secondary result-action" id="transfer-assessment" hidden>Open risk assessment</a>
        </section>
      </div>`;

    const select = $("#transfer-scan");
    const check = $("#check-policy");
    const more = $("#older-policy-scans");
    const status = $("#transfer-options-status");
    const result = $("#transfer-result");
    const requestedScan = new URLSearchParams(location.search).get("scan");
    const knownIds = new Set();
    let cursor = null;

    function addOption(id, filename) {
      if (knownIds.has(id)) return;
      select.add(new Option(`${filename} (scan #${id})`, id));
      knownIds.add(id);
      if (id === requestedScan && !select.value) select.value = id;
      check.disabled = !select.value;
    }

    async function loadScans() {
      more.disabled = true;
      status.textContent = "Loading your scans…";
      try {
        const query = cursor === null ? "" : "?" + new URLSearchParams({ before: cursor });
        const { items, next_before } = await api("/api/scans" + query, { authenticated: true });
        for (const scan of items) addOption(String(scan.id), scan.filename);
        cursor = next_before;
        more.hidden = cursor === null;
        more.textContent = "Load older scans";
        status.textContent = knownIds.size ? "" : "Scan a file first to check its policy.";
      } catch (error) {
        status.textContent = error.message;
        more.textContent = "Retry loading scans";
        more.hidden = false;
      } finally {
        more.disabled = false;
      }
    }

    async function loadDecision() {
      if (requestedScan === null) return;
      if (!/^[1-9]\d*$/.test(requestedScan) || !Number.isSafeInteger(Number(requestedScan))) {
        result.textContent = "Choose a valid saved scan to check its policy.";
        return;
      }
      result.textContent = "Checking policy…";
      try {
        const decision = await api(`/api/scans/${requestedScan}/transfer-policy`, { authenticated: true });
        const actions = {
          allow: ["Allow", "The saved score is below 60."],
          warn: ["Warn", "The saved score is 60 to 79. Review the findings before sharing this file."],
          block: ["Block", "The saved score is 80 or higher. Do not share this file."],
        };
        const [label, explanation] = actions[decision.action];
        renderRisk(result, decision);
        result.insertAdjacentHTML("afterbegin", `
          <div class="policy-decision ${decision.action}"><strong>${label}</strong><p>${explanation}</p></div>`);
        addOption(requestedScan, decision.filename);
        const assessment = $("#transfer-assessment");
        assessment.href = "risk-analysis.html?" + new URLSearchParams({ scan: requestedScan });
        assessment.hidden = false;
      } catch (error) {
        result.textContent = error.message;
      }
    }

    more.addEventListener("click", loadScans);
    select.addEventListener("change", () => { check.disabled = !select.value; });
    await Promise.all([loadScans(), loadDecision()]);
  }

  const reviewLabels = {
    confirmed: "Confirmed", false_alarm: "False alarm", resolved: "Resolved",
  };

  function incidentCard(incident, updateSummary) {
    const { id, filename, created_at, risk, review } = incident;
    const card = document.createElement("article");
    card.className = "panel incident";
    card.innerHTML = `
      <div class="incident-header">
        <div><h2>${escapeHtml(filename)}</h2>
          <p class="help">Scan #${escapeHtml(id)} · ${escapeHtml(scanDate.format(new Date(created_at)))}</p></div>
        <div class="incident-tags">
          <span class="row-score">${escapeHtml(risk.score)} / 100</span>${riskBadge(risk.level)}
          <span class="review-state">${review ? escapeHtml(reviewLabels[review.status]) : "Needs review"}</span>
        </div>
      </div>
      <details>
        <summary>Review incident</summary>
        <div class="incident-detail">
          <section aria-label="Scan findings">${riskReasons(risk.reasons)}</section>
          <form>
            <label class="field">Review status
              <select name="status" required>
                <option value="" disabled ${review ? "" : "selected"}>Choose a status</option>
                ${Object.entries(reviewLabels).map(([value, label]) =>
                  `<option value="${value}" ${review?.status === value ? "selected" : ""}>${label}</option>`).join("")}
              </select>
            </label>
            <label class="field">Review note (optional)
              <textarea name="note" rows="3" maxlength="500"></textarea>
            </label>
            <button class="button button-primary" type="submit">Save review</button>
            <p class="status" role="status"></p>
          </form>
        </div>
      </details>`;

    const form = card.querySelector("form");
    form.elements.note.value = review?.note ?? "";
    const button = form.querySelector("button");
    const status = form.querySelector("[role=status]");
    const fields = Array.from(form.elements);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      const data = Object.fromEntries(new FormData(form));
      for (const field of fields) field.disabled = true;
      status.textContent = "Saving review…";
      try {
        const saved = await api(`/api/admin/incidents/${id}/review`, { method: "POST", data, authenticated: true });
        incident.review = saved;
        card.querySelector(".review-state").textContent = reviewLabels[saved.status];
        updateSummary();
        status.textContent = "Review saved.";
      } catch (error) {
        status.textContent = error.message;
      } finally {
        for (const field of fields) field.disabled = false;
      }
    });
    return card;
  }

  async function incidentsPage(isAdmin) {
    $("#workspace-content").innerHTML = `
      <header class="page-heading">
        <div><h1>Admin Dashboard</h1><p>Review High and Critical scans across accounts.</p></div>
      </header>
      ${isAdmin ? `
        <section aria-labelledby="admin-summary">
          <h2 class="section-title" id="admin-summary">Latest 20 incidents</h2>
          <dl class="metrics">
            <div class="metric"><dt>Needs review</dt><dd id="needs-review-count">—</dd></div>
            <div class="metric"><dt>Reviewed</dt><dd id="reviewed-count">—</dd></div>
            <div class="metric"><dt>Critical</dt><dd id="critical-count">—</dd></div>
          </dl>
        </section>
        <section aria-labelledby="review-queue">
          <h2 class="section-title" id="review-queue">Review queue</h2>
          <p class="status" id="incidents-status" role="status"></p>
          <div class="incident-list" id="incident-list"></div>
          <button class="button button-secondary result-action" id="incidents-more" type="button" hidden>Load older incidents</button>
        </section>` : `<p class="status" role="status">Administrator access is required to review incidents.</p>
        <a class="button button-secondary result-action" href="admin-login.html">Admin Sign In</a>`}`;

    if (!isAdmin) return;

    const status = $("#incidents-status");
    const list = $("#incident-list");
    const more = $("#incidents-more");
    let cursor = null;
    let recentIncidents = [];

    function updateSummary() {
      const reviewed = recentIncidents.filter((item) => item.review).length;
      $("#needs-review-count").textContent = recentIncidents.length - reviewed;
      $("#reviewed-count").textContent = reviewed;
      $("#critical-count").textContent = recentIncidents.filter((item) => item.risk.level === "Critical").length;
    }

    async function load() {
      more.disabled = true;
      status.textContent = "Loading incidents…";
      try {
        const query = cursor === null ? "" : "?" + new URLSearchParams({ before: cursor });
        const { items, next_before } = await api("/api/admin/incidents" + query, { authenticated: true });
        if (cursor === null) {
          recentIncidents = items;
          updateSummary();
        }
        list.append(...items.map((item) => incidentCard(item, updateSummary)));
        cursor = next_before;
        more.hidden = cursor === null;
        more.textContent = "Load older incidents";
        status.textContent = list.childElementCount ? "" : "No High or Critical scans to review.";
      } catch (error) {
        status.textContent = error.message;
        more.textContent = "Retry loading incidents";
        more.hidden = false;
      } finally {
        more.disabled = false;
      }
    }

    more.addEventListener("click", load);
    await load();
  }

  async function boot() {
    if (page === "login" || page === "admin-login") {
      const config = await api("/api/config");
      loginPage(config.auth_provider === "supabase", page === "admin-login");
      return;
    }

    try {
      const session = JSON.parse(sessionStorage.getItem(sessionKey));
      if (session?.mode === "backend" && typeof session.token === "string") token = session.token;
    } catch {
      clearSession();
    }
    if (!token) {
      clearSession();
      location.replace(signInPath);
      return;
    }

    const user = await api("/api/me", { authenticated: true });
    const isAdmin = user.role === "admin";
    const links = [
      ["overview", "Overview"], ["file-scan", "File Scan"],
      ["scan-history", "Scan History"], ["risk-analysis", "Risk Analysis"],
      ["transfer", "Transfer Policy"],
    ];
    if (isAdmin) links.push(["admin", "Admin Dashboard"]);
    const currentPage = page === "incidents" ? "admin" : page;
    app.innerHTML = `
      <div class="workspace-layout">
        <header class="workspace-header">
          <a class="brand" href="overview.html"><span class="brand-mark" aria-hidden="true"></span> Data Protection</a>
          <button class="button button-secondary workspace-menu" type="button" aria-controls="workspace-nav" aria-expanded="false">Menu</button>
          <nav id="workspace-nav" class="workspace-nav" aria-label="Workspace">
            ${links.map(([path, label]) => `
              <a href="${path}.html" ${path === currentPage ? 'aria-current="page"' : ""}>${label}</a>`).join("")}
          </nav>
          <div class="account">${appearanceControl()}<div class="account-identity"><strong>${escapeHtml(user.username)}</strong>
            <span>${isAdmin ? "Administrator" : "Employee"}</span></div>
            <button type="button" class="button button-secondary" id="sign-out">Sign out</button></div>
        </header>
        <main id="content" class="workspace" tabindex="-1"><div id="workspace-content"></div></main>
      </div>`;
    const menu = $(".workspace-menu");
    menu.addEventListener("click", () => {
      menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") === "false"));
    });
    $("#sign-out").addEventListener("click", () => {
      clearSession();
      location.replace(isAdmin ? signInPath : "login.html");
    });

    if (page === "risk-analysis") await riskPage();
    else if (page === "scan-history") await historyPage();
    else if (page === "overview") await overviewPage();
    else if (page === "transfer") await transferPage();
    else if (page === "admin" || page === "incidents") await incidentsPage(isAdmin);
    else scanPage();
  }

  boot().catch((error) => {
    app.innerHTML = `
      <main id="content" class="entry">
        <section class="panel auth-panel" role="alert">
          <h1>Could not open the project</h1>
          <p>${escapeHtml(error.message)}</p>
          <a class="button button-primary" href="${signInPath}">Return to sign in</a>
        </section>
      </main>`;
  });
})();
