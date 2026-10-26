/* End-to-end checks against a running local backend. Use a disposable database. */
const { chromium } = require(process.env.DLP_PLAYWRIGHT || "playwright");
const assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
  const base = process.env.DLP_URL || "http://127.0.0.1:8000",
    browser = await chromium.launch({ headless: true, channel: "chrome" }),
    context = await browser.newContext({
      viewport: { width: 1440, height: 1000 },
    }),
    page = await context.newPage();
  const errors = [],
    consoleErrors = [],
    external = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && !/401|422|favicon/.test(m.text()))
      consoleErrors.push(m.text());
  });
  page.on("request", (r) => {
    if (
      !r.url().startsWith(base) &&
      !r.url().startsWith("blob:") &&
      !r.url().startsWith("file:")
    )
      external.push(r.url());
  });
  let count = 0;
  const check = (condition, label) => {
    assert.ok(condition, label);
    count++;
    console.log("PASS " + label);
  };
  const url = (file) => base + "/frontend/" + file;
  const state = () =>
    page.evaluate(() => JSON.parse(localStorage.getItem(DLP.KEY)));
  const go = async (file) => {
    await page.goto(url(file));
    await page.waitForSelector(".agent-content");
  };
  const artifacts = path.join(__dirname, "artifacts");
  fs.mkdirSync(artifacts, { recursive: true });
  const capture = async (name) => {
    await page.locator("#toast").evaluate((e) => (e.textContent = ""));
    await page.screenshot({
      path: path.join(artifacts, name + ".png"),
      fullPage: true,
    });
  };
  try {
    await page.goto(url("login.html"));
    await page.evaluate(() => {
      localStorage.clear();
      sessionStorage.clear();
    });
    await page.reload();
    await page.waitForSelector('[data-enter="employee"]');
    check(
      (await page.locator(".phase-label").innerText()) ===
        "Phase I Prototype — Demo Data",
      "persistent demo label",
    );
    await capture("login-desktop");
    await page.locator('[data-enter="employee"]').click();
    await page.waitForURL("**/employee.html");
    check(
      (await page.locator("h1").innerText()) === "Employee workspace",
      "employee demo entry",
    );
    check(
      (await page.locator('[data-count="Files scanned"]').innerText()) === "4",
      "seed scan count",
    );
    check(
      (await page.locator('[data-count="Blocked"]').innerText()) === "2",
      "High and Critical counted together under Block",
    );
    check(
      (await page.locator('nav a[href="incidents.html"]').count()) === 0,
      "employee has no admin review navigation",
    );
    check(
      !(await page.locator("body").innerText()).includes(
        "Your device is secured and monitored",
      ),
      "unsupported monitoring claim removed",
    );
    await capture("employee-desktop");
    for (const file of [
      "employee.html#activity",
      "employee.html#about",
      "file-scan.html",
      "risk-analysis.html",
      "transfer.html",
    ]) {
      await go(file);
      check(await page.locator("h1").isVisible(), "employee page " + file);
    }
    await go("dashboard.html");
    await page.waitForURL("**/employee.html");
    check(true, "direct admin dashboard access returns employee to workspace");
    await go("incidents.html");
    await page.waitForURL("**/employee.html");
    check(true, "direct admin incident access returns employee to workspace");
    await go("file-scan.html");
    await page.locator("#scanButton").click();
    check(
      (await page.locator("#scanMessage").innerText()).includes("Choose"),
      "missing-file validation",
    );
    await page
      .locator("#fileInput")
      .setInputFiles({
        name: "bad.exe",
        mimeType: "application/octet-stream",
        buffer: Buffer.from("demo"),
      });
    check(
      (await page.locator("#scanMessage").innerText()).includes("Choose TXT"),
      "unsupported-file validation",
    );
    await page
      .locator("#fileInput")
      .setInputFiles({
        name: "empty.txt",
        mimeType: "text/plain",
        buffer: Buffer.alloc(0),
      });
    check(
      (await page.locator("#scanMessage").innerText()).includes("non-empty"),
      "empty-file validation",
    );
    const big = path.join(artifacts, "oversize.txt");
    fs.closeSync(fs.openSync(big, "w"));
    fs.truncateSync(big, 50 * 1024 * 1024 + 1);
    await page.locator("#fileInput").setInputFiles(big);
    check(
      (await page.locator("#scanMessage").innerText()).includes("50 MB"),
      "oversized-file validation",
    );
    fs.unlinkSync(big);
    for (const [scenario, level, decision, score] of [
      ["public", "Low", "Allow", 18],
      ["internal", "Medium", "Warn", 47],
      ["payroll", "High", "Block", 74],
      ["credentials", "Critical", "Block", 94],
    ]) {
      await page.locator("#scenario").selectOption(scenario);
      await page.locator('[data-action="sample"]').click();
      await page.locator("#scanButton").click();
      check(
        await page.locator("#scanButton").isDisabled(),
        "pending scan disabled " + scenario,
      );
      await page.waitForFunction(
        () => !document.querySelector("#scanButton").disabled,
      );
      let text = await page.locator("#scanResults").innerText();
      check(
        text.includes(level) &&
          text.includes(decision) &&
          text.includes(String(score)),
        "scenario score and decision " + scenario,
      );
      const s = await state(),
        r = s.scans[0];
      check(
        r.scenario === scenario && r.score === score,
        "scenario saved " + scenario,
      );
    }
    check((await state()).scans.length === 8, "exactly four additional scans");
    await capture("scan-desktop");
    const critical = (await state()).scans[0];
    await page
      .locator("#scanResults a")
      .filter({ hasText: "View Risk Analysis" })
      .click();
    check(
      (await page.locator(".score-number").innerText()).includes("94"),
      "risk page preserves selected scan score",
    );
    check(
      (await page.locator(".agent-content").innerText()).includes(
        "Rounded weighted sum = 94",
      ),
      "weighted calculation matches record",
    );
    check(
      (await page.locator(".agent-content").innerText()).includes("81–100"),
      "Critical boundary visible",
    );
    await page
      .locator("#risk-scan")
      .selectOption(
        (await state()).scans.find((r) => r.scenario === "payroll").id,
      );
    check(
      (await page.locator(".score-number").innerText()).includes("74"),
      "saved scan selector changes selected record",
    );
    await page.locator("#search").fill("payroll");
    check(
      (await page.locator("#history-results tbody tr").count()) === 2,
      "scan history filename search",
    );
    await page.locator("#search").fill("");
    await page.locator("#risk-filter").selectOption("Critical");
    check(
      (await page.locator("#history-results tbody tr").count()) === 2,
      "scan history risk filter",
    );
    await page.locator("#risk-filter").selectOption("All risks");
    await page.locator("#decision-filter").selectOption("Allow");
    check(
      (await page.locator("#history-results tbody tr").count()) === 2,
      "scan history decision filter",
    );
    await page.locator("#sort").selectOption("Oldest first");
    check(
      (
        await page.locator("#history-results tbody tr").first().innerText()
      ).includes("public_notes"),
      "scan history oldest first",
    );
    await page.locator("#search").fill("no record matches");
    check(
      (await page.locator("#history-results").innerText()).includes(
        "No scan records",
      ),
      "history empty state",
    );
    await go("file-scan.html");
    await page.locator("#dropzone").evaluate((el) => {
      const data = new DataTransfer();
      data.items.add(
        new File(["demo"], "<img src=x onerror=alert(1)>.txt", {
          type: "text/plain",
        }),
      );
      el.dispatchEvent(
        new DragEvent("drop", { bubbles: true, dataTransfer: data }),
      );
    });
    check(
      (await page.locator("#selectedFile").innerText()).includes("<img"),
      "drag and drop metadata",
    );
    check(
      (await page.locator("#selectedFile img").count()) === 0,
      "filename is rendered safely",
    );
    await page.locator("#scanButton").click();
    await page.waitForFunction(
      () => !document.querySelector("#scanButton").disabled,
    );
    const stored = await state();
    check(!("contents" in stored.scans[0]), "no file contents saved");
    await go("transfer.html");
    let s = await state(),
      record = (key) => s.scans.find((r) => r.scenario === key);
    await page.locator("#transfer-scan").selectOption(record("public").id);
    await page.locator("#transfer-button").click();
    check(
      (await page.locator("#transfer-result").innerText()).includes(
        "completed",
      ),
      "Allow simulated transfer",
    );
    check(
      await page.locator("#transfer-button").isDisabled(),
      "completed transfer cannot be double-clicked",
    );
    await page.locator("#transfer-scan").selectOption(record("internal").id);
    let acts = (await state()).activities.length;
    await page.locator("#transfer-button").click();
    check(
      await page.locator("dialog").isVisible(),
      "Warn opens explicit confirmation",
    );
    await page.locator("dialog [data-close]").click();
    await page.waitForFunction(
      () => !document.querySelector("#transfer-button").disabled,
    );
    check(
      (await state()).activities.length === acts,
      "Warn cancel records no transfer",
    );
    await page.locator("#transfer-button").click();
    await page.locator("#confirm-transfer").click();
    check(
      (await page.locator("#transfer-result").innerText()).includes(
        "completed",
      ),
      "Warn confirmed transfer",
    );
    await page.locator("#transfer-scan").selectOption(record("payroll").id);
    await page.locator("#transfer-button").click();
    check(
      (await page.locator("#transfer-result").innerText()).includes("blocked"),
      "High simulated block",
    );
    await page.locator("#transfer-result a").click();
    check(
      (await page.locator("h1").innerText()) === "Blocked transfer explanation",
      "previously empty blocked page now works",
    );
    check(
      (await page.locator(".score-number").innerText()).includes("74"),
      "blocked page uses original scan",
    );
    await go("transfer.html");
    await page.locator("#transfer-scan").selectOption(record("credentials").id);
    const alerts = (await state()).notifications.length;
    await page.locator("#transfer-button").click();
    check(
      (await page.locator("#transfer-result").innerText()).includes("blocked"),
      "Critical block",
    );
    check(
      (await state()).notifications.length === alerts + 1,
      "Critical administrator notification",
    );
    check((await state()).scans.length === 9, "transfer attempts add no scans");
    await go("employee.html#activity");
    check(
      (await page.locator(".agent-content").innerText()).includes(
        "Warning confirmed",
      ),
      "activity records confirmed warning",
    );
    check(
      (await page.locator(".agent-content").innerText()).includes(
        "Simulated transfer blocked",
      ),
      "activity records blocked attempts",
    );
    await page.reload();
    await page.waitForSelector(".agent-content");
    check(
      (await state()).scans.length === 9,
      "state and active demo role survive refresh",
    );
    await page.locator('[data-action="logout"]').click();
    await page.waitForURL("**/login.html");
    check(
      (await page.evaluate(() => sessionStorage.getItem(DLP.SESSION))) === null,
      "logout clears demo session",
    );
    await page.locator('[data-enter="admin"]').click();
    await page.waitForURL("**/dashboard.html");
    check(
      (await page.locator('[data-count="Files scanned"]').innerText()) === "9",
      "admin sees same shared scan total",
    );
    check(
      (await page.locator('[data-count="Allowed"]').innerText()) === "3",
      "admin Allow total consistent",
    );
    check(
      (await page.locator('[data-count="Warnings"]').innerText()) === "2",
      "admin Warn total consistent",
    );
    check(
      (await page.locator('[data-count="Blocked"]').innerText()) === "4",
      "admin Block total consistent",
    );
    await capture("admin-desktop");
    await page.locator('[data-action="refresh"]').click();
    check(
      (await page.locator('[data-count="Files scanned"]').innerText()) === "9",
      "Refresh Records does not invent counts",
    );
    await go("incidents.html");
    check(
      (await page.locator("#incident-results tbody tr").count()) === 6,
      "one incident per non-Low scan",
    );
    await page.locator("#search").fill("payroll");
    check(
      (await page.locator("#incident-results tbody tr").count()) === 2,
      "incident search",
    );
    await page.locator("#risk-filter").selectOption("High");
    check(
      (await page.locator("#incident-results tbody tr").count()) === 2,
      "incident risk filter",
    );
    const incidentId = await page
      .locator("[data-review]")
      .first()
      .getAttribute("data-review");
    await page.locator("[data-review]").first().click();
    check(
      (await page.locator("dialog").innerText()).includes("74"),
      "incident details match original scan score",
    );
    await page.locator('dialog [name="feedback"]').selectOption("False alarm");
    await page.locator('dialog [name="status"]').selectOption("Resolved");
    await page
      .locator('dialog [name="note"]')
      .fill('=Fictional review, "quoted"\nsecond line');
    await page.locator("#review-form .primary-btn").click();
    s = await state();
    check(
      s.incidents.find((i) => i.id === incidentId).status === "Resolved",
      "incident status saved",
    );
    check(
      s.incidents.find((i) => i.id === incidentId).feedback === "False alarm",
      "review classification saved",
    );
    check(
      s.scans.find(
        (r) => r.id === s.incidents.find((i) => i.id === incidentId).scanId,
      ).score === 74,
      "feedback does not change original decision",
    );
    await page.reload();
    await page.waitForSelector("#feedback-filter");
    await page.locator("#feedback-filter").selectOption("False alarm");
    check(
      (await page.locator("#incident-results tbody tr").count()) === 1,
      "feedback survives refresh",
    );
    await page.locator("#status-filter").selectOption("Open");
    check(
      (await page.locator("#incident-results").innerText()).includes(
        "No matching",
      ),
      "combined status/review empty state",
    );
    await capture("incidents-desktop");
    await page.evaluate(() => {
      const original = URL.createObjectURL;
      URL.createObjectURL = (blob) => {
        window.__csvBlob = blob;
        return original(blob);
      };
      HTMLAnchorElement.prototype.click = function () {
        window.__csvName = this.download;
      };
    });
    await page.locator('[data-action="export"]').click();
    let csv = await page.evaluate(() => window.__csvBlob.text());
    check(
      (await page.evaluate(() => window.__csvName)) === "dlp-demo-report.csv",
      "CSV download filename",
    );
    check(
      csv.includes('"\'=Fictional review, ""quoted""\nsecond line"'),
      "CSV quotes and neutralizes review formula",
    );
    check(
      !csv.includes("DEMO-KEY") && !csv.includes("DEMO-****"),
      "CSV excludes sensitive scenario findings",
    );
    await page.setViewportSize({ width: 390, height: 844 });
    for (const file of [
      "employee.html",
      "employee.html#activity",
      "dashboard.html",
      "file-scan.html",
      "risk-analysis.html",
      "incidents.html",
      "transfer.html",
    ]) {
      await go(file);
      check(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
        "mobile no page overflow " + file,
      );
    }
    await capture("incidents-mobile");
    await go("file-scan.html");
    await capture("scan-mobile");
    await page.setViewportSize({ width: 1440, height: 1000 });
    await go("dashboard.html");
    await page.locator('[data-action="clear"]').click();
    await page.locator("dialog [data-close]").click();
    check(
      (await state()).scans.length === 9,
      "clear cancellation preserves records",
    );
    await page.locator('[data-action="clear"]').click();
    await page.locator("#confirm-action").click();
    check((await state()).scans.length === 0, "clear removes records");
    check(
      (await state()).incidents.length === 0 &&
        (await state()).activities.length === 0 &&
        (await state()).notifications.length === 0,
      "clear removes dependent records",
    );
    await page.reload();
    await page.waitForSelector(".agent-content");
    check(
      (await page.locator('[data-count="Files scanned"]').innerText()) === "0",
      "empty totals survive refresh",
    );
    await page.locator('[data-action="reset"]').click();
    await page.locator("#confirm-action").click();
    await page.waitForURL("**/login.html");
    check(
      (await state()).scans.length === 4,
      "reset restores four sample scans",
    );
    check(
      (await page.evaluate(() => sessionStorage.getItem(DLP.SESSION))) === null,
      "reset logs out",
    );
    // Real backend registration and sign-in, using fictional disposable test accounts.
    await page.locator("summary").click();
    await page.locator("#auth-mode").selectOption("Register");
    const username = "browser_" + Date.now();
    await page.locator("#employeeId").fill(username);
    await page.locator("#email").fill(username + "@example.com");
    await page.locator("#password").fill("FictionalDemo!123");
    await page.locator("#loginButton").click();
    await page.waitForFunction(() =>
      document
        .querySelector("#loginMessage")
        .textContent.includes("Account created"),
    );
    check(true, "browser registration reaches real backend");
    check(
      (await page.locator("#password").inputValue()) === "",
      "registration clears password field",
    );
    await page.locator("#password").fill("WrongDemo!123");
    await page.locator("#loginButton").click();
    await page.waitForFunction(() =>
      document
        .querySelector("#loginMessage")
        .textContent.includes("Invalid username"),
    );
    check(true, "real backend rejects wrong password");
    await page.locator("#password").fill("FictionalDemo!123");
    await page.locator("#loginButton").click();
    await page.waitForURL("**/employee.html");
    check(
      (await page.locator(".agent-header").innerText()).includes(username),
      "real backend login displays returned identity",
    );
    check(
      (await page.locator('[data-count="Files scanned"]').innerText()) === "0",
      "new backend employee has no other employee scans",
    );
    check(
      (await page.evaluate(
        () => JSON.parse(sessionStorage.getItem(DLP.SESSION)).mode,
      )) === "backend",
      "real backend session marked separately from demo",
    );
    check(
      !(await page.evaluate(() => localStorage.getItem(DLP.KEY))).includes(
        "FictionalDemo!123",
      ),
      "password never stored in demo metadata",
    );
    await page.reload();
    await page.waitForSelector(".agent-content");
    check(
      (await page.locator(".agent-header").innerText()).includes(username),
      "backend session revalidated after refresh",
    );
    await go("file-scan.html");
    await page.locator("#scenario").selectOption("payroll");
    await page.locator('[data-action="sample"]').click();
    await page.locator("#scanButton").click();
    await page.waitForFunction(
      () => !document.querySelector("#scanButton").disabled,
    );
    check(
      (await state()).scans[0].userId.startsWith("API-"),
      "backend-signed-in user can run a linked fictional scan",
    );
    await page.evaluate(() => {
      const s = JSON.parse(sessionStorage.getItem(DLP.SESSION));
      s.token = "tampered-token";
      sessionStorage.setItem(DLP.SESSION, JSON.stringify(s));
    });
    await page.reload();
    await page.waitForURL("**/login.html#backend");
    check(
      (await page.locator("#loginMessage").innerText()) !== "",
      "invalid backend session returns to sign-in with explanation",
    );
    await page.evaluate(() => localStorage.setItem(DLP.KEY, "{invalid"));
    await page.reload();
    await page.waitForSelector("#storage-warning .warning");
    check(
      (await page.locator("#storage-warning").innerText()).includes(
        "could not be read",
      ),
      "malformed state recovery notice",
    );
    await page.locator('[data-action="reset"]').click();
    await page.locator("#confirm-action").click();
    await page.waitForSelector('[data-enter="employee"]');
    check(
      errors.length === 0,
      "no JavaScript runtime errors: " + errors.join("; "),
    );
    check(
      consoleErrors.length === 0,
      "no unexpected browser console errors: " + consoleErrors.join("; "),
    );
    check(external.length === 0, "no external services contacted");
    fs.writeFileSync(
      path.join(artifacts, "browser-results.txt"),
      count +
        " checks passed in Chrome " +
        browser.version() +
        ".\nReal local backend used with a disposable database. CSV Blob/filename verified; native save-to-disk is not automated.\nNo unexpected console or JavaScript runtime errors. No external requests.\n",
    );
    console.log("Completed " + count + " browser checks.");
  } catch (err) {
    await capture("failure");
    throw err;
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
