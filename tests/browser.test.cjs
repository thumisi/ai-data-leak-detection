const assert = require("node:assert/strict");
const { chromium } = require(process.env.DLP_PLAYWRIGHT || "playwright");

async function verify() {
  const base = process.env.DLP_URL || "http://127.0.0.1:8011";
  const browser = await chromium.launch({ channel: "chrome" });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));

    await page.goto(`${base}/frontend/employee.html`);
    await page.waitForURL(/\/login\.html$/);
    await page.locator("#loginForm").waitFor();
    assert.equal(await page.getByRole("button", { name: /demo/i }).count(), 0);

    const username = `scantest${Date.now()}`;
    const password = "test-check-91";
    await page.locator("#auth-mode").selectOption("register");
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Email").fill(`${username}@example.com`);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByText("Registration request received.", { exact: false }).waitFor();
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.waitForURL(/\/overview\.html$/);
    await page.getByText("Your completed scans will appear here.").waitFor();
    await page.getByRole("link", { name: "Scan a file", exact: true }).click();

    const result = page.locator("#backend-scan-status");
    for (const [contents, score] of [
      ["Contact student@example.com", 5],
      ["Team meeting on Monday", 0],
    ]) {
      await page.locator("#fileInput").setInputFiles({
        name: "sample.txt", mimeType: "text/plain", buffer: Buffer.from(contents),
      });
      await page.getByRole("button", { name: "Scan files", exact: true }).click();
      await result.locator(`meter[value="${score}"]`).waitFor();
    }

    const activityAlert = page.locator("#activity-alert");
    const scanButton = page.getByRole("button", { name: "Scan files", exact: true });
    for (let count = 2; count < 10; count++) {
      await scanButton.click();
      await page.waitForFunction(() => !document.querySelector("#backend-scan-form button").disabled);
      assert.equal(await activityAlert.isVisible(), count + 1 >= 10);
    }
    assert.match(await activityAlert.innerText(), /10 scans in the\s+5 minutes/);
    assert.equal(await result.locator("meter").getAttribute("value"), "0");

    await page.getByRole("link", { name: /^View saved risk assessment/ }).click();
    await page.waitForURL(/\/risk-analysis\.html\?scan=\d+/);
    await page.reload();
    await page.locator('#backend-risk-result meter[value="0"]').waitFor();
    await page.getByText("Unusual activity", { exact: true }).waitFor();
    await page.getByRole("link", { name: "Check transfer policy" }).click();
    await page.locator(".policy-decision.allow").waitFor();
    assert.equal(await page.getByRole("link", { name: "Admin Dashboard" }).count(), 0);
    await page.getByRole("link", { name: "File Scan", exact: true }).click();
    await page.locator("#fileInput").setInputFiles({
      name: "contacts.csv", mimeType: "text/csv", buffer: Buffer.from([
        "Customer,Address", ...Array.from({ length: 5 }, (_, index) => `Person ${index},person${index}@example.com`),
      ].join("\n")),
    });
    await scanButton.click();
    await result.locator('meter[value="40"]').waitFor();
    await page.getByRole("link", { name: /^View saved risk assessment/ }).click();
    await page.getByRole("link", { name: "Check transfer policy" }).click();
    await page.locator(".policy-decision.allow").waitFor();
    for (const [contents, score, action] of [
      ['password = <your-password>', 0, 'allow'],
      ['password =\napi_key =\nregion = south', 0, 'allow'],
      ['Authorization: Bearer browser-check-72!', 80, 'block'],
      [Array.from({ length: 1000 }, (_, index) => `person${index}@example.com`).join('\n'), 60, 'warn'],
    ]) {
      await page.getByRole("link", { name: "File Scan", exact: true }).click();
      await page.locator("#fileInput").setInputFiles({
        name: "detection-check.txt", mimeType: "text/plain", buffer: Buffer.from(contents),
      });
      await scanButton.click();
      await result.locator(`meter[value="${score}"]`).waitFor();
      await page.getByRole("link", { name: /^View saved risk assessment/ }).click();
      await page.getByRole("link", { name: "Check transfer policy" }).click();
      await page.locator(`.policy-decision.${action}`).waitFor();
    }
    await page.getByRole("link", { name: "File Scan", exact: true }).click();
    await page.locator("#fileInput").setInputFiles([
      { name: "contacts.txt", mimeType: "text/plain", buffer: Buffer.from("Contact student@example.com") },
      { name: "unreadable.pdf", mimeType: "application/pdf", buffer: Buffer.from("not a PDF") },
      { name: "flagged.txt", mimeType: "text/plain", buffer: Buffer.from("password = fictional-example") },
    ]);
    await scanButton.click();
    await page.getByText("2 of 3 files scanned.").waitFor();
    const rows = result.locator(".scan-result");
    assert.equal(await rows.count(), 3);
    assert.equal(await rows.nth(0).locator("meter").getAttribute("value"), "5");
    assert.match(await rows.nth(1).innerText(), /unreadable\.pdf[\s\S]*valid PDF/);
    assert.equal(await rows.nth(2).locator("meter").getAttribute("value"), "80");
    const savedLinks = result.getByRole("link", { name: /^View saved risk assessment/ });
    assert.equal(await savedLinks.count(), 2);
    assert.notEqual(await savedLinks.first().getAttribute("href"), await savedLinks.last().getAttribute("href"));
    await savedLinks.last().click();
    await page.getByText("Incident review: Needs review", { exact: true }).waitFor();
    await page.getByRole("link", { name: "Check transfer policy" }).click();
    await page.locator(".policy-decision.block").waitFor();

    await page.goto(`${base}/frontend/admin.html`);
    await page.getByText("Administrator access is required to review incidents.").waitFor();

    await page.setViewportSize({ width: 375, height: 812 });
    await page.getByRole("button", { name: "Menu" }).click();
    await page.getByRole("link", { name: "File Scan", exact: true }).click();
    await page.locator("#fileInput").setInputFiles({
      name: "review.txt", mimeType: "text/plain", buffer: Buffer.from('{"password": "fictional-example"}'),
    });
    await page.getByRole("button", { name: "Scan files", exact: true }).click();
    await result.locator('meter[value="80"]').waitFor();
    await page.getByRole("link", { name: /^View saved risk assessment/ }).click();
    await page.getByRole("link", { name: "Check transfer policy" }).click();
    await page.locator(".policy-decision.block").waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.getByRole("button", { name: "Menu" }).click();
    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await page.locator("#risk-ring").waitFor();
    assert.equal(await page.locator(".trend-bars a").count(), 10);
    assert.equal(await page.locator("#scan-count").textContent(), await page.locator("#risk-ring strong").textContent());
    assert.match(await page.locator(".trend-bars a").last().getAttribute("aria-label"), /score 80 out of 100/);
    await page.getByLabel("Theme").selectOption("light");
    await page.reload();
    await page.getByLabel("Theme").waitFor();
    assert.equal(await page.locator("html").getAttribute("data-theme"), "light");
    assert.deepEqual(await page.locator("#appearance option").allTextContents(), ["Dark", "Light"]);
    await page.evaluate(() => localStorage.setItem("team-dlp-theme", "slate"));
    await page.reload();
    await page.getByLabel("Theme").waitFor();
    assert.equal(await page.locator("html").getAttribute("data-theme"), "dark");
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.locator(".trend-bars a").last().click();
    await page.locator('#backend-risk-result meter[value="80"]').waitFor();
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.waitForURL(/\/login\.html$/);
    await page.locator("#loginForm").waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.goto(`${base}/frontend/file-scan.html`);
    await page.waitForURL(/\/login\.html$/);

    await page.getByRole("link", { name: "Admin Sign In", exact: true }).click();
    await page.getByRole("heading", { name: "Admin Sign In", exact: true }).waitFor();
    assert.equal(await page.getByLabel("Action").count(), 0);
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByText("Administrator access is required.", { exact: true }).waitFor();
    assert.equal(await page.evaluate(() => sessionStorage.getItem("team-dlp-session-v1")), null);

    assert.deepEqual(errors, []);
    console.log("Passed: account access, scans, policies, admin restrictions, live dashboard charts, theme persistence, mobile navigation, and sign-out.");
  } finally {
    await browser.close();
  }
}

verify().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
