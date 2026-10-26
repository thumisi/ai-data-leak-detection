const test = require("node:test"),
  assert = require("node:assert/strict"),
  C = require("../frontend/css/js/demo-state.js");
test("all inclusive risk boundaries and invalid values", () => {
  for (const [score, level, decision] of [
    [0, "Low", "Allow"],
    [30, "Low", "Allow"],
    [31, "Medium", "Warn"],
    [60, "Medium", "Warn"],
    [61, "High", "Block"],
    [80, "High", "Block"],
    [81, "Critical", "Block"],
    [100, "Critical", "Block"],
  ])
    assert.deepEqual(C.policy(score), { level, decision });
  for (const bad of [-1, 101, NaN, 30.5, "30"])
    assert.throws(() => C.policy(bad));
});
test("every scenario is deterministic and agrees with weighted breakdown", () => {
  const s = C.empty();
  for (const [key, d] of Object.entries(C.SCENARIOS)) {
    const expected = Math.round(
      d.factors.reduce((sum, x, i) => sum + x * C.WEIGHTS[i], 0),
    );
    const first = C.addScan(s, "EMP001", { name: "same.txt", size: 1 }, key),
      second = C.addScan(s, "EMP001", { name: "same.txt", size: 1 }, key);
    assert.equal(first.score, expected);
    assert.equal(second.score, expected);
    assert.notEqual(first.id, second.id);
  }
  assert.deepEqual(
    Object.values(C.SCENARIOS).map((s) => C.policy(s.score).level),
    ["Low", "Medium", "High", "Critical"],
  );
});
test("seed totals share one decision per scan and one incident for each non-Low scan", () => {
  const s = C.seed(),
    t = C.totals(s.scans);
  assert.equal(t.scans, 4);
  assert.equal(t.Allow, 1);
  assert.equal(t.Warn, 1);
  assert.equal(t.Block, 2);
  assert.equal(t.Allow + t.Warn + t.Block, t.scans);
  assert.equal(s.incidents.length, 3);
  assert.equal(s.notifications.length, 1);
  assert.deepEqual(C.restore(JSON.stringify(s)), s);
});
test("file metadata validation includes the exact 50 MiB boundary", () => {
  assert.match(C.validateFile(null), /Choose/);
  assert.match(C.validateFile({ name: "bad.exe", size: 1 }), /Choose/);
  assert.match(C.validateFile({ name: "empty.txt", size: 0 }), /non-empty/);
  assert.equal(
    C.validateFile({ name: "UPPER.PDF", size: 50 * 1024 * 1024 }),
    "",
  );
  assert.match(
    C.validateFile({ name: "large.txt", size: 50 * 1024 * 1024 + 1 }),
    /50 MB/,
  );
});
test("Allow, Warn confirmation/cancellation, High Block and Critical alert", () => {
  const s = C.seed(),
    scan = (k) => s.scans.find((r) => r.scenario === k),
    dest = C.DESTINATIONS[1];
  let count = s.activities.length;
  assert.equal(C.transfer(s, "EMP001", scan("public").id, dest), "allowed");
  assert.equal(
    C.transfer(s, "EMP001", scan("internal").id, dest),
    "confirmation",
  );
  assert.equal(s.activities.length, count + 1);
  assert.equal(
    C.transfer(s, "EMP001", scan("internal").id, dest, true),
    "allowed",
  );
  assert.equal(C.transfer(s, "EMP001", scan("payroll").id, dest), "blocked");
  const alerts = s.notifications.length;
  assert.equal(
    C.transfer(s, "EMP001", scan("credentials").id, dest),
    "blocked",
  );
  assert.equal(s.notifications.length, alerts + 1);
  assert.equal(s.scans.length, 4);
  assert.throws(() => C.transfer(s, "ADMIN001", scan("public").id, dest));
  assert.throws(() => C.transfer(s, "EMP001", "missing", dest));
  assert.deepEqual(C.restore(JSON.stringify(s)), s);
});
test("review persistence never changes original risk or policy", () => {
  const s = C.seed(),
    i = s.incidents[0],
    before = JSON.stringify(s.scans);
  C.review(s, i.id, "False alarm", "Fictional review", "Resolved");
  const reloaded = C.restore(JSON.stringify(s));
  assert.equal(reloaded.incidents[0].status, "Resolved");
  assert.equal(reloaded.incidents[0].feedback, "False alarm");
  assert.equal(JSON.stringify(s.scans), before);
  assert.throws(() => C.review(s, i.id, "Pending review", "", "Resolved"));
  assert.throws(() =>
    C.review(s, i.id, "False alarm", "x".repeat(501), "Under Review"),
  );
});
test("malformed state, inconsistent scores, duplicate IDs, and broken relationships fail safely", () => {
  assert.throws(() => C.restore("{"));
  for (const mutate of [
    (s) => (s.scans[0].userId = "unknown"),
    (s) => (s.scans[0].score = 11),
    (s) => s.users.push(s.users[0]),
    (s) => s.incidents.pop(),
    (s) => (s.activities[0].userId = "ADMIN001"),
    (s) => (s.notifications[0].scanId = "unknown"),
    (s) => (s.scans[0].scenario = "__proto__"),
  ]) {
    const s = C.seed();
    mutate(s);
    assert.throws(() => C.restore(JSON.stringify(s)));
  }
});
test("restore drops unknown properties and never restores file bytes", () => {
  const s = C.seed();
  s.scans[0].contents = "discard me";
  s.password = "discard me";
  const v = C.restore(JSON.stringify(s));
  assert.equal(v.scans[0].contents, undefined);
  assert.equal(v.password, undefined);
});
test("empty records survive reload and linked new accounts can scan", () => {
  const s = C.empty();
  C.ensureUser(s, { id: "API-1", name: "Fictional account", role: "employee" });
  C.ensureUser(s, { id: "API-1", name: "Fictional account", role: "employee" });
  assert.equal(s.users.length, 3);
  C.addScan(s, "API-1", { name: "x.csv", size: 2 }, "public");
  assert.deepEqual(C.restore(JSON.stringify(s)), s);
  assert.equal(C.totals(C.empty().scans).scans, 0);
});
test("CSV quotes fields/newlines and neutralizes spreadsheet formulas", () => {
  assert.equal(C.csvCell('a,"b"\nc'), '"a,""b""\nc"');
  for (const value of [
    "=1+1",
    "+cmd",
    "-1",
    "@SUM(A1)",
    "  =SUM(A1)",
    "\tunsafe",
  ])
    assert.ok(C.csvCell(value).startsWith("\"'"));
  const s = C.seed();
  C.review(
    s,
    s.incidents[0].id,
    "False alarm",
    '=Fictional, "review"\nnext line',
    "Under Review",
  );
  const csv = C.csv(s);
  assert.ok(csv.includes('"\'=Fictional, ""review""\nnext line"'));
  assert.ok(!csv.includes("DEMO-KEY"));
  assert.ok(!csv.includes("DEMO-****"));
});
