/* Shared, deterministic demo rules. No file contents are read or stored. */
(function (root) {
  "use strict";
  const KEY = "team-dlp-demo-v1",
    SESSION = "team-dlp-session-v1";
  const WEIGHTS = [0.3, 0.25, 0.2, 0.25],
    FACTORS = [
      "Data sensitivity",
      "User behaviour",
      "Transfer context",
      "Threat indicator",
    ];
  const SCENARIOS = {
    public: {
      title: "Public notes",
      filename: "public_notes.txt",
      factors: [20, 10, 15, 25],
      categories: ["Public information"],
      reason:
        "Public notes have no restricted information in this fictional scenario.",
      suggestion: "Use an approved destination.",
    },
    internal: {
      title: "Internal document shared externally",
      filename: "internal_project.docx",
      factors: [40, 40, 60, 50],
      categories: ["Internal business information"],
      reason:
        "An internal document is intended for a fictional external recipient.",
      suggestion:
        "Check recipient permission before confirming the simulated transfer.",
    },
    payroll: {
      title: "Confidential payroll",
      filename: "confidential_payroll.pdf",
      factors: [80, 60, 80, 75],
      categories: ["Payroll", "Fictional identifier: DEMO-****-1042"],
      reason:
        "This scenario contains confidential payroll and masked personal identifiers.",
      suggestion:
        "Remove sensitive information or request administrator review.",
    },
    credentials: {
      title: "Credential exposure",
      filename: "demo_credentials.xlsx",
      factors: [100, 85, 95, 95],
      categories: ["Fictional credential: DEMO-KEY-****"],
      reason: "This scenario contains fictional masked credentials.",
      suggestion:
        "Remove credentials. A real exposure would also require revoking affected secrets.",
    },
  };
  Object.values(SCENARIOS).forEach((s) => {
    s.score = Math.round(
      s.factors.reduce((sum, f, i) => sum + f * WEIGHTS[i], 0),
    );
  });
  function policy(score) {
    if (!Number.isInteger(score) || score < 0 || score > 100)
      throw Error("Risk score must be an integer from 0 to 100.");
    return score <= 30
      ? { level: "Low", decision: "Allow" }
      : score <= 60
        ? { level: "Medium", decision: "Warn" }
        : score <= 80
          ? { level: "High", decision: "Block" }
          : { level: "Critical", decision: "Block" };
  }
  let counter = 0;
  const id = (p) =>
      p +
      "-" +
      (globalThis.crypto?.randomUUID?.() ||
        Date.now().toString(36) + "-" + ++counter),
    now = () => new Date().toISOString();
  const DESTINATIONS = [
    "Demo internal folder",
    "Fictional external recipient",
    "Demo cloud workspace",
  ];
  function empty() {
    return {
      version: 1,
      users: [
        { id: "EMP001", name: "Demo Employee", role: "employee" },
        { id: "ADMIN001", name: "Demo Administrator", role: "admin" },
      ],
      scans: [],
      incidents: [],
      activities: [],
      notifications: [],
    };
  }
  function validateFile(f) {
    if (!f) return "Choose one file or load sample metadata first.";
    if (
      typeof f.name !== "string" ||
      f.name.length > 240 ||
      !/\.(txt|csv|pdf|docx|xlsx)$/i.test(f.name)
    )
      return "Choose TXT, CSV, PDF, DOCX, or XLSX, with a filename up to 240 characters.";
    if (!Number.isFinite(f.size) || f.size <= 0)
      return "Choose a non-empty file.";
    if (f.size > 50 * 1024 * 1024) return "File exceeds the 50 MB limit.";
    return "";
  }
  function event(s, userId, scanId, type, destination = "") {
    s.activities.unshift({
      id: id("ACT"),
      userId,
      scanId,
      type,
      destination,
      time: now(),
    });
    s.activities = s.activities.slice(0, 1500);
  }
  function alert(s, r, text) {
    s.notifications.unshift({
      id: id("ALERT"),
      scanId: r.id,
      time: now(),
      text,
    });
    s.notifications = s.notifications.slice(0, 1000);
  }
  function ensureUser(s, user) {
    if (!s.users.some((u) => u.id === user.id)) {
      if (s.users.length >= 100)
        throw Error("Demo account limit reached. Reset demo data.");
      s.users.push({ id: user.id, name: user.name, role: user.role });
    }
  }
  function addScan(s, userId, file, key) {
    const error = validateFile(file);
    if (error) throw Error(error);
    if (!Object.hasOwn(SCENARIOS, key))
      throw Error("Choose a valid demo scenario.");
    if (!s.users.some((u) => u.id === userId))
      throw Error("Enter the demo first.");
    if (s.scans.length >= 250)
      throw Error("Demo record limit reached. Reset demo data to continue.");
    const d = SCENARIOS[key],
      r = {
        id: id("SCN"),
        userId,
        filename: file.name,
        size: file.size,
        type: file.name.split(".").pop().toUpperCase(),
        scenario: key,
        score: d.score,
        time: now(),
      };
    s.scans.unshift(r);
    event(s, userId, r.id, "scan");
    if (r.score > 30) {
      s.incidents.unshift({
        id: id("INC"),
        scanId: r.id,
        status: "Open",
        feedback: "Pending review",
        note: "",
        reviewedAt: null,
      });
      if (r.score > 80)
        alert(s, r, "Critical demo scan requires administrator review.");
    }
    return r;
  }
  function seed() {
    const s = empty();
    Object.entries(SCENARIOS).forEach(([key, d], i) =>
      addScan(s, "EMP001", { name: d.filename, size: (i + 1) * 4096 }, key),
    );
    return s;
  }
  function transfer(s, userId, scanId, destination, confirmed = false) {
    const r = s.scans.find((r) => r.id === scanId && r.userId === userId);
    if (!r) throw Error("Only your scanned records can be transferred.");
    if (!DESTINATIONS.includes(destination))
      throw Error("Choose a fictional destination.");
    const p = policy(r.score);
    if (p.decision === "Warn" && !confirmed) return "confirmation";
    if (p.decision === "Block") {
      event(s, userId, r.id, "blocked", destination);
      if (p.level === "Critical")
        alert(s, r, "Critical simulated transfer was blocked.");
      return "blocked";
    }
    event(
      s,
      userId,
      r.id,
      p.decision === "Warn" ? "warning-confirmed" : "transfer",
      destination,
    );
    return "allowed";
  }
  function review(s, incidentId, feedback, note, status) {
    if (
      !["Pending review", "Genuine threat", "False alarm"].includes(feedback) ||
      !["Open", "Under Review", "Resolved"].includes(status)
    )
      throw Error("Choose a valid review classification and status.");
    if (typeof note !== "string" || note.length > 500)
      throw Error("Notes must be 500 characters or fewer.");
    if (status === "Resolved" && feedback === "Pending review")
      throw Error("Classify the incident before resolving it.");
    const i = s.incidents.find((i) => i.id === incidentId);
    if (!i) throw Error("Incident no longer exists.");
    Object.assign(i, {
      feedback,
      note: note.trim(),
      status,
      reviewedAt: now(),
    });
  }
  function totals(rows) {
    const t = {
      scans: rows.length,
      Allow: 0,
      Warn: 0,
      Block: 0,
      Low: 0,
      Medium: 0,
      High: 0,
      Critical: 0,
    };
    rows.forEach((r) => {
      const p = policy(r.score);
      t[p.level]++;
      t[p.decision]++;
    });
    return t;
  }
  function restore(raw) {
    const v = JSON.parse(raw),
      str = (x, n = 500) => typeof x === "string" && x.length <= n,
      time = (x) => str(x, 40) && Number.isFinite(Date.parse(x)),
      list = (x, n) => Array.isArray(x) && x.length <= n,
      uniq = (x) => new Set(x.map((r) => r.id)).size === x.length;
    if (
      !v ||
      v.version !== 1 ||
      !list(v.users, 100) ||
      !v.users.length ||
      !list(v.scans, 250) ||
      !list(v.incidents, 250) ||
      !list(v.activities, 1500) ||
      !list(v.notifications, 1000)
    )
      throw Error("Invalid saved demo data.");
    if (
      !v.users.every(
        (u) =>
          u &&
          str(u.id, 80) &&
          u.id &&
          str(u.name, 80) &&
          u.name &&
          ["employee", "admin"].includes(u.role),
      ) ||
      !uniq(v.users)
    )
      throw Error("Invalid accounts.");
    if (
      !v.scans.every(
        (r) =>
          r &&
          str(r.id, 80) &&
          r.id &&
          v.users.some((u) => u.id === r.userId) &&
          !validateFile(
            r.filename ? { name: r.filename, size: r.size } : null,
          ) &&
          Object.hasOwn(SCENARIOS, r.scenario) &&
          r.score === SCENARIOS[r.scenario].score &&
          time(r.time),
      ) ||
      !uniq(v.scans)
    )
      throw Error("Invalid scan records.");
    const scan = (x) => v.scans.find((r) => r.id === x);
    if (
      !v.incidents.every(
        (i) =>
          i &&
          str(i.id, 80) &&
          i.id &&
          scan(i.scanId)?.score > 30 &&
          ["Open", "Under Review", "Resolved"].includes(i.status) &&
          ["Pending review", "Genuine threat", "False alarm"].includes(
            i.feedback,
          ) &&
          !(i.status === "Resolved" && i.feedback === "Pending review") &&
          str(i.note) &&
          (i.reviewedAt === null || time(i.reviewedAt)),
      ) ||
      !uniq(v.incidents) ||
      new Set(v.incidents.map((i) => i.scanId)).size !== v.incidents.length ||
      v.incidents.length !== v.scans.filter((r) => r.score > 30).length
    )
      throw Error("Invalid incidents.");
    if (
      !v.activities.every(
        (a) =>
          a &&
          str(a.id, 80) &&
          a.id &&
          scan(a.scanId)?.userId === a.userId &&
          ["scan", "transfer", "warning-confirmed", "blocked"].includes(
            a.type,
          ) &&
          str(a.destination, 80) &&
          (a.type === "scan"
            ? a.destination === ""
            : DESTINATIONS.includes(a.destination)) &&
          time(a.time),
      ) ||
      !uniq(v.activities)
    )
      throw Error("Invalid activities.");
    if (
      !v.notifications.every(
        (n) =>
          n &&
          str(n.id, 80) &&
          n.id &&
          scan(n.scanId)?.score > 80 &&
          str(n.text) &&
          time(n.time),
      ) ||
      !uniq(v.notifications)
    )
      throw Error("Invalid notifications.");
    return {
      version: 1,
      users: v.users.map((u) => ({ id: u.id, name: u.name, role: u.role })),
      scans: v.scans.map((r) => ({
        id: r.id,
        userId: r.userId,
        filename: r.filename,
        size: r.size,
        type: r.filename.split(".").pop().toUpperCase(),
        scenario: r.scenario,
        score: r.score,
        time: r.time,
      })),
      incidents: v.incidents.map((i) => ({
        id: i.id,
        scanId: i.scanId,
        status: i.status,
        feedback: i.feedback,
        note: i.note,
        reviewedAt: i.reviewedAt,
      })),
      activities: v.activities.map((a) => ({
        id: a.id,
        userId: a.userId,
        scanId: a.scanId,
        type: a.type,
        destination: a.destination,
        time: a.time,
      })),
      notifications: v.notifications.map((n) => ({
        id: n.id,
        scanId: n.scanId,
        time: n.time,
        text: n.text,
      })),
    };
  }
  function csvCell(value) {
    let t = String(value ?? "");
    if (/^[\s\u0000-\u001f]*[=+@-]/.test(t) || /^[\t\r\n]/.test(t)) t = "'" + t;
    return '"' + t.replace(/"/g, '""') + '"';
  }
  function csv(s) {
    const rows = [
      [
        "Scan ID",
        "Employee",
        "Filename",
        "Timestamp",
        "Score",
        "Risk",
        "Decision",
        "Incident ID",
        "Status",
        "Review",
        "Review note",
      ],
    ];
    s.scans.forEach((r) => {
      const p = policy(r.score),
        i = s.incidents.find((i) => i.scanId === r.id);
      rows.push([
        r.id,
        r.userId,
        r.filename,
        r.time,
        r.score,
        p.level,
        p.decision,
        i?.id || "",
        i?.status || "",
        i?.feedback || "",
        i?.note || "",
      ]);
    });
    return (
      "\uFEFF" + rows.map((row) => row.map(csvCell).join(",")).join("\r\n")
    );
  }
  const api = {
    KEY,
    SESSION,
    WEIGHTS,
    FACTORS,
    SCENARIOS,
    DESTINATIONS,
    policy,
    empty,
    validateFile,
    ensureUser,
    addScan,
    seed,
    transfer,
    review,
    totals,
    restore,
    csv,
    csvCell,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.DLP = api;
})(globalThis);
