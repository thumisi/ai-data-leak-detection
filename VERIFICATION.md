# Phase I verification archive

This record documents the October prototype before the account-only TXT scanning workflow replaced it.

Date: 26 October 2026. Reviewed against the team's uploaded project, starting at commit `70a33ab`.

## Implemented

- Preserved the team's HTML page names and existing visual direction, while replacing separate inline controllers with shared page/state scripts.
- Removed random score generation, hard-coded frontend password checks, duplicate logout logic, disconnected static totals, unsupported monitoring claims, and the blank blocked-transfer page.
- Added deterministic labelled scenarios, a shared inclusive policy, linked scans/incidents/activity/notifications, factor explanations, file metadata validation, simulated transfer decisions, administrator reviews, CSV metadata export, and local persistence/recovery/reset.
- Connected optional backend registration/login to the actual FastAPI API. Added token verification and `/api/me`; roles are read from the database. Added package imports, static frontend serving, reproducible dependency files, and predictable SQLite location. Removed the fixed development JWT secret in favour of environment configuration or a random process secret.
- Added run instructions, scope documentation, a code map, and `DEMO.md`.

## Passed checks

- **10 focused Node test groups:** inclusive boundaries 0/30/31/60/61/80/81/100, invalid scores, deterministic weighted scenarios, shared totals and references, exact file-size limits, transfer transitions, review persistence without altering decisions, damaged state, discarded unknown saved fields, account-linked scans, and CSV escaping/formula protection.
- **16 backend tests:** registration and hashing, duplicate username/email, validation, real login/profile, wrong-password handling, invalid/expired/forged/missing tokens, database-derived role, frontend serving, health endpoint, and restricted local CORS origins. Disposable SQLite databases were used. There was one upstream Starlette test-client deprecation warning; no test failed.
- **101 full Chrome workflow checks:** employee/admin entry and logout, every major screen, file validation/drop metadata, four scenarios, exact scan totals, risk/weighted calculation consistency, search/filter/sort, all simulated transfer decisions, warning confirmation/cancellation, blocked explanation, Critical notifications, shared activity, admin review/save/reload, CSV generation, record clearing/reset, actual browser registration/login against the local backend, per-account visibility, session revalidation, invalid-token handling, damaged-state recovery, and mobile layouts.
- **8 additional browser checks:** damaged-state notice on a protected page, rapid scan double-click deduplication, four 320-pixel layouts, keyboard Escape cancellation, and blocked-storage notices.
- Direct `file://` smoke test: demo entry, sample scan, and selected-record risk page.
- Desktop viewport 1440×1000; mobile 390×844 plus targeted 320×740 layouts. No page-level horizontal overflow in tested views.
- No JavaScript runtime errors or unexpected console errors in the full browser suite. Expected HTTP 401 responses were exercised for bad passwords/tokens. No external services were contacted by the application.
- JavaScript syntax and Git whitespace checks.

Python dependencies were installed only into an isolated chat-workspace directory for verification. A formatter was used as a development tool; the frontend has no framework, build process, CDN dependency, or npm runtime dependency. Test screenshots/data are ignored by Git.

## Remaining limits

- The native browser file download was cancelled by the execution environment. The full suite verifies the exact CSV Blob, quoting, formula protection, and intended filename. Manually confirm Save to disk in the normal presentation browser before demonstrating export.
- No physical-phone, screen-reader, Firefox, or Safari testing was performed. Chrome desktop/mobile emulation and keyboard Escape were verified.
- Detection and prevention remain demonstrations. Backend account sign-in is real, but there are no server-backed scan/review APIs, production role enforcement for demo records, trained/evaluated ML models, real content parsing, device monitoring, or real transfer interception.
- Backend development hardening remains: rate limiting, token revocation, production secret provisioning, HTTPS/deployment controls, and server-enforced permissions for future scan/review endpoints. Do not use real sensitive files or publicly expose this local development backend.
- The browser state belongs to each browser/origin, not to GitHub. Teammates share source through Git; they do not share local demo records or SQLite accounts automatically.

All work is local on `feature/connected-demo-workflow`. No push, merge, deployment, or external notification was performed.
