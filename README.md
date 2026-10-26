# AI-Based Data Leak Detection and Prevention System

A B.Tech Phase I project with a connected browser demonstration and a separate local FastAPI account backend.

**Current scope:** file findings, behaviour factors, risk scores, transfers, and incident reviews are fictional demonstrations. There is no trained AI model, real file-content inspection, operating-system/network monitoring, or real transfer interception.

## Open the website now

From the cloned project folder, open **`frontend/login.html`** in Chrome or Edge.

- **Enter Employee Demo** opens the employee workspace.
- **Enter Admin Demo** opens shared totals, Critical notifications, and incident reviews.
- No password is needed for demo entry. The old `EMP001` / `demo123` password check has been removed.
- If an old page is cached, press **Ctrl+F5**.

Keep working in the cloned Git repository, not in an extracted ZIP. For this computer it is `C:\Users\mazin\ai-data-leak-detection`.

Direct file opening was smoke-tested in Chrome. For consistent storage across browsers, serve the frontend from a local HTTP origin:

```powershell
python -m http.server 5500 --bind 127.0.0.1 --directory frontend
```

Open `http://127.0.0.1:5500/login.html`. Stop the server with Ctrl+C. Browser data is separate for each browser and address, so use the same address throughout a presentation.

## Optional: real backend account sign-in

Python **3.13** was used for verification. From the repository root in **PowerShell**, run:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

In **Git Bash**, the equivalent commands are:

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000/app`**. The backend serves the frontend too, so only one server is needed. Documentation is at `http://127.0.0.1:8000/docs`.

1. Expand **Backend sign-in / registration**.
2. Choose **Register** and enter a fictional username, email, and password. Registration creates an employee account; it never grants administrator access.
3. Choose **Sign in** and use those same credentials.
4. The frontend calls the real `/api/login` and `/api/me` endpoints. Identity and role are verified against the database on every page load.

The backend uses SQLite at `backend/data_leak.db`, independent of the terminal's launch directory. It stores hashed passwords. The browser never saves passwords. A short-lived access token is kept in **sessionStorage** until logout or session end; scan/review data in **localStorage** contains no token or password. Local logout removes the browser token; server-side token revocation is not implemented.

`DLP_DATABASE_URL` can override the database for isolated tests. `DLP_SECRET_KEY` can supply a stable signing secret of at least 32 characters. Without it, a random development secret is generated per process, so restarting the server invalidates existing tokens. `.env` files are not automatically loaded. Do not publish secrets or databases. Existing bcrypt account hashes remain supported.

Backend sign-in authenticates the account only. **Scans and reviews still use local fictional demo metadata**, not backend scan or review endpoints. Demo-admin entry is explicitly non-authenticating, and frontend role separation is not a security boundary. Do not use this app with real sensitive data or expose this development backend publicly.

## Connected workflow

1. Enter Employee Demo.
2. Open **File Scan** and choose one of the four scenarios.
3. Load **Use Sample Metadata**, or browse/drop a supported file. Click **Run Demo Scan**.
4. Read the score, findings, explanation, and suggested action. Open **Risk Analysis** to see that same saved record and its weighted calculation.
5. Open **Share / Transfer**. Allow completes a simulated transfer; Warn requires confirmation; High/Critical Block prevents only the prototype's simulated transfer. Critical creates a demo administrator notification.
6. Logout and enter Admin Demo. Open **Incidents** and review the record just created.
7. Save a classification, optional note, and status. Refresh to see that feedback persists while the original score and decision remain unchanged.

The employee workspace, history, risk page, transfer page, dashboard, activity, incidents, and notifications all use **one shared data model**. Dashboard values are calculated from those records; Refresh Records does not generate random values.

## Scenarios and policy

| Scenario | Fixed factor inputs | Score | Decision |
| --- | --- | --- | --- |
| Public notes | 20, 10, 15, 25 | 18 | Low — Allow |
| Internal document shared externally | 40, 40, 60, 50 | 47 | Medium — Warn |
| Confidential payroll | 80, 60, 80, 75 | 74 | High — Block |
| Credential exposure | 100, 85, 95, 95 | 94 | Critical — Block + Admin Alert |

The factors are fictional data sensitivity, user behaviour, transfer context, and threat indicators. Their weights retain the team's proposed formula: **30%, 25%, 20%, 25%**, with the weighted sum rounded to the nearest integer. They are not observed behaviour or ML predictions.

The shared policy uses inclusive ranges: **0–30 Low/Allow**, **31–60 Medium/Warn**, **61–80 High/Block**, **81–100 Critical/Block + Admin Alert**. These thresholds require future validation. Allow + Warn + Block always equals the number of scans. Critical alerts do not count as additional scans. Every non-Low scan creates one incident.

Choosing a different scenario intentionally changes the result. Repeating the same scenario produces the same score, regardless of the selected file's name or contents. No file content is read. File handling validates metadata only: TXT, CSV, PDF, DOCX, XLSX; non-empty; at most 50 MiB (shown as 50 MB).

## Records, reviews, and reports

- Safe initial data: four fictional scans, three incidents, one Critical notification.
- Browser key: `team-dlp-demo-v1`. The older team's disconnected page data is not imported or overwritten.
- Scans, incidents, recent activity, notifications, and fictional account metadata are stored together. IDs and links are validated on reload. Missing/malformed data recovers with safe samples and a notice.
- Pending review / Genuine threat / False alarm classifications and Open / Under Review / Resolved statuses are separate from the original policy decision. A pending review cannot be resolved without classification. Feedback does not retrain a model.
- All filenames, notes, and restored text are escaped before rendering. Example sensitive values are fictional and masked.
- Search filename, risk, decision, time order, and incident review/status filters are available. There are clean empty states after record clearing.
- The dashboard's confirmed **Clear Scan Records** action removes linked scan/incident/review/activity/notification records, keeping account metadata. Confirmed **Reset Demo Data** restores the four samples and logs out; backend database accounts are not deleted.
- CSV exports metadata and review notes only, with proper quoting and spreadsheet formula protection. Do not enter sensitive values in notes. Scenario-sensitive findings and file contents are excluded.
- Metadata is limited to 250 scans, 100 local account identities, 1,500 recent activity events, and 1,000 recent notifications. Reset or clear records when needed. If storage is blocked/full, a notice explains that navigation/refresh may discard unsaved data.

## Code map

- `frontend/*.html`: existing page filenames and original page style definitions, now using shared controllers.
- `frontend/css/style.css`: team's original base styles.
- `frontend/css/workflow.css`: consistent shared components, responsive layouts, visible keyboard focus, and reduced-motion support.
- `frontend/css/js/demo-state.js`: deterministic scenarios, one policy, validation, shared state transitions, safe restore, and CSV.
- `frontend/css/js/app.js`: page rendering/navigation, file metadata selection, simulation controls, review forms, persistence, and optional backend account calls.
- `backend/`: existing FastAPI/SQLAlchemy account implementation, now package-importable with token verification and static frontend serving.
- `tests/`: focused state, backend, and browser workflow checks.

## Checks

With Node.js installed:

```bash
node --test tests/demo-state.test.cjs
node --check frontend/css/js/app.js
node --check frontend/css/js/demo-state.js
```

For Python account tests, install test dependencies in the virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest tests/test_backend.py -q
```

The tests use disposable databases, not the project's account database. Optional browser checks need Playwright and installed Chrome. In a separate terminal, launch the backend on port 8000 **with a disposable database**, then run:

```powershell
npm install --no-save playwright
node tests/browser.test.cjs
```

For a disposable backend database in PowerShell, set `$env:DLP_DATABASE_URL = 'sqlite:///./browser-test.db'` before launching the server. Remove that environment override afterward (`Remove-Item Env:DLP_DATABASE_URL`). Browser tests create fictional test accounts in that database and use a separate browser context. They capture the generated CSV Blob/filename, rather than automate the operating-system Save dialog. Browser artifacts are ignored by Git.

See `VERIFICATION.md` for actual results and remaining limits, and `DEMO.md` for presentation steps.

## Next implementation phase

Real text extraction and Regex/NLP detection; evaluated behaviour models; validated scoring thresholds; server-backed scans, reviews, notifications and permission enforcement; approved transfer integrations; production authentication/rate limiting/token revocation; and deployment security. None of those detection/prevention capabilities is claimed as implemented here.
