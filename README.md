# AI-Based Data Leak Detection and Prevention System

Sign in to scan TXT, CSV, PDF, Word (DOCX), and Excel (XLSX) files for email addresses, contact lists, and possible secrets. The site saves the filename, file size, findings, and risk assessment.

## Start on Windows

Install Python 3.13, open the repository in VS Code, and run this in the PowerShell terminal.

```powershell
.\start.ps1
```

Open [the website](http://127.0.0.1:8011/app). Keep the terminal open while you use the app. Press Ctrl+C to stop the server. The launcher creates or reuses `.venv` and installs the packages from `requirements.txt`.

If PowerShell blocks the script, run `powershell -NoProfile -ExecutionPolicy Bypass -File .\start.ps1`.

## Scan a file

1. Choose **Register** to create an account, then **Sign in**.
2. Open **File Scan** and choose a file up to 1 MiB. Save TXT and CSV as UTF-8. PDFs require extractable text. Image-only PDFs need OCR.
3. Click **Scan file** to see its score and findings. Open **View saved risk assessment** to revisit the same result.

**Overview** summarizes your latest 20 completed scans and links to your five most recent assessments. **Scan History** lists your completed scans, newest first. Select a filename to reopen its risk assessment and activity alert. You can export the scans loaded in that list as a CSV.

The **Unusual activity** alert appears when the account finishes at least 10 scans within a rolling five-minute window. The alert uses completed scans and has no effect on the file risk score.

For a quick check, scan a TXT file containing `Contact example@example.com` for a score of 5, or `{"password": "fictional-example"}` for a score of 60. Five different email addresses in any supported document produce a score of 40. Column headings and names are optional.

## Policy checks and incident reviews

Open **Transfer Policy** from the sidebar or from a saved risk assessment. Select one of your scans to check the server’s policy. Scores of 0–30 return **Allow**, 31–59 return **Warn**, and 60–100 return **Block**. Email scoring uses distinct addresses, compared case-insensitively. One to four addresses contribute 5 points each, 5–99 contribute 40 points, and 100 or more contribute 60 points. Each distinct possible secret contributes 60 points, up to the overall 100-point maximum. These are configurable-in-code policy thresholds chosen for this project.

Credential detection recognises nested and escaped JSON keys, XML credential elements, password-bearing connection URLs, HTTP bearer headers, common assignments, and phrases such as `Password is ...`. CSV and Excel scanning preserves column context for password columns and setting/value exports. Short populated passwords are included.

Blank fields, explicit placeholders such as `<your-password>`, `REPLACE_ME`, `${DB_PASSWORD}`, and redaction masks are excluded. Explicit public/publishable API key fields are treated as public identifiers. Bare `token` and `secret` labels require punctuation or digits in the value to reduce ordinary-language false alarms. These heuristics can still miss ambiguously labelled credentials. A plausible value containing the word `example` still receives a finding.

Structured CSV and Excel tables with a name, a phone number, and a delivery address contribute 40 points. Tables combining a name, salary, and bank account contribute 60 points. These checks use recognised column headings and populated values. They cover these specific record layouts. Detection uses text patterns and counts, so a zero score means no supported patterns matched. Scan a file again to apply the latest scoring rules to it. File transfers happen outside this app.

Administrators can open **Admin Dashboard** from the sidebar to see recent incident counts and review saved High and Critical scans across accounts. Open an incident to see its findings, choose **Confirmed**, **False alarm**, or **Resolved**, and optionally leave a note. The review is saved with the scan. Policy checks continue to use the scan’s score.

The API checks the signed-in account on every scan and review route. Scan history, saved assessments, activity, and policy checks are scoped to the owner, including for administrators. The administrator queue exposes only High and Critical incident summaries and reviews. Sign-in, registration, and provider configuration are public so users can open the app before signing in.

Local registration creates employee accounts. To grant the administrator role in SQLite, run this from the project folder with the intended account’s username in place of `your-admin-username`.

```powershell
@'
import sys
from sqlalchemy import update
from backend.database import SessionLocal
from backend.models import User

with SessionLocal.begin() as db:
    result = db.execute(update(User).where(User.username == sys.argv[1]).values(role="admin"))
    if result.rowcount != 1:
        raise SystemExit("Register the account first and check its username.")
'@ | .\.venv\Scripts\python.exe - your-admin-username
```

Open **Admin Sign In** from the regular sign-in page or visit `/admin/login` directly. Sign in with your administrator account to open the Admin Dashboard. For cloud accounts, see the [Supabase setup](SUPABASE.md).

Local development uses SQLite at `backend/data_leak.db`. For shared accounts and scan storage, see [Supabase setup](SUPABASE.md). The API documentation is available at [port 8011](http://127.0.0.1:8011/docs).

## Development checks

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest tests -q
node --check frontend/css/js/app.js
```

For the browser check, run the app with local authentication and a disposable SQLite database, then run `node tests/browser.test.cjs` with Playwright and Chrome installed. Set `DLP_URL` if the test server uses a different port.

`tests/test_detection.py` contains labelled fictional regression cases for missed credentials, false alarms, duplicate values, email thresholds, and extraction across all five formats. This suite checks known cases. Real-world detection accuracy requires a separate representative dataset with independently labelled files.

[Verification archive](VERIFICATION.md) records the earlier Phase I checks.
