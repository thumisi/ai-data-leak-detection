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
2. Open **File Scan** and choose one or more files up to 1 MiB each. Save TXT and CSV as UTF-8. PDFs require extractable text. Image-only PDFs need OCR.
3. Click **Scan files**. Each successful scan has its own score, findings and saved assessment. Files that cannot be scanned show an error beside their filename.

**Overview** summarizes your latest 20 completed scans and links to your five most recent assessments. **Scan History** lists your completed scans, newest first. Select a filename to reopen its risk assessment and activity alert. You can export the scans loaded in that list as a CSV.

The **Unusual activity** alert appears when the account finishes at least 10 scans within a rolling five-minute window. The alert uses completed scans and has no effect on the file risk score.

For a quick check, scan a TXT file containing `Contact example@example.com` for a score of 5, or `{"password": "fictional-example"}` for a score of 80. Five different email addresses in any supported document produce a score of 40. Column headings and names are optional.

## Policy checks and incident reviews

Open **Transfer Policy** from the sidebar or from a saved risk assessment. Select one of your scans to check the server’s policy. Scores of 0–59 return **Allow**, 60–79 return **Warn**, and 80–100 return **Block**. These ranges apply to existing saved scores too. A 65-point scan returns Warn and still appears in the High-risk incident queue. Email scoring uses distinct addresses, compared case-insensitively. One to four addresses contribute 5 points each, 5–99 contribute 40 points, and 100 or more contribute 60 points. Each distinct stronger credential finding, such as a password or private API key, contributes 80 points, up to the overall 100-point maximum. A checksum-matching card starts at 60 points. A confidentiality marking adds 40 points.

Credential detection recognises nested JSON keys in formats such as `dbPassword`, XML credential elements and attributes, password-bearing URLs and ODBC connection strings, and HTTP Bearer and Basic authorization headers. It also checks common assignments and direct password statements. CSV and Excel retain column context for password columns and setting/value exports.

Blank fields, comments after empty assignments, explicit placeholders, shell variable references, redaction masks, and common instructional phrases are excluded. Explicit public/publishable API key fields are treated as public identifiers. An all-letter value of at least 16 characters under a generic `token` or `secret` label contributes 40 points when there is no stronger finding for that value.

Structured CSV and Excel tables with a name, a phone number, and a delivery address contribute 40 points. Tables combining a name, salary, and bank account contribute 60 points. The scanner recognises headings after title rows, split first and last names, and common currency prefixes on salaries. CSV imports accept comma, semicolon, or tab separators. Scan a file again to apply the latest scoring rules to it. File transfers happen outside this app.

Administrators can open **Admin Dashboard** from the sidebar to see recent incident counts and review saved High and Critical scans across accounts. Open an incident to see its findings, choose **Confirmed**, **False alarm**, or **Resolved**, and optionally leave a note. The review is saved with the scan. Open your own flagged scan in **Risk Analysis** to see whether it needs review or has been marked Confirmed, False alarm, or Resolved. Review notes are visible in the Admin Dashboard. Policy checks continue to use the scan’s score.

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

## Train the experimental NLP classifier

The sample dataset contains 30 fictional sentences. Label 1 describes a sensitive topic and label 0 describes general text. The existing splits contain 18 training, 6 validation and 6 test sentences. The web scanner uses its own detection rules.

From the repository root on Windows, use Python 3.13 and a separate environment for CPU training.

```powershell
python -m venv .venv-nlp
.\.venv-nlp\Scripts\python.exe -m pip install -r requirements-nlp.txt
.\.venv-nlp\Scripts\python.exe -m backend.train_context_model
.\.venv-nlp\Scripts\python.exe -m backend.test_nlp_model
```

The first run downloads the pinned DistilRoBERTa base model from Hugging Face. Training uses seed 42 and reports validation metrics. The last command reloads the saved classifier and reports precision, recall and F1 on the six held-out sentences. These results check the workflow on a small sample.

The model and tokenizer stay in the ignored folder `artifacts/nlp/context-model/`. For another run, choose a new folder with `--output-dir artifacts/nlp/run2` and pass `--model-dir artifacts/nlp/run2` to the evaluation command. To regenerate the sample splits, run `python -m backend.prepare_context_dataset` in the NLP environment. This rewrites the three CSV files from the sample dataset.

Keep real records and trained weights in private storage outside the repository. Only use fictional examples in the tracked CSV files.

## Development checks

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest tests -q
node --check frontend/css/js/app.js
```

For the browser check, run the app with local authentication and a disposable SQLite database, then run `node tests/browser.test.cjs` with Playwright and Chrome installed. Set `DLP_URL` if the test server uses a different port.

`tests/test_detection.py` contains labelled fictional regression cases for missed credentials, false alarms, duplicate values, email thresholds, and extraction across all five formats. This suite checks known cases. Real-world detection accuracy requires a separate representative dataset with independently labelled files.

[Verification archive](VERIFICATION.md) records the earlier Phase I checks.
