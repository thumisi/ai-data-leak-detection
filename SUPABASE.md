# Supabase setup

Supabase handles accounts and stores scan findings and incident reviews. FastAPI serves the website, reads uploaded documents, and calculates scores. Scan history, risk assessments, and transfer policy checks use the signed-in account’s own scans. Administrators can review High and Critical scans across accounts. File contents are processed in memory.

1. Create a Supabase project. In its SQL Editor, run the contents of supabase/schema.sql.
2. Keep the Email provider enabled. Configure the Auth Site URL to match your hosted website before testing email confirmation. Supabase controls the cloud password rules.
3. In the FastAPI hosting service, set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, and SUPABASE_SECRET_KEY. Use the project URL and the matching publishable and secret API keys. Keep the secret key in the host's environment settings.
4. Configure the host to build with `python -m pip install -r requirements.txt` and start with `python -m uvicorn backend.main:app --host 0.0.0.0 --port $PORT` on a Linux host that supplies PORT. Use a HTTPS public URL.
5. Open /app on the hosted site. Register with your email, confirm it if required, and sign in. Open File Scan and try a sample document with fictional content.

For a local check, set all three variables in PowerShell before starting FastAPI. Reuse port 8011. With those variables unset, the existing SQLite setup is used. Setting only some of them stops startup so the application cannot silently use a different backend.

Existing SQLite accounts and scans stay in SQLite. Create new Supabase accounts for the hosted project. The cloud scan and incident-review tables are writable only by the backend. Cloud accounts start as employees. To grant administrator access, use trusted Supabase administration tooling to set `dlp_role` to `admin` in the intended user’s `app_metadata`. The application reads this role from the verified Supabase account.

Administrators sign in at `/admin/login` with their own Supabase account. Employees can use the regular sign-in page at `/app`.

The repository also includes a Dockerfile for container hosting. Point the host at the repository root and use its Docker deployment option. Set the same three Supabase variables in the host, use /health for health checks, and share the hosted /app link with the team. The image excludes local databases and environment files.
