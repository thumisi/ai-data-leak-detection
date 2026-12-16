"""Server-side Supabase Auth and scan storage."""

from datetime import datetime
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from uuid import UUID

from fastapi import HTTPException


def configured() -> bool:
    values = tuple(os.getenv(name) for name in (
        "SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_SECRET_KEY"
    ))
    if not any(values):
        return False
    if not all(values):
        raise RuntimeError("Set all three SUPABASE environment variables.")
    url = urlsplit(values[0])
    if url.scheme != "https" or not url.netloc or url.username or url.password or url.path.rstrip("/") or url.query or url.fragment:
        raise RuntimeError("SUPABASE_URL must be the HTTPS project origin.")
    if not values[1].startswith("sb_publishable_") or not values[2].startswith("sb_secret_"):
        raise RuntimeError("Use the Supabase publishable and secret API keys.")
    return True


def request(path, *, data=None, token=None, storage=False, exact_count=False, upsert=False):
    key_name = "SUPABASE_SECRET_KEY" if storage else "SUPABASE_PUBLISHABLE_KEY"
    headers = {"apikey": os.environ[key_name], "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if storage and data is not None:
        headers["Prefer"] = "return=representation"
    if upsert:
        headers["Prefer"] = "resolution=merge-duplicates,return=representation"
    if exact_count:
        headers["Prefer"] = "count=exact"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(
        os.environ["SUPABASE_URL"].rstrip("/") + path,
        headers=headers,
        data=None if data is None else json.dumps(data).encode("utf-8"),
    )
    try:
        with urlopen(req, timeout=7) as response:
            if exact_count:
                total = response.headers.get("Content-Range", "").rpartition("/")[2]
                if not total.isdecimal():
                    raise HTTPException(502, "Supabase did not return a scan count.")
                return int(total)
            return json.load(response)
    except HTTPError as error:
        if error.code == 429:
            raise HTTPException(429, "Too many requests. Try again shortly.") from None
        if not storage and error.code in {400, 401, 403, 422}:
            try:
                code = json.load(error).get("error_code")
            except (ValueError, AttributeError):
                code = None
            if code == "email_not_confirmed":
                raise HTTPException(401, "Confirm your email before signing in.") from None
            if path == "/auth/v1/signup":
                if code in {"user_already_exists", "email_exists"}:
                    return {}
                raise HTTPException(400, "Could not register. Check your email and password requirements.") from None
            raise HTTPException(
                401, "Invalid email, password, or expired session.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None
        raise HTTPException(502, "Supabase could not complete the request.") from None
    except (URLError, TimeoutError, ValueError):
        raise HTTPException(502, "Supabase is unavailable. Try again shortly.") from None


def identity(token):
    account = request("/auth/v1/user", token=token)
    try:
        user_id = str(UUID(account["id"]))
        email = account["email"]
        if not isinstance(email, str) or not email.strip() or account.get("is_anonymous"):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise HTTPException(401, "Invalid or expired session. Sign in again.",
                            headers={"WWW-Authenticate": "Bearer"}) from None
    metadata = account.get("user_metadata")
    app_metadata = account.get("app_metadata")
    name = metadata.get("display_name") if isinstance(metadata, dict) else None
    is_admin = isinstance(app_metadata, dict) and app_metadata.get("dlp_role") == "admin"
    return {
        "id": user_id,
        "username": name[:100] if isinstance(name, str) and name.strip() else email.split("@")[0][:100],
        "email": email,
        "role": "admin" if is_admin else "employee",
    }


def save_scan(owner_id, filename, size_bytes, findings, risk):
    rows = request("/rest/v1/dlp_scans", storage=True, data={
        "owner_id": owner_id, "filename": filename, "size_bytes": size_bytes,
        "findings": findings, "risk": risk,
    })
    return scan_response(rows[0])


def read_scan_row(owner_id, scan_id, columns):
    query = urlencode({
        "id": f"eq.{scan_id}", "owner_id": f"eq.{owner_id}",
        "select": columns, "limit": 1,
    })
    rows = request("/rest/v1/dlp_scans?" + query, storage=True)
    if not rows:
        raise HTTPException(404, "Scan not found.")
    return rows[0]


def list_scans(owner_id, before, limit):
    filters = {
        "owner_id": f"eq.{owner_id}",
        "select": "id,filename,created_at,risk",
        "order": "id.desc",
        "limit": limit,
    }
    if before is not None:
        filters["id"] = f"lt.{before}"
    return request("/rest/v1/dlp_scans?" + urlencode(filters), storage=True)


def read_scan(owner_id, scan_id):
    return scan_response(read_scan_row(owner_id, scan_id, "id,filename,size_bytes,findings,risk"))


def read_review_status(scan_id):
    # The caller must first verify that the signed-in user owns the scan.
    query = urlencode({"scan_id": f"eq.{scan_id}", "select": "status", "limit": 1})
    rows = request("/rest/v1/dlp_incident_reviews?" + query, storage=True)
    return rows[0]["status"] if rows else None


def count_recent_scans(owner_id, scan_id, window):
    row = read_scan_row(owner_id, scan_id, "created_at")
    end = datetime.fromisoformat(row["created_at"])
    query = urlencode([
        ("select", "id"),
        ("owner_id", f"eq.{owner_id}"),
        ("id", f"lte.{scan_id}"),
        ("created_at", f"gt.{(end - window).isoformat()}"),
        ("created_at", f"lte.{end.isoformat()}"),
        ("limit", 1),
    ])
    return request("/rest/v1/dlp_scans?" + query, storage=True, exact_count=True)


def scan_response(row):
    return {
        "id": row["id"], "file_id": row["id"], "filename": row["filename"],
        "size_bytes": row["size_bytes"], "findings": row["findings"], "risk": row["risk"],
    }
