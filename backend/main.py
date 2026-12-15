"""Account and file scan API for the data leak detection project."""
from contextlib import asynccontextmanager
from datetime import timedelta, timezone
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path as ApiPath, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from sqlalchemy import func, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .database import engine, Base, SessionLocal
from . import auth, models, risk, scanner, schemas, supabase_backend


USE_SUPABASE = supabase_backend.configured()
ACTIVITY_SCAN_THRESHOLD = 10
ACTIVITY_WINDOW = timedelta(minutes=5)
HISTORY_PAGE_SIZE = 20
ScanId = Annotated[int, ApiPath(gt=0, le=auth.MAX_DATABASE_ID)]
ScanCursor = Annotated[int | None, Query(gt=0, le=auth.MAX_DATABASE_ID)]


@asynccontextmanager
async def lifespan(app):
    if not USE_SUPABASE:
        with engine.begin() as connection:
            if connection.dialect.name == "sqlite":
                connection.exec_driver_sql("BEGIN IMMEDIATE")
            Base.metadata.create_all(bind=connection)
            columns = {column["name"] for column in inspect(connection).get_columns("scan_results")}
            if "assessment" not in columns:
                connection.exec_driver_sql("ALTER TABLE scan_results ADD COLUMN assessment JSON")
    yield


app = FastAPI(title="AI-Based Data Leak Detection and Prevention System", description="Account sign-in and authenticated document scanning.", version="1.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5500", "http://localhost:5500", "http://127.0.0.1:5501", "http://localhost:5501", "http://127.0.0.1:8765", "http://localhost:8765"], allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])
bearer = HTTPBearer(auto_error=False)


@app.middleware("http")
async def disable_api_caching(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, error: RequestValidationError):
    details = [{key: item[key] for key in ("type", "loc", "msg")} for item in error.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


def get_db():
    if USE_SUPABASE:
        yield None
        return
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)):
    unauthorized = HTTPException(status_code=401, detail="Invalid or expired session. Sign in again.", headers={"WWW-Authenticate": "Bearer"})
    if not credentials:
        raise unauthorized
    if USE_SUPABASE:
        return supabase_backend.identity(credentials.credentials)
    try:
        payload = auth.decode_access_token(credentials.credentials)
    except ValueError:
        raise unauthorized
    user = db.get(models.User, int(payload["sub"]))
    if user is None or user.role not in ("employee", "admin"):
        raise unauthorized
    return user


def check_admin_role(role: str):
    if role != "admin":
        raise HTTPException(403, "Administrator access is required.")


def require_admin(user=Depends(get_current_user)):
    check_admin_role(user["role"] if USE_SUPABASE else user.role)
    return user


# Only sign-in, signup and non-sensitive bootstrap configuration live outside these routers.
private_api = APIRouter(prefix="/api", dependencies=[Depends(get_current_user)])
admin_api = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])


@app.get("/", include_in_schema=False)
@app.get("/app", include_in_schema=False)
def open_app():
    return RedirectResponse("/frontend/login.html")


@app.get("/admin/login", include_in_schema=False)
def open_admin_login():
    return RedirectResponse("/frontend/admin-login.html")


@app.get("/frontend/employee.html", include_in_schema=False)
@app.get("/frontend/dashboard.html", include_in_schema=False)
def redirect_to_overview():
    return RedirectResponse("/frontend/overview.html")


@app.get("/frontend/blocked.html", include_in_schema=False)
def redirect_old_workspace():
    return RedirectResponse("/frontend/transfer.html")


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.get("/api/config")
def config():
    return {"auth_provider": "supabase" if USE_SUPABASE else "local"}


@app.post("/api/auth/signup", response_model=schemas.RegistrationResponse, status_code=201)
def cloud_signup(user: schemas.CloudRegistration):
    if not USE_SUPABASE:
        raise HTTPException(404, "Supabase is not configured.")
    supabase_backend.request("/auth/v1/signup", data={
        "email": str(user.email), "password": user.password,
        "data": {"display_name": user.username},
    })
    return {"message": "Check your inbox if confirmation is required, then sign in."}


@app.post("/api/auth/signin")
def cloud_signin(user: schemas.CloudLogin):
    if not USE_SUPABASE:
        raise HTTPException(404, "Supabase is not configured.")
    return {"access_token": cloud_access_token(user), "token_type": "bearer"}


def cloud_access_token(user: schemas.CloudLogin):
    session = supabase_backend.request("/auth/v1/token?grant_type=password", data={
        "email": str(user.email), "password": user.password,
    })
    return session["access_token"]


@app.post("/api/register", response_model=schemas.RegistrationResponse, status_code=201)
def register_user(user: schemas.UserRegister, db: Session = Depends(get_db)):
    if USE_SUPABASE:
        raise HTTPException(404, "Use Supabase account registration.")
    account = models.User(username=user.username, email=str(user.email).lower(), password=auth.hash_password(user.password), role="employee")
    db.add(account)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
    # New and duplicate requests get the same public response.
    return {"message": "Registration request received. Try signing in with your username and password."}


@app.post("/api/login")
def login_user(user: schemas.UserLogin, db: Session = Depends(get_db)):
    if USE_SUPABASE:
        raise HTTPException(404, "Sign in with your email.")
    account = verify_local_login(user, db)
    token = auth.create_access_token({"sub": str(account.id), "role": account.role})
    return {"message": "Login successful", "access_token": token, "token_type": "bearer", "username": account.username, "role": account.role}


def verify_local_login(user: schemas.UserLogin, db: Session):
    account = db.query(models.User).filter(models.User.username == user.username).first()
    if not auth.verify_password(user.password, account.password if account else None):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return account


@app.post("/api/admin/login")
def admin_login(user: schemas.CloudLogin | schemas.UserLogin, db: Session = Depends(get_db)):
    if USE_SUPABASE:
        if not isinstance(user, schemas.CloudLogin):
            raise HTTPException(422, "Sign in with your administrator email.")
        token = cloud_access_token(user)
        check_admin_role(supabase_backend.identity(token)["role"])
    else:
        if not isinstance(user, schemas.UserLogin):
            raise HTTPException(422, "Sign in with your administrator username.")
        account = verify_local_login(user, db)
        check_admin_role(account.role)
        token = auth.create_access_token({"sub": str(account.id), "role": account.role})
    return {"access_token": token, "token_type": "bearer"}


@private_api.get("/me", response_model=schemas.UserResponse)
def current_user(user: models.User = Depends(get_current_user)):
    # Identity and role come from the database, never from frontend-controlled fields.
    return user


@private_api.post(
    "/scans",
    response_model=schemas.ScanResponse,
    status_code=201,
    openapi_extra={"requestBody": {"required": True, "content": {
        "text/plain": {"schema": {"type": "string"}},
        "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
    }}},
)
async def scan_file(
    request: Request,
    filename: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if (
        not filename or len(filename) > 200
        or any(c in "/\\:" or not c.isprintable() for c in filename)
    ):
        raise HTTPException(422, "Provide a valid filename.")
    extension = Path(filename).suffix.lower()
    if extension not in scanner.MEDIA_TYPES:
        raise HTTPException(415, f"Choose one of these formats: {scanner.SUPPORTED_FORMATS}.")
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/octet-stream" and media_type not in scanner.MEDIA_TYPES[extension]:
        raise HTTPException(415, "Send the file contents with a supported content type.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > scanner.MAX_BYTES:
            raise HTTPException(413, "Files must be at most 1 MiB.")
        data.extend(chunk)
    try:
        findings = await run_in_threadpool(scanner.scan_contents, bytes(data), extension)
    except scanner.UnreadableFile as error:
        raise HTTPException(422, str(error)) from None
    assessment = risk.assess(findings)
    if USE_SUPABASE:
        return await run_in_threadpool(
            supabase_backend.save_scan,
            user["id"], filename, len(data), findings, assessment,
        )
    record = models.FileRecord(owner_id=user.id, filename=filename, size_bytes=len(data))
    db.add(record)
    db.flush()
    result = models.ScanResult(file_id=record.id, findings=findings, assessment=assessment)
    db.add(result)
    db.flush()
    response = scan_response(result, record)
    db.commit()
    return response


def saved_assessment(result: models.ScanResult):
    if result.assessment is None:
        return risk.assess(result.findings, legacy=True)
    return result.assessment


def scan_response(result: models.ScanResult, record: models.FileRecord) -> schemas.ScanResponse:
    return schemas.ScanResponse(
        id=result.id, file_id=record.id, filename=record.filename,
        size_bytes=record.size_bytes, findings=result.findings,
        risk=saved_assessment(result),
    )


@private_api.get("/scans", response_model=schemas.ScanHistory)
def scan_history(
    before: ScanCursor = None,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    limit = HISTORY_PAGE_SIZE + 1
    if USE_SUPABASE:
        rows = supabase_backend.list_scans(user["id"], before, limit)
        entries = [
            schemas.ScanHistoryItem(
                id=row["id"], filename=row["filename"], created_at=row["created_at"],
                score=row["risk"]["score"], level=row["risk"]["level"],
            )
            for row in rows
        ]
    else:
        query = (
            db.query(models.ScanResult, models.FileRecord)
            .join(models.FileRecord, models.ScanResult.file_id == models.FileRecord.id)
            .filter(models.FileRecord.owner_id == user.id)
        )
        if before is not None:
            query = query.filter(models.ScanResult.id < before)
        entries = []
        for result, record in query.order_by(models.ScanResult.id.desc()).limit(limit):
            assessment = saved_assessment(result)
            timestamp = record.created_at
            entries.append(schemas.ScanHistoryItem(
                id=result.id, filename=record.filename,
                created_at=timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc),
                score=assessment["score"], level=assessment["level"],
            ))
    items = entries[:HISTORY_PAGE_SIZE]
    return schemas.ScanHistory(
        items=items, next_before=items[-1].id if len(entries) > HISTORY_PAGE_SIZE else None,
    )


@private_api.get("/scans/{scan_id}", response_model=schemas.ScanResponse)
def read_scan(
    scan_id: ScanId,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if USE_SUPABASE:
        scan = schemas.ScanResponse.model_validate(supabase_backend.read_scan(user["id"], scan_id))
    else:
        scan = scan_response(*get_owned_scan(db, user.id, scan_id))

    if scan.risk.level in risk.INCIDENT_LEVELS:
        scan.review_status = (
            supabase_backend.read_review_status(scan.id) if USE_SUPABASE
            else db.query(models.IncidentReview.status).filter_by(scan_id=scan.id).scalar()
        )
    return scan


def get_owned_scan(db: Session, owner_id: int, scan_id: int):
    match = (
        db.query(models.ScanResult, models.FileRecord)
        .join(models.FileRecord, models.ScanResult.file_id == models.FileRecord.id)
        .filter(models.ScanResult.id == scan_id, models.FileRecord.owner_id == owner_id)
        .first()
    )
    if match is None:
        raise HTTPException(404, "Scan not found.")
    return match


@private_api.get("/scans/{scan_id}/activity", response_model=schemas.ScanActivity)
def scan_activity(
    scan_id: ScanId,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if USE_SUPABASE:
        count = supabase_backend.count_recent_scans(user["id"], scan_id, ACTIVITY_WINDOW)
    else:
        _, record = get_owned_scan(db, user.id, scan_id)
        cutoff = record.created_at - ACTIVITY_WINDOW
        timestamp = models.FileRecord.created_at
        end = record.created_at
        if db.get_bind().dialect.name == "sqlite":
            # SQLite may store timestamps with or without fractional seconds.
            timestamp = func.julianday(timestamp)
            cutoff, end = func.julianday(cutoff), func.julianday(end)
        count = (
            db.query(models.ScanResult)
            .join(models.FileRecord, models.ScanResult.file_id == models.FileRecord.id)
            .filter(
                models.FileRecord.owner_id == user.id,
                models.FileRecord.id <= record.id,
                timestamp > cutoff,
                timestamp <= end,
            )
            .count()
        )
    alert = None
    if count >= ACTIVITY_SCAN_THRESHOLD:
        alert = schemas.ActivityAlert(scan_count=count, window_minutes=int(ACTIVITY_WINDOW.total_seconds() // 60))
    return schemas.ScanActivity(alert=alert)


@private_api.get("/scans/{scan_id}/transfer-policy", response_model=schemas.TransferPolicy)
def transfer_policy(scan_id: ScanId, user=Depends(get_current_user), db: Session = Depends(get_db)):
    if USE_SUPABASE:
        scan = supabase_backend.read_scan(user["id"], scan_id)
    else:
        scan = scan_response(*get_owned_scan(db, user.id, scan_id)).model_dump()
    action = risk.transfer_action(scan["risk"]["score"])
    return {"filename": scan["filename"], "action": action, "risk": scan["risk"]}


def incident_scan(scan_id, db):
    if USE_SUPABASE:
        rows = supabase_backend.request(
            f"/rest/v1/dlp_scans?id=eq.{scan_id}&select=risk&limit=1", storage=True
        )
        assessment = rows[0]["risk"] if rows else None
    else:
        scan = db.get(models.ScanResult, scan_id)
        assessment = saved_assessment(scan) if scan else None
    if not assessment or assessment["level"] not in risk.INCIDENT_LEVELS:
        raise HTTPException(404, "Incident not found.")


@admin_api.get("/incidents", response_model=schemas.IncidentPage)
def list_incidents(
    before: ScanCursor = None,
    db: Session = Depends(get_db),
):
    if USE_SUPABASE:
        levels = ",".join(risk.INCIDENT_LEVELS)
        filters = f"risk->>level=in.({levels})&order=id.desc&limit={HISTORY_PAGE_SIZE + 1}&select=id,filename,created_at,risk"
        if before is not None:
            filters += f"&id=lt.{before}"
        rows = supabase_backend.request("/rest/v1/dlp_scans?" + filters, storage=True)
        page = rows[:HISTORY_PAGE_SIZE]
        ids = ",".join(str(row["id"]) for row in page)
        reviews = supabase_backend.request(
            "/rest/v1/dlp_incident_reviews?scan_id=in.(" + ids + ")&select=scan_id,status,note",
            storage=True,
        ) if ids else []
        by_scan = {review["scan_id"]: review for review in reviews}
        items = [
            {**row, "review": by_scan.get(row["id"])}
            for row in page
        ]
        return {"items": items, "next_before": items[-1]["id"] if len(rows) > HISTORY_PAGE_SIZE else None}
    query = (
        db.query(models.ScanResult, models.FileRecord, models.IncidentReview)
        .join(models.FileRecord, models.ScanResult.file_id == models.FileRecord.id)
        .outerjoin(models.IncidentReview, models.IncidentReview.scan_id == models.ScanResult.id)
    )
    if before is not None:
        query = query.filter(models.ScanResult.id < before)
    items = []
    for scan, record, review in query.order_by(models.ScanResult.id.desc()).yield_per(100):
        assessment = saved_assessment(scan)
        if assessment["level"] not in risk.INCIDENT_LEVELS:
            continue
        items.append({
            "id": scan.id, "filename": record.filename, "risk": assessment,
            "created_at": record.created_at.replace(tzinfo=timezone.utc) if record.created_at.tzinfo is None else record.created_at,
            "review": {"status": review.status, "note": review.note} if review else None,
        })
        if len(items) > HISTORY_PAGE_SIZE:
            break
    return {
        "items": items[:HISTORY_PAGE_SIZE],
        "next_before": items[HISTORY_PAGE_SIZE - 1]["id"] if len(items) > HISTORY_PAGE_SIZE else None,
    }


@admin_api.post("/incidents/{scan_id}/review", response_model=schemas.ReviewUpdate)
def save_incident_review(
    scan_id: ScanId, review: schemas.ReviewUpdate,
    admin=Depends(require_admin), db: Session = Depends(get_db),
):
    incident_scan(scan_id, db)
    values = review.model_dump()
    if USE_SUPABASE:
        supabase_backend.request(
            "/rest/v1/dlp_incident_reviews", storage=True, upsert=True,
            data={"scan_id": scan_id, "reviewer_id": admin["id"], **values},
        )
    else:
        values["reviewer_id"] = admin.id
        statement = sqlite_insert(models.IncidentReview).values(scan_id=scan_id, **values)
        db.execute(statement.on_conflict_do_update(index_elements=["scan_id"], set_=values))
        db.commit()
    return review


private_api.include_router(admin_api)
app.include_router(private_api)
app.mount("/frontend", StaticFiles(directory=Path(__file__).resolve().parent.parent / "frontend", html=True), name="frontend")
