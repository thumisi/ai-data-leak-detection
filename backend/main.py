"""Existing account backend, now connected to the frontend. Detection remains a demo."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .database import engine, Base, SessionLocal
from . import auth, models, schemas


@asynccontextmanager
async def lifespan(app):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="AI-Based Data Leak Detection and Prevention System", description="Local account API. Scan, risk, transfer, and review screens use fictional browser demo data.", version="1.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5500", "http://localhost:5500", "http://127.0.0.1:5501", "http://localhost:5501", "http://127.0.0.1:8765", "http://localhost:8765"], allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])
bearer = HTTPBearer(auto_error=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)):
    unauthorized = HTTPException(status_code=401, detail="Invalid or expired session. Sign in again.", headers={"WWW-Authenticate": "Bearer"})
    if not credentials:
        raise unauthorized
    try:
        payload = auth.decode_access_token(credentials.credentials)
    except ValueError:
        raise unauthorized
    user = db.get(models.User, int(payload["sub"]))
    if user is None or user.role not in ("employee", "admin"):
        raise unauthorized
    return user


@app.get("/")
def home():
    return {"message": "Local account backend is running", "frontend": "/frontend/login.html", "scope": "Detection, transfers, and reviews are browser demonstrations."}


@app.get("/app", include_in_schema=False)
def open_app():
    return RedirectResponse("/frontend/login.html")


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.post("/api/register", response_model=schemas.UserResponse, status_code=201)
def register_user(user: schemas.UserRegister, db: Session = Depends(get_db)):
    email = str(user.email).lower()
    if db.query(models.User).filter(models.User.username == user.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(models.User).filter(models.User.email == email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    account = models.User(username=user.username, email=email, password=auth.hash_password(user.password), role="employee")
    db.add(account)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Account already exists")
    db.refresh(account)
    return account


@app.post("/api/login")
def login_user(user: schemas.UserLogin, db: Session = Depends(get_db)):
    account = db.query(models.User).filter(models.User.username == user.username).first()
    if account is None or not auth.verify_password(user.password, account.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = auth.create_access_token({"sub": str(account.id), "role": account.role})
    return {"message": "Login successful", "access_token": token, "token_type": "bearer", "username": account.username, "role": account.role}


@app.get("/api/me", response_model=schemas.UserResponse)
def current_user(user: models.User = Depends(get_current_user)):
    # Identity and role come from the database, never from frontend-controlled fields.
    return user


app.mount("/frontend", StaticFiles(directory=Path(__file__).resolve().parent.parent / "frontend", html=True), name="frontend")
