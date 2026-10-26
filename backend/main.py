
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from database import engine, Base, SessionLocal
import models
import schemas
import auth


# Create database tables
Base.metadata.create_all(bind=engine)


# Create FastAPI application
app = FastAPI(
    title="AI-Based Data Leak Detection and Prevention System",
    description="Backend API for employee authentication and data protection",
    version="1.0.0"
)


# Allow frontend to connect during local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:5501",
        "http://localhost:5501",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Database connection
def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()


# Home API
@app.get("/")
def home():

    return {
        "message": "AI Data Leak Detection Backend is running"
    }


# Health check
@app.get("/health")
def health_check():

    return {
        "status": "healthy"
    }


# User registration
@app.post("/api/register")
def register_user(
    user: schemas.UserRegister,
    db: Session = Depends(get_db)
):

    # Check username
    existing_username = db.query(models.User).filter(
        models.User.username == user.username
    ).first()

    if existing_username:

        raise HTTPException(
            status_code=400,
            detail="Username already exists"
        )

    # Check email
    existing_email = db.query(models.User).filter(
        models.User.email == user.email
    ).first()

    if existing_email:

        raise HTTPException(
            status_code=400,
            detail="Email already registered"
        )

    # Hash password
    hashed_password = auth.hash_password(
        user.password
    )

    # Create user
    new_user = models.User(
        username=user.username,
        email=user.email,
        password=hashed_password,
        role="employee"
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {
        "message": "Registration successful",
        "username": new_user.username,
        "role": new_user.role
    }


# User login
@app.post("/api/login")
def login_user(
    user: schemas.UserLogin,
    db: Session = Depends(get_db)
):

    # Find user
    existing_user = db.query(models.User).filter(
        models.User.username == user.username
    ).first()

    # Verify login
    if not existing_user or not auth.verify_password(
        user.password,
        existing_user.password
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    # Create access token
    access_token = auth.create_access_token(
        {
            "sub": str(existing_user.id),
            "role": existing_user.role
        }
    )

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "username": existing_user.username,
        "role": existing_user.role
    }
