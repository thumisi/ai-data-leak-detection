"""SQLite defaults to the backend directory, independent of the launch folder."""
import os
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

_default_file = Path(__file__).with_name("data_leak.db").resolve().as_posix()
DATABASE_URL = os.getenv("DLP_DATABASE_URL", "sqlite:///" + _default_file)
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
