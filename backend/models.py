
from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, func
from .database import Base


# User database table
class User(Base):

    __tablename__ = "users"

    # Unique user ID
    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    # Username
    username = Column(
        String(100),
        unique=True,
        index=True,
        nullable=False
    )

    # Email address
    email = Column(
        String(150),
        unique=True,
        index=True,
        nullable=False
    )

    # Hashed password
    password = Column(
        String(255),
        nullable=False
    )

    # User role
    role = Column(
        String(50),
        default="employee",
        nullable=False
    )

class FileRecord(Base):
    __tablename__ = "file_records"

    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    filename = Column(String(200), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=func.current_timestamp())


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, ForeignKey("file_records.id"), nullable=False, unique=True)
    findings = Column(JSON, nullable=False)
    assessment = Column(JSON(none_as_null=True), nullable=True)


class IncidentReview(Base):
    __tablename__ = "incident_reviews"

    scan_id = Column(Integer, ForeignKey("scan_results.id"), primary_key=True)
    reviewer_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    status = Column(String(20), nullable=False)
    note = Column(String(500), nullable=False)
