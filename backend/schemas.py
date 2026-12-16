"""Request validation and response models for account and scan APIs."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UserLogin(BaseModel):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=72)

    @field_validator("password")
    @classmethod
    def bcrypt_byte_limit(cls, value):
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must not exceed 72 UTF-8 bytes")
        return value


class UserRegister(UserLogin):
    email: EmailStr = Field(max_length=150)
    password: str = Field(min_length=6, max_length=72)


class RegistrationResponse(BaseModel):
    message: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int | str
    username: str
    email: EmailStr
    role: str


class Finding(BaseModel):
    category: str
    count: int


class RiskReason(BaseModel):
    label: str
    count: int
    points: int


class RiskAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    level: str
    reasons: list[RiskReason]


ReviewStatus = Literal["confirmed", "false_alarm", "resolved"]


class ScanResponse(BaseModel):
    id: int
    file_id: int
    filename: str
    size_bytes: int
    findings: list[Finding]
    risk: RiskAssessment
    review_status: ReviewStatus | None = None


class ScanHistoryItem(BaseModel):
    id: int
    filename: str
    created_at: datetime
    score: int = Field(ge=0, le=100)
    level: str


class ScanHistory(BaseModel):
    items: list[ScanHistoryItem]
    next_before: int | None


class ActivityAlert(BaseModel):
    scan_count: int
    window_minutes: int


class ScanActivity(BaseModel):
    alert: ActivityAlert | None


class CloudLogin(BaseModel):
    email: EmailStr = Field(max_length=150)
    password: str = Field(min_length=1, max_length=72)


class CloudRegistration(CloudLogin):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=6, max_length=72)


class ReviewUpdate(BaseModel):
    status: ReviewStatus
    note: str = Field(default="", max_length=500)


class TransferPolicy(BaseModel):
    filename: str
    action: Literal["allow", "warn", "block"]
    risk: RiskAssessment


class IncidentItem(BaseModel):
    id: int
    filename: str
    created_at: datetime
    risk: RiskAssessment
    review: ReviewUpdate | None


class IncidentPage(BaseModel):
    items: list[IncidentItem]
    next_before: int | None
