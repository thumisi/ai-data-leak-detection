"""Validation for the existing account API. Demo scans do not use this API."""
import re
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
    password: str = Field(min_length=8, max_length=72)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value):
        for pattern, label in [(r"[A-Z]", "uppercase letter"), (r"[a-z]", "lowercase letter"), (r"[0-9]", "number"), (r"[^A-Za-z0-9]", "special character")]:
            if not re.search(pattern, value):
                raise ValueError("Password must contain at least one " + label)
        return value


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: EmailStr
    role: str
