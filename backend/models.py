
from sqlalchemy import Column, Integer, String
from database import Base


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
