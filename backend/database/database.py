
import os

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker


# --------------------------------------------------
# Database Configuration
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATABASE_PATH = os.path.join(BASE_DIR, "sentinal.db")

DATABASE_URL = f"sqlite:///{DATABASE_PATH}"


# --------------------------------------------------
# SQLAlchemy Engine
# --------------------------------------------------

engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False
    },
    echo=False
)


# --------------------------------------------------
# Database Session
# --------------------------------------------------

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)


# --------------------------------------------------
# Declarative Base
# --------------------------------------------------

Base = declarative_base()


# --------------------------------------------------
# FastAPI Database Dependency
# --------------------------------------------------

def get_db():
    """
    Provides a database session to FastAPI endpoints.

    The session is automatically closed after the
    request has been processed.
    """

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()
