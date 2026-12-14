"""Database models, SHA-256 security helper, initialization, and audit logging."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Optional

import sqlalchemy as sa
from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)


class Base(DeclarativeBase):
    """Base declarative class for SQLAlchemy ORM models."""


class Source(Base):
    """Industrial emission source (Sources table)."""

    __tablename__ = "Sources"

    ID_Source: Mapped[int] = mapped_column(sa.Integer, primary_key=True, autoincrement=True)
    Name: Mapped[str] = mapped_column(sa.Text, nullable=False)
    Address: Mapped[str] = mapped_column(sa.Text, nullable=False)

    emissions: Mapped[list["Emission"]] = relationship(
        "Emission",
        back_populates="source",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def to_dict(self) -> dict:
        return {
            "id": self.ID_Source,
            "name": self.Name,
            "address": self.Address,
        }


class Emission(Base):
    """Registered pollutant emission record (Emissions table)."""

    __tablename__ = "Emissions"

    ID_Emission: Mapped[int] = mapped_column(sa.Integer, primary_key=True, autoincrement=True)
    ID_Source: Mapped[int] = mapped_column(
        sa.Integer,
        sa.ForeignKey("Sources.ID_Source", ondelete="CASCADE"),
        nullable=False,
    )
    Count: Mapped[float] = mapped_column(sa.Float, nullable=False)
    Text: Mapped[str] = mapped_column(sa.Text, nullable=False)
    Date: Mapped[str] = mapped_column(sa.Text, nullable=False)

    source: Mapped[Optional["Source"]] = relationship("Source", back_populates="emissions")

    def formatted_date(self) -> str:
        """Return date formatted as DD.MM.YYYY for UI display."""
        raw = (self.Date or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(raw[:19], fmt).strftime("%d.%m.%Y")
            except ValueError:
                continue
        return raw

    def iso_date(self) -> str:
        """Return YYYY-MM-DD for HTML date inputs."""
        raw = (self.Date or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(raw[:19], fmt).strftime("%Y-%m-%d")
            except ValueError:
                continue
        return raw[:10]

    def to_dict(self) -> dict:
        return {
            "id": self.ID_Emission,
            "source_id": self.ID_Source,
            "source_name": self.source.Name if self.source else "",
            "count": self.Count,
            "substance": self.Text,
            "date": self.formatted_date(),
            "iso_date": self.iso_date(),
        }


class User(Base):
    """Application user account with RBAC role (Users table)."""

    __tablename__ = "Users"

    ID_User: Mapped[int] = mapped_column(sa.Integer, primary_key=True, autoincrement=True)
    Username: Mapped[str] = mapped_column(sa.Text, nullable=False, unique=True)
    PasswordHash: Mapped[str] = mapped_column(sa.Text, nullable=False)
    Role: Mapped[str] = mapped_column(sa.Text, nullable=False, default="User")

    def role_display(self) -> str:
        return "Администратор" if self.Role == "Admin" else "Оператор"

    def to_dict(self) -> dict:
        return {
            "id": self.ID_User,
            "username": self.Username,
            "role": self.Role,
            "role_display": self.role_display(),
        }


class AuditLog(Base):
    """Audit journal of user actions (AuditLogs table)."""

    __tablename__ = "AuditLogs"

    ID_Log: Mapped[int] = mapped_column(sa.Integer, primary_key=True, autoincrement=True)
    Timestamp: Mapped[str] = mapped_column(sa.Text, nullable=False)
    Username: Mapped[str] = mapped_column(sa.Text, nullable=False)
    Action: Mapped[str] = mapped_column(sa.Text, nullable=False)
    EntityName: Mapped[str] = mapped_column(sa.Text, nullable=False)
    Details: Mapped[str] = mapped_column(sa.Text, nullable=False)

    def formatted_timestamp(self) -> str:
        raw = (self.Timestamp or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(raw[:19], fmt).strftime("%d.%m.%Y %H:%M:%S")
            except ValueError:
                continue
        return raw

    def to_dict(self) -> dict:
        return {
            "id": self.ID_Log,
            "timestamp": self.formatted_timestamp(),
            "username": self.Username,
            "action": self.Action,
            "entity_name": self.EntityName,
            "details": self.Details,
        }


def compute_sha256(value: str) -> str:
    """Compute uppercase SHA-256 hex digest matching .NET Convert.ToHexString."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest().upper()


def create_db_engine(db_path: str) -> Engine:
    """Create SQLite engine with foreign key cascade enforcement."""
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def write_audit(
    db: Session,
    username: str,
    action: str,
    entity_name: str,
    details: str,
) -> None:
    """Record an operation in the AuditLogs table."""
    entry = AuditLog(
        Timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        Username=username,
        Action=action,
        EntityName=entity_name,
        Details=details,
    )
    db.add(entry)
    db.commit()


def ensure_database_ready(engine: Engine, session_factory: sessionmaker[Session]) -> None:
    """Create tables if missing and seed default users and demo records."""
    Base.metadata.create_all(engine)

    with session_factory() as db:
        has_users = db.scalar(select(User.ID_User).limit(1)) is not None
        if not has_users:
            db.add_all(
                [
                    User(
                        Username="admin",
                        PasswordHash=compute_sha256("admin"),
                        Role="Admin",
                    ),
                    User(
                        Username="user",
                        PasswordHash=compute_sha256("user"),
                        Role="User",
                    ),
                ]
            )
            db.commit()

        has_sources = db.scalar(select(Source.ID_Source).limit(1)) is not None
        if not has_sources:
            s1 = Source(Name="ТЭЦ-1", Address="ул. Промышленная, 14")
            s2 = Source(Name="Химкомбинат «Азот»", Address="Заводское шоссе, 5")
            db.add_all([s1, s2])
            db.flush()

            now = datetime.now()
            db.add_all(
                [
                    Emission(
                        ID_Source=s1.ID_Source,
                        Count=125.5,
                        Text="Диоксид серы",
                        Date=(now - timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                    Emission(
                        ID_Source=s1.ID_Source,
                        Count=42.0,
                        Text="Оксид углерода",
                        Date=(now - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                    Emission(
                        ID_Source=s2.ID_Source,
                        Count=310.8,
                        Text="Аммиак",
                        Date=(now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                ]
            )
            db.commit()
