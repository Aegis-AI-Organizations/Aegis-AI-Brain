from __future__ import annotations
from datetime import datetime, timezone
from uuid import UUID, uuid4
from typing import Optional

from sqlalchemy import ForeignKey, String, DateTime, text
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


class SecurityRecoveryRequest(Base):
    """Delayed, cancellable request to remove a user's second factor by email."""

    __tablename__ = "security_recovery_requests"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    executable_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    cancelled_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        default=lambda: datetime.now(timezone.utc),
    )
    requested_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    @hybrid_property
    def is_cancelled(self) -> bool:
        return self.cancelled_at is not None

    @hybrid_property
    def is_completed(self) -> bool:
        return self.completed_at is not None

    @hybrid_property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) > _aware(self.expires_at)

    @hybrid_property
    def is_ready(self) -> bool:
        """Delay elapsed and still usable (not cancelled, completed or expired)."""
        if self.is_cancelled or self.is_completed or self.is_expired:
            return False
        return datetime.now(timezone.utc) >= _aware(self.executable_at)

    def __repr__(self) -> str:
        return f"<SecurityRecoveryRequest(user_id={self.user_id})>"
