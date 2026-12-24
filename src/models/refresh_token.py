from __future__ import annotations
from datetime import datetime, timezone
from uuid import UUID, uuid4
from typing import Optional, TYPE_CHECKING

from sqlalchemy import ForeignKey, String, Boolean, DateTime, text
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base

if TYPE_CHECKING:
    from models.user import User
    from models.user_session import UserSession


class RefreshToken(Base):
    """RefreshToken model mapped to the 'refresh_tokens' table."""

    __tablename__ = "refresh_tokens"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked: Mapped[bool] = mapped_column(
        Boolean, server_default=text("false"), default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        default=lambda: datetime.now(timezone.utc),
    )

    session_id: Mapped[Optional[UUID]] = mapped_column(
        ForeignKey("user_sessions.id", ondelete="CASCADE"), nullable=True
    )
    replaced_by_id: Mapped[Optional[UUID]] = mapped_column(
        ForeignKey("refresh_tokens.id", ondelete="SET NULL"), nullable=True
    )
    replaced_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    user: Mapped[User] = relationship("User", back_populates="refresh_tokens")
    session: Mapped[Optional["UserSession"]] = relationship(
        "UserSession", foreign_keys=[session_id]
    )
    replaced_by: Mapped[Optional["RefreshToken"]] = relationship(
        "RefreshToken", remote_side="RefreshToken.id"
    )

    @hybrid_property
    def is_expired(self) -> bool:
        """Checks if the token is expired based on current UTC time.
        Normalizes naive datetimes (e.g. from SQLite) to UTC for safe comparison.
        """
        dt = self.expires_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) > dt

    def __repr__(self) -> str:
        return (
            f"<RefreshToken(user_id={self.user_id}, "
            f"revoked={self.revoked}, expired={self.is_expired})>"
        )
