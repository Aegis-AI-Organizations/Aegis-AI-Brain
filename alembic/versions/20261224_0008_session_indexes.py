"""Index the session foreign keys hit by ListSessions and bulk revocation.

Revision ID: 20261224_0008
Revises: 20261224_0007
"""

from alembic import op


revision = "20261224_0008"
down_revision = "20261224_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
    op.create_index("ix_refresh_tokens_session_id", "refresh_tokens", ["session_id"])


def downgrade() -> None:
    op.drop_index("ix_refresh_tokens_session_id", table_name="refresh_tokens")
    op.drop_index("ix_user_sessions_user_id", table_name="user_sessions")
