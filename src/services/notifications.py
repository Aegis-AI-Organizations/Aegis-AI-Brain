"""Helpers that create in-app notifications (bell popover)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Iterable
from uuid import UUID

from models.notification import Notification

NOTIFICATION_TYPES = frozenset(
    {
        "invitation_received",
        "invitation_accepted",
        "invitation_declined",
        "role_changed",
        "removed_from_workspace",
        "scan_completed",
        "scan_failed",
        "critical_vulnerability",
        "report_ready",
        "agent_connected",
        "agent_disconnected",
        "low_balance",
    }
)
# Shown regardless of the caller's active workspace.
USER_LEVEL_TYPES = frozenset(
    {"invitation_received", "role_changed", "removed_from_workspace"}
)
# Still visible after the caller left the workspace.
MEMBERSHIP_EXEMPT_TYPES = frozenset({"invitation_received", "removed_from_workspace"})
LOW_BALANCE_THRESHOLD = 50


def notify_users(
    db,
    user_ids: Iterable[UUID],
    type: str,
    payload: dict,
    workspace_id: UUID | None = None,
) -> None:
    """Add one notification per distinct user to the session; the caller commits."""
    for user_id in dict.fromkeys(user_ids):
        db.add(
            Notification(
                user_id=user_id,
                workspace_id=workspace_id,
                type=type,
                payload=payload,
            )
        )


def notify_workspace_members(
    cur,
    workspace_id: UUID,
    type: str,
    payload: dict,
    roles: set[str] | None = None,
    exclude_user_id: UUID | None = None,
) -> int:
    """Raw-SQL fan-out (psycopg cursor) to workspace members; returns the row count.

    ``roles=None`` targets every member. The caller commits.
    """
    role_list = sorted(roles) if roles is not None else None
    exclude = str(exclude_user_id) if exclude_user_id is not None else None
    cur.execute(
        """
        INSERT INTO notifications (id, user_id, workspace_id, type, payload)
        SELECT gen_random_uuid(), m.user_id, m.workspace_id, %s, %s::jsonb
        FROM workspace_memberships m
        WHERE m.workspace_id = %s
          AND (%s::text[] IS NULL OR m.role::text = ANY(%s::text[]))
          AND (%s::uuid IS NULL OR m.user_id <> %s::uuid)
        """,
        (
            type,
            json.dumps(payload),
            str(workspace_id),
            role_list,
            role_list,
            exclude,
            exclude,
        ),
    )
    return cur.rowcount


def invitation_state(invitation, now: datetime | None = None) -> str:
    """pending | accepted | declined | expired for a workspace invitation row."""
    now = now or datetime.now(timezone.utc)
    if invitation.consumed_at is not None:
        return "accepted"
    if invitation.declined_at is not None:
        return "declined"
    expiry = invitation.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return "expired" if expiry <= now else "pending"


def invitation_received_payload(invitation, workspace_name: str, inviter_email: str):
    return {
        "invitation_id": str(invitation.id),
        "workspace_name": workspace_name,
        "role": invitation.role.value,
        "invited_by_email": inviter_email,
    }
