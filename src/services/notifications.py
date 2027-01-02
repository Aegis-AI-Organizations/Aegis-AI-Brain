"""Helpers that create in-app notifications (bell popover)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Iterable
from uuid import UUID

from sqlalchemy import select, text

from config.config import LOW_BALANCE_THRESHOLD
from models.notification import Notification
from models.user import UserRole
from models.workspace_membership import WorkspaceMembership

logger = logging.getLogger(__name__)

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
        "security_recovery_requested",
        "ticket_created",
        "ticket_message_received",
    }
)
# Shown regardless of the caller's active workspace.
USER_LEVEL_TYPES = frozenset(
    {
        "invitation_received",
        "role_changed",
        "removed_from_workspace",
        "security_recovery_requested",
        "ticket_created",
        "ticket_message_received",
    }
)
# Still visible after the caller left the workspace.
MEMBERSHIP_EXEMPT_TYPES = frozenset({"invitation_received", "removed_from_workspace"})


def workspace_owner_ids(db, workspace_id: UUID) -> list[UUID]:
    """User ids of the workspace's owners."""
    return list(
        db.execute(
            select(WorkspaceMembership.user_id).where(
                WorkspaceMembership.workspace_id == workspace_id,
                WorkspaceMembership.role == UserRole.owner,
            )
        )
        .scalars()
        .all()
    )


def notify_low_balance(db, workspace_id: UUID, old_balance: int, new_balance: int):
    """Notify owners when a debit moves the balance under the threshold.

    Fires only on the crossing (old >= threshold > new). Never raises: runs in a
    savepoint so a failure cannot affect the billing transaction. Caller commits.
    """
    if not (old_balance >= LOW_BALANCE_THRESHOLD > new_balance):
        return
    try:
        with db.begin_nested():
            notify_users(
                db,
                workspace_owner_ids(db, workspace_id),
                "low_balance",
                {"balance": new_balance},
                workspace_id=workspace_id,
            )
    except Exception:
        logger.exception("Failed to create low_balance notification")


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


AGENT_EVENT_DEBOUNCE = timedelta(minutes=10)


def notify_agent_event(db, agent, type: str) -> None:
    """Notify workspace owners that an agent connected/disconnected.

    Debounced per recipient and agent over 10 minutes. Never raises: runs in a
    savepoint so a failure cannot poison the caller's session. Caller commits.
    """
    try:
        if getattr(agent, "workspace_id", None) is None:
            return
        agent_id = str(agent.id)
        payload = {"agent_id": agent_id, "agent_name": agent.name or ""}
        with db.begin_nested():
            owner_ids = workspace_owner_ids(db, agent.workspace_id)
            if not owner_ids:
                return
            if db.get_bind().dialect.name == "postgresql":
                # Serialize concurrent events of one agent so the debounce
                # check below cannot race (released at transaction end).
                db.execute(
                    text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                    {"k": agent_id},
                )
            cutoff = datetime.now(timezone.utc) - AGENT_EVENT_DEBOUNCE
            recent = db.execute(
                select(Notification.user_id, Notification.payload).where(
                    Notification.type == type,
                    Notification.workspace_id == agent.workspace_id,
                    Notification.user_id.in_(owner_ids),
                    Notification.created_at >= cutoff,
                )
            ).all()
            debounced = {
                user_id
                for user_id, data in recent
                if (data or {}).get("agent_id") == agent_id
            }
            notify_users(
                db,
                [u for u in owner_ids if u not in debounced],
                type,
                payload,
                workspace_id=agent.workspace_id,
            )
    except Exception:
        logger.exception("Failed to create %s notification", type)


def notify_workspace_members(
    cur,
    workspace_id: UUID,
    type: str,
    payload: dict,
    roles: set[str] | None = None,
    exclude_user_id: UUID | None = None,
    dedupe_by_scan: bool = False,
) -> int:
    """Raw-SQL fan-out (psycopg cursor) to workspace members; returns the row count.

    ``roles=None`` targets every member. With ``dedupe_by_scan`` a member who
    already has a notification of this type for ``payload["scan_id"]`` is
    skipped (idempotent on Temporal retries). The caller commits.
    """
    role_list = sorted(roles) if roles is not None else None
    exclude = str(exclude_user_id) if exclude_user_id is not None else None
    scan_id = payload.get("scan_id") if dedupe_by_scan else None
    cur.execute(
        """
        INSERT INTO notifications (id, user_id, workspace_id, type, payload)
        SELECT gen_random_uuid(), m.user_id, m.workspace_id, %s, %s::jsonb
        FROM workspace_memberships m
        WHERE m.workspace_id = %s
          AND (%s::text[] IS NULL OR m.role::text = ANY(%s::text[]))
          AND (%s::uuid IS NULL OR m.user_id <> %s::uuid)
          AND (%s::text IS NULL OR NOT EXISTS (
                SELECT 1 FROM notifications n
                WHERE n.workspace_id = m.workspace_id
                  AND n.user_id = m.user_id
                  AND n.type = %s
                  AND n.payload->>'scan_id' = %s::text))
        """,
        (
            type,
            json.dumps(payload),
            str(workspace_id),
            role_list,
            role_list,
            exclude,
            exclude,
            scan_id,
            type,
            scan_id,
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
