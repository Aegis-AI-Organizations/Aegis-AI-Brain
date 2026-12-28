import asyncio
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone

import grpc
from sqlalchemy import and_, delete, func, or_, select, update

import aegis.v2.notification_pb2 as notification_pb2
import aegis.v2.notification_pb2_grpc as notification_pb2_grpc
from config.db import get_session_factory
from grpc_services.utils import to_pb_timestamp, with_identity
from models.notification import Notification
from models.workspace_invitation import WorkspaceInvitation
from models.workspace_membership import WorkspaceMembership
from services.notifications import (
    MEMBERSHIP_EXEMPT_TYPES,
    USER_LEVEL_TYPES,
    invitation_state,
)

logger = logging.getLogger(__name__)

RETENTION = timedelta(days=30)
DEFAULT_LIMIT = 30
MAX_LIMIT = 100
MAX_MARK_IDS = 200
PURGE_INTERVAL_SECONDS = 3600
_last_purge = 0.0  # monotonic time of the last purge in this process


def _purge_due() -> bool:
    """True at most once per PURGE_INTERVAL_SECONDS per process."""
    global _last_purge
    now = time.monotonic()
    if _last_purge and now - _last_purge < PURGE_INTERVAL_SECONDS:
        return False
    _last_purge = now
    return True


def _parse_cursor(value):
    """Parse ``<iso timestamp>`` or ``<iso timestamp>|<notification id>``."""
    ts, _, nid = value.partition("|")
    created = _aware(datetime.fromisoformat(ts.replace("Z", "+00:00"))).astimezone(
        timezone.utc
    )
    if not nid:
        return created, None
    parsed = _parse_uuid(nid)
    if parsed is None:
        raise ValueError("bad cursor id")
    return created, parsed


def _aware(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _visible(user_id, active_workspace_id):
    """SQL condition: what the caller may see in the bell right now."""
    member_of = select(WorkspaceMembership.workspace_id).where(
        WorkspaceMembership.user_id == user_id
    )
    scope = Notification.type.in_(USER_LEVEL_TYPES)
    if active_workspace_id is not None:
        scope = or_(scope, Notification.workspace_id == active_workspace_id)
    membership = or_(
        Notification.type.in_(MEMBERSHIP_EXEMPT_TYPES),
        Notification.workspace_id.is_(None),
        Notification.workspace_id.in_(member_of),
    )
    return and_(Notification.user_id == user_id, scope, membership)


def _parse_uuid(value):
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


class NotificationService(notification_pb2_grpc.NotificationServiceServicer):
    def __init__(self):
        self._session_factory = None

    @property
    def session_factory(self):
        if self._session_factory is None:
            self._session_factory = get_session_factory()
        return self._session_factory

    @staticmethod
    def _unread_count(db, condition):
        return (
            db.scalar(
                select(func.count())
                .select_from(Notification)
                .where(condition, Notification.read_at.is_(None))
            )
            or 0
        )

    @staticmethod
    def _action_states(db, rows):
        ids = {}
        for n in rows:
            if n.type == "invitation_received":
                ids[n.id] = _parse_uuid((n.payload or {}).get("invitation_id"))
        wanted = {i for i in ids.values() if i}
        invitations = {}
        if wanted:
            invitations = {
                inv.id: inv
                for inv in db.scalars(
                    select(WorkspaceInvitation).where(
                        WorkspaceInvitation.id.in_(wanted)
                    )
                )
            }
        now = datetime.now(timezone.utc)
        states = {}
        for nid, inv_id in ids.items():
            inv = invitations.get(inv_id)
            if inv is None:
                states[nid] = "expired"
            else:
                states[nid] = invitation_state(inv, now)
        return states

    def _list_sync(self, identity, request):
        user_id = uuid.UUID(identity["user_id"])
        active = _parse_uuid(identity.get("workspace_id"))
        limit = request.limit if request.limit > 0 else DEFAULT_LIMIT
        limit = min(limit, MAX_LIMIT)
        before = None
        if request.before:
            try:
                before = _parse_cursor(request.before)
            except ValueError:
                return None
        with self.session_factory() as db:
            cutoff = datetime.now(timezone.utc) - RETENTION
            if _purge_due():
                db.execute(delete(Notification).where(Notification.created_at < cutoff))
                db.commit()
            visible = _visible(user_id, active)
            query = select(Notification).where(
                visible, Notification.created_at >= cutoff
            )
            if before is not None:
                b_ts, b_id = before
                if b_id is None:
                    query = query.where(Notification.created_at < b_ts)
                else:
                    query = query.where(
                        or_(
                            Notification.created_at < b_ts,
                            and_(
                                Notification.created_at == b_ts,
                                Notification.id < b_id,
                            ),
                        )
                    )
            rows = list(
                db.scalars(
                    query.order_by(
                        Notification.created_at.desc(), Notification.id.desc()
                    ).limit(limit)
                )
            )
            states = self._action_states(db, rows)
            unread = self._unread_count(db, visible)
            items = [
                notification_pb2.Notification(
                    id=str(n.id),
                    type=n.type,
                    workspace_id=str(n.workspace_id) if n.workspace_id else "",
                    payload_json=json.dumps(n.payload or {}),
                    created_at=to_pb_timestamp(_aware(n.created_at)),
                    read=n.read_at is not None,
                    action_state=states.get(n.id, ""),
                )
                for n in rows
            ]
            return notification_pb2.ListNotificationsResponse(
                notifications=items, unread_count=unread
            )

    @with_identity(verified_only=True)
    async def ListNotifications(self, request, context, identity):
        result = await asyncio.to_thread(self._list_sync, identity, request)
        if result is None:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Invalid before cursor")
            return notification_pb2.ListNotificationsResponse()
        return result

    def _mark_sync(self, identity, request):
        user_id = uuid.UUID(identity["user_id"])
        active = _parse_uuid(identity.get("workspace_id"))
        with self.session_factory() as db:
            visible = _visible(user_id, active)
            stmt = update(Notification).where(visible, Notification.read_at.is_(None))
            if not request.all:
                ids = [i for i in map(_parse_uuid, request.ids) if i][:MAX_MARK_IDS]
                stmt = stmt.where(Notification.id.in_(ids)) if ids else None
            if stmt is not None:
                db.execute(
                    stmt.values(read_at=datetime.now(timezone.utc)).execution_options(
                        synchronize_session=False
                    )
                )
                db.commit()
            return notification_pb2.MarkNotificationsReadResponse(
                unread_count=self._unread_count(db, visible)
            )

    @with_identity(verified_only=True)
    async def MarkNotificationsRead(self, request, context, identity):
        return await asyncio.to_thread(self._mark_sync, identity, request)
