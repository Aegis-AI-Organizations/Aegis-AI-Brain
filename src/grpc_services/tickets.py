import asyncio
import logging
import uuid
from datetime import datetime, timezone

import grpc

from config.config import FRONTEND_BASE_URL
from config.db import get_session_factory
from grpc_services.agent import INTERNAL_ROLES
from grpc_services.utils import to_pb_timestamp, with_identity
from models.support_ticket import (
    SupportTicket,
    SupportTicketAttachment,
    SupportTicketMessage,
    SupportTicketStatus,
)
from models.user import User, UserRole
from models.workspace_membership import WorkspaceMembership
from services.email_service import EmailService
from services.notifications import notify_users
from utils.email_utils import send_ticket_notification_email
import aegis.v2.ticket_pb2 as ticket_pb2
import aegis.v2.ticket_pb2_grpc as ticket_pb2_grpc

logger = logging.getLogger("aegis_brain_tickets")

# Accepted attachment types per the support-tickets design spec (§9): validated
# client-side and again here, before any StatObject/object_exists call.
_ALLOWED_ATTACHMENT_CONTENT_TYPES = {
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/heic",
}

_STATUS_TO_PB = {
    SupportTicketStatus.open: ticket_pb2.TICKET_STATUS_OPEN,
    SupportTicketStatus.in_progress: ticket_pb2.TICKET_STATUS_IN_PROGRESS,
    SupportTicketStatus.resolved: ticket_pb2.TICKET_STATUS_RESOLVED,
    SupportTicketStatus.closed: ticket_pb2.TICKET_STATUS_CLOSED,
}
_PB_TO_STATUS = {pb: status for status, pb in _STATUS_TO_PB.items()}


class TicketService(ticket_pb2_grpc.TicketServiceServicer):
    def __init__(self, email_service: EmailService | None = None, minio_client=None):
        self._session_factory = None
        self.email_service = email_service
        self.minio_client = minio_client

    @property
    def session_factory(self):
        if self._session_factory is None:
            self._session_factory = get_session_factory()
        return self._session_factory

    def _resolve_ticket_list_scope(self, request_workspace_id: str, identity):
        role = (identity.get("role") or "").lower()
        identity_workspace_id = str(identity.get("workspace_id") or "")

        if role in INTERNAL_ROLES:
            return request_workspace_id or None, None, None

        if not identity_workspace_id:
            return None, grpc.StatusCode.PERMISSION_DENIED, "Missing company scope"

        if request_workspace_id and request_workspace_id != identity_workspace_id:
            return (
                None,
                grpc.StatusCode.PERMISSION_DENIED,
                "Cannot access another company tickets",
            )

        return identity_workspace_id, None, None

    def _authorize_ticket_access(self, ticket: SupportTicket, identity):
        role = (identity.get("role") or "").lower()
        if role in INTERNAL_ROLES:
            return None

        identity_workspace_id = str(identity.get("workspace_id") or "")
        if identity_workspace_id != str(ticket.workspace_id):
            return grpc.StatusCode.PERMISSION_DENIED

        return None

    def _ticket_to_proto(self, ticket: SupportTicket) -> ticket_pb2.Ticket:
        record = ticket_pb2.Ticket(
            id=str(ticket.id),
            workspace_id=str(ticket.workspace_id),
            subject=ticket.subject or "",
            status=_STATUS_TO_PB.get(
                ticket.status, ticket_pb2.TICKET_STATUS_UNSPECIFIED
            ),
        )
        created_at = to_pb_timestamp(ticket.created_at)
        updated_at = to_pb_timestamp(ticket.updated_at)
        if created_at is not None:
            record.created_at.CopyFrom(created_at)
        if updated_at is not None:
            record.updated_at.CopyFrom(updated_at)
        return record

    def _attachment_to_proto(
        self, attachment: SupportTicketAttachment
    ) -> ticket_pb2.TicketAttachment:
        return ticket_pb2.TicketAttachment(
            id=str(attachment.id),
            object_name=attachment.object_name or "",
            content_type=attachment.content_type or "",
            size_bytes=attachment.size_bytes or 0,
        )

    def _message_to_proto(
        self,
        message: SupportTicketMessage,
        attachments: list[SupportTicketAttachment],
        author_email: str,
    ) -> ticket_pb2.TicketMessage:
        record = ticket_pb2.TicketMessage(
            id=str(message.id),
            author_id=str(message.author_id),
            author_email=author_email or "",
            body=message.body or "",
            attachments=[
                self._attachment_to_proto(attachment) for attachment in attachments
            ],
        )
        created_at = to_pb_timestamp(message.created_at)
        if created_at is not None:
            record.created_at.CopyFrom(created_at)
        return record

    @with_identity(verified_only=True)
    async def ListTickets(self, request, context, identity):
        workspace_id, code, message = self._resolve_ticket_list_scope(
            request.workspace_id, identity
        )
        if code is not None:
            await context.abort(code, message)
            return

        def _list_tickets():
            with self.session_factory() as db:
                query = db.query(SupportTicket)
                if workspace_id is not None:
                    query = query.filter(SupportTicket.workspace_id == workspace_id)
                if request.status_filter != ticket_pb2.TICKET_STATUS_UNSPECIFIED:
                    query = query.filter(
                        SupportTicket.status == _PB_TO_STATUS[request.status_filter]
                    )
                return query.order_by(SupportTicket.updated_at.desc()).all()

        try:
            tickets = await asyncio.to_thread(_list_tickets)
        except Exception as e:
            logger.error(f"Failed to list tickets for workspace {workspace_id}: {e}")
            await context.abort(
                grpc.StatusCode.INTERNAL, "Database error listing tickets"
            )
            return

        return ticket_pb2.ListTicketsResponse(
            tickets=[self._ticket_to_proto(ticket) for ticket in tickets]
        )

    @with_identity(verified_only=True)
    async def GetTicket(self, request, context, identity):
        def _fetch():
            with self.session_factory() as db:
                ticket = (
                    db.query(SupportTicket)
                    .filter(SupportTicket.id == request.ticket_id)
                    .first()
                )
                if ticket is None:
                    return None, []

                messages = (
                    db.query(SupportTicketMessage)
                    .filter(SupportTicketMessage.ticket_id == ticket.id)
                    .order_by(SupportTicketMessage.created_at.asc())
                    .all()
                )

                message_ids = [message.id for message in messages]
                attachments_by_message = {}
                if message_ids:
                    for attachment in (
                        db.query(SupportTicketAttachment)
                        .filter(SupportTicketAttachment.message_id.in_(message_ids))
                        .all()
                    ):
                        attachments_by_message.setdefault(
                            attachment.message_id, []
                        ).append(attachment)

                author_ids = {message.author_id for message in messages}
                authors_by_id = {}
                if author_ids:
                    authors_by_id = {
                        user.id: user.email
                        for user in db.query(User).filter(User.id.in_(author_ids)).all()
                    }

                enriched_messages = [
                    (
                        message,
                        attachments_by_message.get(message.id, []),
                        authors_by_id.get(message.author_id, ""),
                    )
                    for message in messages
                ]
                return ticket, enriched_messages

        try:
            ticket, enriched_messages = await asyncio.to_thread(_fetch)
        except Exception as e:
            logger.error(f"Failed to fetch ticket {request.ticket_id}: {e}")
            await context.abort(
                grpc.StatusCode.INTERNAL, "Database error fetching ticket"
            )
            return

        if ticket is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "Ticket not found")
            return

        code = self._authorize_ticket_access(ticket, identity)
        if code is not None:
            await context.abort(code, "Cannot access another company's ticket")
            return

        return ticket_pb2.GetTicketResponse(
            ticket=self._ticket_to_proto(ticket),
            messages=[
                self._message_to_proto(message, attachments, author_email)
                for message, attachments, author_email in enriched_messages
            ],
        )

    @with_identity(verified_only=True)
    async def CreateTicket(self, request, context, identity):
        role = (identity.get("role") or "").lower()
        if role in INTERNAL_ROLES:
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Staff cannot create support tickets",
            )
            return

        body = request.body or ""
        if not body.strip() and not request.attachments:
            await context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "A ticket needs a message body or at least one attachment",
            )
            return

        def _create():
            with self.session_factory() as db:
                for attachment in request.attachments:
                    if attachment.content_type not in _ALLOWED_ATTACHMENT_CONTENT_TYPES:
                        return {
                            "outcome": "invalid",
                            "message": (
                                f"Unsupported attachment type: "
                                f"{attachment.content_type}"
                            ),
                        }

                for attachment in request.attachments:
                    exists = self.minio_client.object_exists(attachment.object_name)
                    if not exists:
                        return {
                            "outcome": "invalid",
                            "message": f"Attachment not found: {attachment.object_name}",
                        }

                ticket = SupportTicket(
                    workspace_id=uuid.UUID(identity["workspace_id"]),
                    created_by=uuid.UUID(identity["user_id"]),
                    subject=request.subject or "",
                    status=SupportTicketStatus.open,
                )
                db.add(ticket)
                db.flush()

                message = SupportTicketMessage(
                    ticket_id=ticket.id,
                    author_id=uuid.UUID(identity["user_id"]),
                    body=body,
                )
                db.add(message)
                db.flush()

                for attachment in request.attachments:
                    db.add(
                        SupportTicketAttachment(
                            message_id=message.id,
                            object_name=attachment.object_name,
                            content_type=attachment.content_type,
                            size_bytes=attachment.size_bytes,
                        )
                    )
                db.commit()

                # The ticket itself is already durably committed above; a
                # failure past this point must not make the RPC report
                # creation failure (the caller would retry and duplicate the
                # ticket). Notification is best-effort, like the email step.
                staff = []
                try:
                    staff_users = (
                        db.query(User)
                        .filter(User.role.in_([UserRole(r) for r in INTERNAL_ROLES]))
                        .all()
                    )
                    notify_users(
                        db,
                        [user.id for user in staff_users],
                        "ticket_created",
                        {"ticket_id": str(ticket.id), "subject": ticket.subject},
                        workspace_id=None,
                    )
                    db.commit()
                    staff = [(user.id, user.email) for user in staff_users]
                except Exception:
                    logger.exception(
                        "Failed to notify staff of new ticket %s", ticket.id
                    )
                    db.rollback()

                return {"outcome": "ok", "ticket": ticket, "staff": staff}

        try:
            result = await asyncio.to_thread(_create)
        except Exception as e:
            logger.error(f"Failed to create ticket: {e}")
            await context.abort(
                grpc.StatusCode.INTERNAL, "Database error creating ticket"
            )
            return

        if result["outcome"] == "invalid":
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, result["message"])
            return

        ticket = result["ticket"]
        staff = result["staff"]

        url = f"{FRONTEND_BASE_URL.rstrip('/')}/support/{ticket.id}"
        for _user_id, email in staff:
            try:
                await asyncio.to_thread(
                    send_ticket_notification_email,
                    to=email,
                    ticket_subject=ticket.subject,
                    message_preview=body,
                    url=url,
                    email_service=self.email_service,
                )
            except Exception:
                logger.exception(
                    "Failed to send ticket notification email to %s", email
                )

        return ticket_pb2.CreateTicketResponse(ticket=self._ticket_to_proto(ticket))

    @with_identity(verified_only=True)
    async def AddTicketMessage(self, request, context, identity):
        role = (identity.get("role") or "").lower()
        is_tenant = role not in INTERNAL_ROLES
        body = request.body or ""

        def _add_message():
            with self.session_factory() as db:
                ticket = (
                    db.query(SupportTicket)
                    .filter(SupportTicket.id == request.ticket_id)
                    .first()
                )
                if ticket is None:
                    return {"outcome": "not_found"}

                auth_code = self._authorize_ticket_access(ticket, identity)
                if auth_code is not None:
                    return {"outcome": "denied", "code": auth_code}

                if not body.strip() and not request.attachments:
                    return {
                        "outcome": "invalid",
                        "message": (
                            "A message needs a body or at least one attachment"
                        ),
                    }

                for attachment in request.attachments:
                    if attachment.content_type not in _ALLOWED_ATTACHMENT_CONTENT_TYPES:
                        return {
                            "outcome": "invalid",
                            "message": (
                                f"Unsupported attachment type: "
                                f"{attachment.content_type}"
                            ),
                        }

                for attachment in request.attachments:
                    exists = self.minio_client.object_exists(attachment.object_name)
                    if not exists:
                        return {
                            "outcome": "invalid",
                            "message": f"Attachment not found: {attachment.object_name}",
                        }

                if is_tenant and ticket.status in (
                    SupportTicketStatus.resolved,
                    SupportTicketStatus.closed,
                ):
                    ticket.status = SupportTicketStatus.open

                # Any new message is activity on the ticket: updated_at must
                # move forward regardless of whether status also changed, so
                # ListTickets' updated_at-desc ordering reflects it.
                ticket.updated_at = datetime.now(timezone.utc)

                message = SupportTicketMessage(
                    ticket_id=ticket.id,
                    author_id=uuid.UUID(identity["user_id"]),
                    body=body,
                )
                db.add(message)
                db.flush()

                attachments = []
                for attachment in request.attachments:
                    att = SupportTicketAttachment(
                        message_id=message.id,
                        object_name=attachment.object_name,
                        content_type=attachment.content_type,
                        size_bytes=attachment.size_bytes,
                    )
                    db.add(att)
                    attachments.append(att)
                db.commit()

                # The message itself is already durably committed above; a
                # failure past this point must not make the RPC report the
                # reply as failed (the caller would retry and duplicate it).
                # Notification is best-effort, like the email step.
                recipients = []
                try:
                    if is_tenant:
                        recipient_users = (
                            db.query(User)
                            .filter(
                                User.role.in_([UserRole(r) for r in INTERNAL_ROLES])
                            )
                            .all()
                        )
                    else:
                        recipient_users = (
                            db.query(User)
                            .join(
                                WorkspaceMembership,
                                WorkspaceMembership.user_id == User.id,
                            )
                            .filter(
                                WorkspaceMembership.workspace_id == ticket.workspace_id,
                                User.id != uuid.UUID(identity["user_id"]),
                            )
                            .all()
                        )
                    notify_users(
                        db,
                        [user.id for user in recipient_users],
                        "ticket_message_received",
                        {"ticket_id": str(ticket.id), "subject": ticket.subject},
                        workspace_id=None if is_tenant else ticket.workspace_id,
                    )
                    db.commit()
                    recipients = [(user.id, user.email) for user in recipient_users]
                except Exception:
                    logger.exception(
                        "Failed to notify recipients of new message on ticket %s",
                        ticket.id,
                    )
                    db.rollback()

                return {
                    "outcome": "ok",
                    "ticket": ticket,
                    "message": message,
                    "attachments": attachments,
                    "recipients": recipients,
                }

        try:
            result = await asyncio.to_thread(_add_message)
        except Exception as e:
            logger.error(f"Failed to add ticket message: {e}")
            await context.abort(
                grpc.StatusCode.INTERNAL, "Database error adding ticket message"
            )
            return

        outcome = result["outcome"]
        if outcome == "not_found":
            await context.abort(grpc.StatusCode.NOT_FOUND, "Ticket not found")
            return
        if outcome == "denied":
            await context.abort(
                result["code"], "Cannot access another company's ticket"
            )
            return
        if outcome == "invalid":
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, result["message"])
            return

        ticket = result["ticket"]
        message = result["message"]
        attachments = result["attachments"]

        url = f"{FRONTEND_BASE_URL.rstrip('/')}/support/{ticket.id}"
        for _user_id, email in result["recipients"]:
            try:
                await asyncio.to_thread(
                    send_ticket_notification_email,
                    to=email,
                    ticket_subject=ticket.subject,
                    message_preview=message.body,
                    url=url,
                    email_service=self.email_service,
                )
            except Exception:
                logger.exception(
                    "Failed to send ticket notification email to %s", email
                )

        return ticket_pb2.AddTicketMessageResponse(
            message=self._message_to_proto(message, attachments, ""),
            ticket=self._ticket_to_proto(ticket),
        )

    @with_identity(verified_only=True)
    async def UpdateTicketStatus(self, request, context, identity):
        if request.status == ticket_pb2.TICKET_STATUS_UNSPECIFIED:
            await context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "A ticket status is required"
            )
            return

        def _update_status():
            with self.session_factory() as db:
                ticket = (
                    db.query(SupportTicket)
                    .filter(SupportTicket.id == request.ticket_id)
                    .first()
                )
                if ticket is None:
                    return {"outcome": "not_found"}

                auth_code = self._authorize_ticket_access(ticket, identity)
                if auth_code is not None:
                    return {"outcome": "denied", "code": auth_code}

                ticket.status = _PB_TO_STATUS[request.status]
                ticket.updated_at = datetime.now(timezone.utc)
                db.commit()

                return {"outcome": "ok", "ticket": ticket}

        try:
            result = await asyncio.to_thread(_update_status)
        except Exception as e:
            logger.error(f"Failed to update ticket status: {e}")
            await context.abort(
                grpc.StatusCode.INTERNAL, "Database error updating ticket status"
            )
            return

        outcome = result["outcome"]
        if outcome == "not_found":
            await context.abort(grpc.StatusCode.NOT_FOUND, "Ticket not found")
            return
        if outcome == "denied":
            await context.abort(
                result["code"], "Cannot access another company's ticket"
            )
            return

        return ticket_pb2.UpdateTicketStatusResponse(
            ticket=self._ticket_to_proto(result["ticket"])
        )
