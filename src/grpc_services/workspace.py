import logging
import asyncio
import enum
import grpc
from datetime import datetime, timedelta, timezone

import aegis.v2.company_pb2 as company_pb2
import aegis.v2.company_pb2_grpc as company_pb2_grpc
from config.db import get_session_factory
from models.workspace import Workspace
from models.onboarding_invitation import OnboardingInvitation
from models.user import User, UserRole, UserActivationStatus
from models.workspace_membership import WorkspaceMembership
from models.workspace_invitation import WorkspaceInvitation
from sqlalchemy import String
from sqlalchemy.orm import joinedload
from grpc_services.utils import with_identity
from .broadcaster import broadcaster
from utils.auth_utils import hash_password
from utils.email_utils import (
    send_onboarding_invitation_email,
    send_user_invitation_email,
    send_workspace_invitation_email,
)
from services.security_management import security_managed_ids
from services.email_service import EmailService, create_email_service
from utils.token_utils import (
    AGENT_TOKEN_TTL_MINUTES,
    generate_agent_token,
    generate_opaque_token,
    hash_token,
)
from models.audit_log import AuditLog
from services.notifications import (
    invitation_received_payload,
    invitation_state,
    notify_users,
)
from grpc_services.utils import to_pb_timestamp
import uuid
import json
from urllib.parse import urlencode
from config.config import FRONTEND_BASE_URL

logger = logging.getLogger(__name__)
ONBOARDING_INVITATION_TTL_HOURS = 72

ORG_SIZE_BY_STORAGE = {
    "ORGANIZATION_SIZE_1": company_pb2.ORGANIZATION_SIZE_1,
    "ORGANIZATION_SIZE_2_10": company_pb2.ORGANIZATION_SIZE_2_10,
    "ORGANIZATION_SIZE_11_50": company_pb2.ORGANIZATION_SIZE_11_50,
    "ORGANIZATION_SIZE_51_200": company_pb2.ORGANIZATION_SIZE_51_200,
    "ORGANIZATION_SIZE_201_500": company_pb2.ORGANIZATION_SIZE_201_500,
    "ORGANIZATION_SIZE_501_1000": company_pb2.ORGANIZATION_SIZE_501_1000,
    "ORGANIZATION_SIZE_1001_5000": company_pb2.ORGANIZATION_SIZE_1001_5000,
    "ORGANIZATION_SIZE_5001_10000": company_pb2.ORGANIZATION_SIZE_5001_10000,
    "ORGANIZATION_SIZE_10001_PLUS": company_pb2.ORGANIZATION_SIZE_10001_PLUS,
}

ORG_TYPE_BY_STORAGE = {
    "ORGANIZATION_TYPE_IT_SERVICES_AND_CONSULTING": company_pb2.ORGANIZATION_TYPE_IT_SERVICES_AND_CONSULTING,
    "ORGANIZATION_TYPE_SOFTWARE_DEVELOPMENT": company_pb2.ORGANIZATION_TYPE_SOFTWARE_DEVELOPMENT,
    "ORGANIZATION_TYPE_FINANCIAL_SERVICES": company_pb2.ORGANIZATION_TYPE_FINANCIAL_SERVICES,
    "ORGANIZATION_TYPE_HOSPITALS_AND_HEALTH_CARE": company_pb2.ORGANIZATION_TYPE_HOSPITALS_AND_HEALTH_CARE,
    "ORGANIZATION_TYPE_RETAIL": company_pb2.ORGANIZATION_TYPE_RETAIL,
    "ORGANIZATION_TYPE_GOVERNMENT_ADMINISTRATION": company_pb2.ORGANIZATION_TYPE_GOVERNMENT_ADMINISTRATION,
    "ORGANIZATION_TYPE_MANUFACTURING": company_pb2.ORGANIZATION_TYPE_MANUFACTURING,
    "ORGANIZATION_TYPE_OTHER": company_pb2.ORGANIZATION_TYPE_OTHER,
}

ORG_SIZE_STORAGE_BY_VALUE = {value: key for key, value in ORG_SIZE_BY_STORAGE.items()}
ORG_TYPE_STORAGE_BY_VALUE = {value: key for key, value in ORG_TYPE_BY_STORAGE.items()}


class CompanyCreateError(enum.Enum):
    SUCCESS = 0
    OWNER_NOT_FOUND = 1
    NAME_EXISTS = 2
    DB_ERROR = 3


class WorkspaceService(company_pb2_grpc.WorkspaceServiceServicer):
    """WorkspaceService handles company creation and administrative listing."""

    def __init__(self, email_service: EmailService | None = None):
        self._session_factory = None
        self.email_service = email_service or create_email_service()

    @property
    def session_factory(self):
        if self._session_factory is None:
            self._session_factory = get_session_factory()
        return self._session_factory

    @staticmethod
    def _workspace_summary(membership, active_id):
        company = membership.workspace
        return company_pb2.WorkspaceSummary(
            id=str(company.id),
            name=company.name,
            visibility=company.visibility,
            role=membership.role.value,
            active=str(company.id) == str(active_id),
        )

    @with_identity(verified_only=True)
    async def ListWorkspaces(self, request, context, identity):
        def load():
            with self.session_factory() as db:
                memberships = (
                    db.query(WorkspaceMembership)
                    .options(joinedload(WorkspaceMembership.workspace))
                    .filter(
                        WorkspaceMembership.user_id == uuid.UUID(identity["user_id"])
                    )
                    .all()
                )
                return company_pb2.ListWorkspacesResponse(
                    workspaces=[
                        self._workspace_summary(m, identity.get("workspace_id"))
                        for m in memberships
                    ]
                )

        return await asyncio.to_thread(load)

    @with_identity(verified_only=True)
    async def CreateWorkspace(self, request, context, identity):
        name = request.name.strip()
        if (
            not name
            or len(name) > 255
            or request.visibility not in ("private", "shared")
        ):
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.CreateWorkspaceResponse()

        def create():
            with self.session_factory() as db:
                user = db.get(User, uuid.UUID(identity["user_id"]))
                if not user or not user.is_active:
                    return None
                company = Workspace(
                    name=name,
                    visibility=request.visibility,
                    owner_id=user.id,
                    token_balance=0,
                )
                db.add(company)
                db.flush()
                membership = WorkspaceMembership(
                    user_id=user.id, workspace_id=company.id, role=UserRole.owner
                )
                membership.workspace = company
                db.add(membership)
                summary = self._workspace_summary(
                    membership, identity.get("workspace_id")
                )
                db.commit()
                return summary

        summary = await asyncio.to_thread(create)
        if summary is None:
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return company_pb2.CreateWorkspaceResponse()
        return company_pb2.CreateWorkspaceResponse(workspace=summary)

    @with_identity(verified_only=True)
    async def SetWorkspaceVisibility(self, request, context, identity):
        if request.visibility not in ("private", "shared"):
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.SetWorkspaceVisibilityResponse()

        def convert():
            with self.session_factory() as db:
                company = (
                    db.query(Workspace)
                    .filter(Workspace.id == uuid.UUID(identity["workspace_id"]))
                    .with_for_update()
                    .first()
                )
                if not company or str(company.owner_id) != identity["user_id"]:
                    return None, grpc.StatusCode.PERMISSION_DENIED
                membership = db.get(WorkspaceMembership, (company.owner_id, company.id))
                if not membership or membership.role != UserRole.owner:
                    return None, grpc.StatusCode.PERMISSION_DENIED
                if request.visibility == "private":
                    members = (
                        db.query(WorkspaceMembership)
                        .filter(WorkspaceMembership.workspace_id == company.id)
                        .count()
                    )
                    if members != 1:
                        return None, grpc.StatusCode.FAILED_PRECONDITION
                    db.query(WorkspaceInvitation).filter(
                        WorkspaceInvitation.workspace_id == company.id,
                        WorkspaceInvitation.consumed_at.is_(None),
                    ).delete(synchronize_session=False)
                company.visibility = request.visibility
                summary = self._workspace_summary(membership, identity["workspace_id"])
                db.commit()
                return summary, None

        summary, error = await asyncio.to_thread(convert)
        if error:
            context.set_code(error)
            return company_pb2.SetWorkspaceVisibilityResponse()
        return company_pb2.SetWorkspaceVisibilityResponse(workspace=summary)

    @staticmethod
    def _workspace_member(membership, resettable: bool):
        return company_pb2.WorkspaceMember(
            user_id=str(membership.user_id),
            email=membership.user.email,
            role=membership.role.value,
            # See services.security_management for who counts as managed.
            security_resettable=resettable,
        )

    @with_identity(verified_only=True)
    async def InviteWorkspaceMember(self, request, context, identity):
        email = request.email.strip().lower()
        if (
            not email
            or len(email) > 255
            or "@" not in email
            or request.role not in ("viewer", "operateur")
        ):
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.InviteWorkspaceMemberResponse()

        def invite():
            with self.session_factory() as db:
                company = (
                    db.query(Workspace)
                    .filter(Workspace.id == uuid.UUID(identity["workspace_id"]))
                    .with_for_update()
                    .first()
                )
                if (
                    not company
                    or str(company.owner_id) != identity["user_id"]
                    or not db.get(WorkspaceMembership, (company.owner_id, company.id))
                ):
                    return None, None, None, grpc.StatusCode.PERMISSION_DENIED
                if company.visibility != "shared":
                    return None, None, None, grpc.StatusCode.FAILED_PRECONDITION
                user = db.query(User).filter(User.email == email).first()
                if user and db.get(WorkspaceMembership, (user.id, company.id)):
                    return None, None, None, grpc.StatusCode.ALREADY_EXISTS
                token = generate_opaque_token("aegis_ws_")
                inviter = db.get(User, uuid.UUID(identity["user_id"]))
                expires_at = datetime.now(timezone.utc) + timedelta(
                    hours=ONBOARDING_INVITATION_TTL_HOURS
                )
                # The workspace row is locked above, so concurrent invites
                # for the same email serialize here.
                pending = [
                    inv
                    for inv in db.query(WorkspaceInvitation)
                    .filter(
                        WorkspaceInvitation.workspace_id == company.id,
                        WorkspaceInvitation.email == email,
                        WorkspaceInvitation.consumed_at.is_(None),
                        WorkspaceInvitation.declined_at.is_(None),
                    )
                    .with_for_update()
                    .all()
                    if invitation_state(inv) == "pending"
                ]
                if pending:
                    # Refresh the existing invitation; no second row, no re-notify.
                    invitation = pending[0]
                    invitation.token_hash = hash_token(token)
                    invitation.role = UserRole(request.role)
                    invitation.expires_at = expires_at
                    invitation.invited_by = uuid.UUID(identity["user_id"])
                else:
                    invitation = WorkspaceInvitation(
                        workspace_id=company.id,
                        email=email,
                        role=UserRole(request.role),
                        token_hash=hash_token(token),
                        expires_at=expires_at,
                        invited_by=uuid.UUID(identity["user_id"]),
                    )
                    db.add(invitation)
                    db.flush()
                    if user:
                        notify_users(
                            db,
                            [user.id],
                            "invitation_received",
                            invitation_received_payload(
                                invitation, company.name, inviter.email
                            ),
                            company.id,
                        )
                db.commit()
                return token, company.name, inviter.email, None

        token, company_name, inviter_email, error = await asyncio.to_thread(invite)
        if error:
            context.set_code(error)
            return company_pb2.InviteWorkspaceMemberResponse()
        url = f"{FRONTEND_BASE_URL.rstrip('/')}/workspace-invitation?{urlencode({'token': token})}"
        try:
            await asyncio.to_thread(
                send_workspace_invitation_email,
                to=email,
                workspace_name=company_name,
                inviter_email=inviter_email,
                url=url,
                email_service=self.email_service,
            )
        except Exception:
            # The invitation is already committed (and visible in the bell);
            # report success so the owner can still share the token.
            logger.exception("Failed to send workspace invitation email")
        return company_pb2.InviteWorkspaceMemberResponse(invitation_token=token)

    def _accept(self, db, invitation, user, identity, *, idempotent=False):
        """Shared accept rules; returns (summary, error). The caller checked the email."""
        company = (
            db.query(Workspace)
            .filter(Workspace.id == invitation.workspace_id)
            .with_for_update()
            .first()
        )
        db.refresh(invitation, with_for_update=True)
        existing = db.get(WorkspaceMembership, (user.id, company.id))
        if idempotent and invitation.consumed_at and existing:
            existing.workspace = company
            return self._workspace_summary(existing, identity.get("workspace_id")), None
        if (
            invitation.consumed_at
            or invitation.declined_at
            or invitation_state(invitation) == "expired"
            or company.visibility != "shared"
        ):
            return None, grpc.StatusCode.INVALID_ARGUMENT
        if existing:
            return None, grpc.StatusCode.ALREADY_EXISTS
        membership = WorkspaceMembership(
            user_id=user.id, workspace_id=company.id, role=invitation.role
        )
        membership.workspace = company
        db.add(membership)
        invitation.consumed_at = datetime.now(timezone.utc)
        notify_users(
            db,
            [invitation.invited_by],
            "invitation_accepted",
            {
                "invitation_id": str(invitation.id),
                "workspace_name": company.name,
                "member_email": user.email,
            },
            company.id,
        )
        summary = self._workspace_summary(membership, identity.get("workspace_id"))
        db.commit()
        return summary, None

    @with_identity(verified_only=True)
    async def AcceptWorkspaceInvitation(self, request, context, identity):
        if not request.invitation_token:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.AcceptWorkspaceInvitationResponse()

        def accept():
            with self.session_factory() as db:
                invitation = (
                    db.query(WorkspaceInvitation)
                    .filter(
                        WorkspaceInvitation.token_hash
                        == hash_token(request.invitation_token)
                    )
                    .first()
                )
                if not invitation:
                    return None, grpc.StatusCode.INVALID_ARGUMENT
                user = db.get(User, uuid.UUID(identity["user_id"]))
                if (
                    not user
                    or not user.is_active
                    or user.email.lower() != invitation.email
                ):
                    return None, grpc.StatusCode.PERMISSION_DENIED
                return self._accept(db, invitation, user, identity, idempotent=True)

        summary, error = await asyncio.to_thread(accept)
        if error:
            context.set_code(error)
            return company_pb2.AcceptWorkspaceInvitationResponse()
        return company_pb2.AcceptWorkspaceInvitationResponse(workspace=summary)

    @staticmethod
    def _invitee_invitation(db, invitation_id, identity):
        """Load an invitation addressed to the caller: (invitation, user, error)."""
        try:
            inv_id = uuid.UUID(invitation_id)
        except (ValueError, AttributeError, TypeError):
            return None, None, grpc.StatusCode.NOT_FOUND
        invitation = db.get(WorkspaceInvitation, inv_id)
        if not invitation:
            return None, None, grpc.StatusCode.NOT_FOUND
        user = db.get(User, uuid.UUID(identity["user_id"]))
        if (
            not user
            or not user.is_active
            or user.email.lower() != invitation.email.lower()
        ):
            return None, None, grpc.StatusCode.PERMISSION_DENIED
        return invitation, user, None

    @with_identity(verified_only=True)
    async def GetWorkspaceInvitation(self, request, context, identity):
        def load():
            with self.session_factory() as db:
                invitation, _, error = self._invitee_invitation(
                    db, request.invitation_id, identity
                )
                if error:
                    return None, error
                company = db.get(Workspace, invitation.workspace_id)
                inviter = db.get(User, invitation.invited_by)
                expiry = invitation.expires_at
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                return (
                    company_pb2.GetWorkspaceInvitationResponse(
                        id=str(invitation.id),
                        workspace_id=str(invitation.workspace_id),
                        workspace_name=company.name if company else "",
                        role=invitation.role.value,
                        invited_by_email=inviter.email if inviter else "",
                        state=invitation_state(invitation),
                        expires_at=to_pb_timestamp(expiry),
                    ),
                    None,
                )

        response, error = await asyncio.to_thread(load)
        if error:
            context.set_code(error)
            return company_pb2.GetWorkspaceInvitationResponse()
        return response

    @with_identity(verified_only=True)
    async def AcceptWorkspaceInvitationById(self, request, context, identity):
        def accept():
            with self.session_factory() as db:
                invitation, user, error = self._invitee_invitation(
                    db, request.invitation_id, identity
                )
                if error:
                    return None, error
                return self._accept(db, invitation, user, identity, idempotent=True)

        summary, error = await asyncio.to_thread(accept)
        if error:
            context.set_code(error)
            return company_pb2.AcceptWorkspaceInvitationResponse()
        return company_pb2.AcceptWorkspaceInvitationResponse(workspace=summary)

    @with_identity(verified_only=True)
    async def DeclineWorkspaceInvitation(self, request, context, identity):
        def decline():
            with self.session_factory() as db:
                invitation, user, error = self._invitee_invitation(
                    db, request.invitation_id, identity
                )
                if error:
                    return error
                db.refresh(invitation, with_for_update=True)
                state = invitation_state(invitation)
                if state == "accepted":
                    return grpc.StatusCode.FAILED_PRECONDITION
                if state != "pending":
                    return None  # already declined or expired: nothing to do
                company = db.get(Workspace, invitation.workspace_id)
                invitation.declined_at = datetime.now(timezone.utc)
                notify_users(
                    db,
                    [invitation.invited_by],
                    "invitation_declined",
                    {
                        "invitation_id": str(invitation.id),
                        "workspace_name": company.name if company else "",
                        "member_email": user.email,
                    },
                    invitation.workspace_id,
                )
                db.commit()
                return None

        error = await asyncio.to_thread(decline)
        if error:
            context.set_code(error)
        return company_pb2.DeclineWorkspaceInvitationResponse()

    @with_identity(verified_only=True)
    async def ListWorkspaceMembers(self, request, context, identity):
        def load():
            with self.session_factory() as db:
                workspace_id = uuid.UUID(identity["workspace_id"])
                if not db.get(
                    WorkspaceMembership, (uuid.UUID(identity["user_id"]), workspace_id)
                ):
                    return None
                workspace = db.get(Workspace, workspace_id)
                members = (
                    db.query(WorkspaceMembership)
                    .options(joinedload(WorkspaceMembership.user))
                    .filter(WorkspaceMembership.workspace_id == workspace_id)
                    .all()
                )
                managed = security_managed_ids(
                    db, workspace, [m.user_id for m in members]
                )
                return [
                    self._workspace_member(member, member.user_id in managed)
                    for member in members
                ]

        members = await asyncio.to_thread(load)
        if members is None:
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return company_pb2.ListWorkspaceMembersResponse()
        return company_pb2.ListWorkspaceMembersResponse(members=members)

    @with_identity(verified_only=True)
    async def UpdateWorkspaceMember(self, request, context, identity):
        if request.role not in ("viewer", "operateur"):
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.UpdateWorkspaceMemberResponse()
        try:
            target_id = uuid.UUID(request.user_id)
        except ValueError:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.UpdateWorkspaceMemberResponse()

        def update():
            with self.session_factory() as db:
                company = (
                    db.query(Workspace)
                    .filter(Workspace.id == uuid.UUID(identity["workspace_id"]))
                    .with_for_update()
                    .first()
                )
                if (
                    not company
                    or company.visibility != "shared"
                    or str(company.owner_id) != identity["user_id"]
                ):
                    return None, grpc.StatusCode.PERMISSION_DENIED
                member = db.get(WorkspaceMembership, (target_id, company.id))
                if not member:
                    return None, grpc.StatusCode.NOT_FOUND
                if target_id == company.owner_id:
                    return None, grpc.StatusCode.FAILED_PRECONDITION
                new_role = UserRole(request.role)
                if member.role != new_role:
                    member.role = new_role
                    notify_users(
                        db,
                        [target_id],
                        "role_changed",
                        {"workspace_name": company.name, "role": request.role},
                        company.id,
                    )
                result = self._workspace_member(
                    member, bool(security_managed_ids(db, company, [target_id]))
                )
                db.commit()
                return result, None

        member, error = await asyncio.to_thread(update)
        if error:
            context.set_code(error)
            return company_pb2.UpdateWorkspaceMemberResponse()
        return company_pb2.UpdateWorkspaceMemberResponse(member=member)

    @with_identity(verified_only=True)
    async def RemoveWorkspaceMember(self, request, context, identity):
        try:
            target_id = uuid.UUID(request.user_id)
        except ValueError:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            return company_pb2.RemoveWorkspaceMemberResponse()

        def remove():
            with self.session_factory() as db:
                company = (
                    db.query(Workspace)
                    .filter(Workspace.id == uuid.UUID(identity["workspace_id"]))
                    .with_for_update()
                    .first()
                )
                if (
                    not company
                    or company.visibility != "shared"
                    or str(company.owner_id) != identity["user_id"]
                ):
                    return grpc.StatusCode.PERMISSION_DENIED
                if target_id == company.owner_id:
                    return grpc.StatusCode.FAILED_PRECONDITION
                member = db.get(WorkspaceMembership, (target_id, company.id))
                if not member:
                    return grpc.StatusCode.NOT_FOUND
                db.delete(member)
                user = db.get(User, target_id)
                if user.workspace_id == company.id:
                    user.workspace_id = None
                notify_users(
                    db,
                    [target_id],
                    "removed_from_workspace",
                    {"workspace_name": company.name},
                    company.id,
                )
                db.commit()
                return None

        error = await asyncio.to_thread(remove)
        if error:
            context.set_code(error)
        return company_pb2.RemoveWorkspaceMemberResponse(success=error is None)

    def _resolve_agent_token_workspace_id(self, request_workspace_id: str, identity):
        role = identity["role"]
        allowed_roles = ["superadmin", "admin", "owner"]
        if role not in allowed_roles:
            return None, grpc.StatusCode.PERMISSION_DENIED, "Insufficient permissions"

        identity_workspace_id = str(identity.get("workspace_id") or "")
        if role == "owner":
            if not identity_workspace_id:
                return None, grpc.StatusCode.PERMISSION_DENIED, "Missing company scope"
            if request_workspace_id and request_workspace_id != identity_workspace_id:
                return (
                    None,
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Cannot manage another company token",
                )
            return identity_workspace_id, None, None

        target_workspace_id = request_workspace_id or identity_workspace_id
        if not target_workspace_id:
            return None, grpc.StatusCode.INVALID_ARGUMENT, "Missing workspace_id"
        return target_workspace_id, None, None

    def _resolve_user_management_workspace_id(
        self, request_workspace_id: str, identity
    ):
        role = identity["role"]
        allowed_roles = ["superadmin", "admin", "owner"]
        if role not in allowed_roles:
            return None, grpc.StatusCode.PERMISSION_DENIED, "Insufficient permissions"

        identity_workspace_id = str(identity.get("workspace_id") or "")
        if role == "owner":
            if not identity_workspace_id:
                return None, grpc.StatusCode.PERMISSION_DENIED, "Missing company scope"
            if request_workspace_id and request_workspace_id != identity_workspace_id:
                return (
                    None,
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Cannot manage another company's collaborators",
                )
            return identity_workspace_id, None, None

        target_workspace_id = request_workspace_id or identity_workspace_id
        if not target_workspace_id:
            return None, grpc.StatusCode.INVALID_ARGUMENT, "Missing workspace_id"
        return target_workspace_id, None, None

    def _resolve_current_workspace_id(self, identity):
        role = identity["role"]
        allowed_roles = ["superadmin", "admin", "owner"]
        if role not in allowed_roles:
            return None, grpc.StatusCode.PERMISSION_DENIED, "Insufficient permissions"

        workspace_id = str(identity.get("workspace_id") or "")
        if not workspace_id:
            return None, grpc.StatusCode.PERMISSION_DENIED, "Missing company scope"
        return workspace_id, None, None

    def _validate_managed_user_role(self, role: str, identity):
        try:
            user_role = UserRole(role)
        except ValueError:
            return None, "Invalid role"

        if user_role == UserRole.billing_client:
            return None, "Billing client role is no longer assignable"

        if identity["role"] == "owner":
            allowed_tenant_roles = {
                UserRole.owner,
                UserRole.operateur,
                UserRole.viewer,
            }
            if user_role not in allowed_tenant_roles:
                return None, "Owners cannot assign internal roles"

        return user_role, None

    def _company_summary(self, company: Workspace):
        owner_email = company.owner.email if company.owner else ""
        owner_id = str(company.owner_id) if company.owner_id else ""
        members = list(company.members or [])
        member_count = len(members)
        if owner_id and all(str(m.id) != owner_id for m in members):
            member_count += 1

        summary_kwargs = {
            "id": str(company.id),
            "name": company.name,
            "owner_id": owner_id,
            "owner_email": owner_email,
            "member_count": member_count,
            "deployment_token": "",
            "avatar_url": company.owner.avatar_url if company.owner else "",
            "org_size": ORG_SIZE_BY_STORAGE.get(
                company.org_size or "",
                company_pb2.ORGANIZATION_SIZE_UNSPECIFIED,
            ),
            "org_type": ORG_TYPE_BY_STORAGE.get(
                company.org_type or "",
                company_pb2.ORGANIZATION_TYPE_UNSPECIFIED,
            ),
            "token_balance": company.token_balance or 0,
        }
        return company_pb2.CompanySummary(**summary_kwargs)

    def _update_current_company_db_sync(self, workspace_id, name, org_size, org_type):
        with self.session_factory() as db:
            company = (
                db.query(Workspace)
                .options(joinedload(Workspace.owner), joinedload(Workspace.members))
                .filter(Workspace.id == workspace_id)
                .first()
            )
            if not company:
                return None, "Company not found"

            if name:
                company.name = name
            if org_size != company_pb2.ORGANIZATION_SIZE_UNSPECIFIED:
                company.org_size = ORG_SIZE_STORAGE_BY_VALUE.get(org_size)
            if org_type != company_pb2.ORGANIZATION_TYPE_UNSPECIFIED:
                company.org_type = ORG_TYPE_STORAGE_BY_VALUE.get(org_type)

            db.commit()
            db.refresh(company)
            broadcaster.broadcast(
                "team",
                ("COMPANY_UPDATED", str(company.id), str(company.id), company.name),
            )
            return self._company_summary(company), None

    def _create_company_db_sync(self, name: str, owner_email: str):
        with self.session_factory() as db:
            # 1. Verify owner exists
            owner = db.query(User).filter(User.email == owner_email).first()
            if not owner:
                return None, CompanyCreateError.OWNER_NOT_FOUND

            # 2. Check if company name already exists
            existing = db.query(Workspace).filter(Workspace.name == name).first()
            if existing:
                return None, CompanyCreateError.NAME_EXISTS

            try:
                new_company = Workspace(name=name, owner_id=owner.id)
                db.add(new_company)
                db.flush()  # Get ID

                # Update user's workspace_id
                owner.workspace_id = new_company.id
                db.add(
                    WorkspaceMembership(
                        user_id=owner.id,
                        workspace_id=new_company.id,
                        role=UserRole.owner,
                    )
                )

                db.commit()
                # Broadcast company creation
                broadcaster.broadcast(
                    "team",
                    (
                        "COMPANY_CREATED",
                        str(new_company.id),
                        str(new_company.id),
                        new_company.name,
                    ),
                )
                return new_company, CompanyCreateError.SUCCESS
            except Exception:
                db.rollback()
                logger.exception("Failed to create company")
                return None, CompanyCreateError.DB_ERROR

    def _onboard_company_db_sync(
        self,
        company_name: str,
        owner_name: str,
        owner_email: str,
    ):
        with self.session_factory() as db:
            # 1. Check if email already exists
            existing_user = db.query(User).filter(User.email == owner_email).first()
            if existing_user:
                return None, None, None, None, "User already exists with this email"

            # 2. Check if company name already exists
            existing_company = (
                db.query(Workspace).filter(Workspace.name == company_name).first()
            )
            if existing_company:
                return None, None, None, None, "Company already exists with this name"

            try:
                # 3. Create Company. The agent deployment token is generated later
                # during owner activation so the customer can see it exactly once.
                new_company = Workspace(name=company_name)
                db.add(new_company)
                db.flush()  # Get ID

                # 4. Create Owner User in a pending state.
                # Placeholder keeps password_hash non-null until setup-password replaces it.
                placeholder_password = uuid.uuid4().hex
                new_owner = User(
                    name=owner_name,
                    email=owner_email,
                    password_hash=hash_password(placeholder_password),
                    role=UserRole.owner,
                    workspace_id=new_company.id,
                    is_active=False,
                    activation_status=UserActivationStatus.pending_activation,
                )
                db.add(new_owner)
                db.flush()  # Get Owner ID
                db.add(
                    WorkspaceMembership(
                        user_id=new_owner.id,
                        workspace_id=new_company.id,
                        role=UserRole.owner,
                    )
                )

                # 5. Generate first-login invitation token.
                invitation_token = generate_opaque_token("aegis_inv_")
                invitation = OnboardingInvitation(
                    user_id=new_owner.id,
                    token_hash=hash_token(invitation_token),
                    expires_at=datetime.now(timezone.utc)
                    + timedelta(hours=ONBOARDING_INVITATION_TTL_HOURS),
                )
                db.add(invitation)

                # 6. Link Owner back to Company
                new_company.owner_id = new_owner.id

                db.commit()
                # Broadcast company creation
                broadcaster.broadcast(
                    "team",
                    (
                        "COMPANY_CREATED",
                        str(new_company.id),
                        str(new_company.id),
                        new_company.name,
                    ),
                )
                return (
                    str(new_company.id),
                    str(new_owner.id),
                    "",
                    invitation_token,
                    None,
                )
            except Exception as e:
                db.rollback()
                logger.exception("Failed to onboard company")
                return None, None, None, None, f"Database error: {str(e)}"

    @with_identity(verified_only=True)
    async def OnboardCompany(
        self, request: company_pb2.OnboardCompanyRequest, context, identity
    ) -> company_pb2.OnboardCompanyResponse:
        allowed_roles = ["superadmin", "admin", "commercial"]
        if identity["role"] not in allowed_roles:
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            context.set_details("Only Aegis administrators or commercial can onboard")
            return company_pb2.OnboardCompanyResponse()

        res = await asyncio.to_thread(
            self._onboard_company_db_sync,
            request.company_name,
            request.owner_name,
            request.owner_email,
        )

        workspace_id, owner_id, token, invitation_token, error = res

        if error:
            if "already exists" in error:
                context.set_code(grpc.StatusCode.ALREADY_EXISTS)
            else:
                context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details(error)
            return company_pb2.OnboardCompanyResponse()

        # Log the action in AuditLog
        try:
            with self.session_factory() as db:
                audit = AuditLog(
                    user_id=identity["user_id"],
                    workspace_id=identity.get("workspace_id"),
                    action="ONBOARD_COMPANY",
                    target_type="COMPANY",
                    target_id=workspace_id,
                    ip_address=context.peer(),
                    details={
                        "company_name": request.company_name,
                        "owner_email": request.owner_email,
                        "invitation_generated": bool(invitation_token),
                    },
                )
                db.add(audit)
                db.commit()
        except Exception:
            logger.exception("Failed to log audit for onboarding")

        try:
            await asyncio.to_thread(
                send_onboarding_invitation_email,
                owner_email=request.owner_email,
                owner_name=request.owner_name,
                company_name=request.company_name,
                invitation_token=invitation_token,
                email_service=self.email_service,
            )
        except Exception:
            logger.exception(
                "Failed to send onboarding invitation email to %s",
                request.owner_email,
            )

        return company_pb2.OnboardCompanyResponse(
            workspace_id=workspace_id, owner_id=owner_id, deployment_token=token
        )

    def _rotate_agent_token_db_sync(self, workspace_id: str):
        with self.session_factory() as db:
            company = db.query(Workspace).filter(Workspace.id == workspace_id).first()
            if not company:
                return None, None, "not_found"

            try:
                agent_token = generate_agent_token()
                expires_at = datetime.now(timezone.utc) + timedelta(
                    minutes=AGENT_TOKEN_TTL_MINUTES
                )
                company.deployment_token = hash_token(agent_token)
                company.deployment_token_expires_at = expires_at
                db.commit()
                return agent_token, expires_at, None
            except Exception as exc:
                db.rollback()
                logger.exception("Failed to rotate agent token")
                return None, None, str(exc)

    def _revoke_agent_token_db_sync(self, workspace_id: str):
        with self.session_factory() as db:
            company = db.query(Workspace).filter(Workspace.id == workspace_id).first()
            if not company:
                return False, "not_found"

            try:
                company.deployment_token = None
                company.deployment_token_expires_at = None
                db.commit()
                return True, None
            except Exception as exc:
                db.rollback()
                logger.exception("Failed to revoke agent token")
                return False, str(exc)

    @with_identity(verified_only=True)
    async def RotateAgentToken(
        self, request: company_pb2.RotateAgentTokenRequest, context, identity
    ) -> company_pb2.RotateAgentTokenResponse:
        workspace_id, status_code, details = self._resolve_agent_token_workspace_id(
            request.workspace_id, identity
        )
        if status_code:
            context.set_code(status_code)
            context.set_details(details)
            return company_pb2.RotateAgentTokenResponse()

        token, expires_at, error = await asyncio.to_thread(
            self._rotate_agent_token_db_sync, workspace_id
        )
        if error:
            context.set_code(
                grpc.StatusCode.NOT_FOUND
                if error == "not_found"
                else grpc.StatusCode.INTERNAL
            )
            context.set_details("Company not found" if error == "not_found" else error)
            return company_pb2.RotateAgentTokenResponse()

        response = company_pb2.RotateAgentTokenResponse(agent_token=token)
        response.expires_at.FromDatetime(expires_at)
        return response

    @with_identity(verified_only=True)
    async def RevokeAgentToken(
        self, request: company_pb2.RevokeAgentTokenRequest, context, identity
    ) -> company_pb2.RevokeAgentTokenResponse:
        workspace_id, status_code, details = self._resolve_agent_token_workspace_id(
            request.workspace_id, identity
        )
        if status_code:
            context.set_code(status_code)
            context.set_details(details)
            return company_pb2.RevokeAgentTokenResponse()

        success, error = await asyncio.to_thread(
            self._revoke_agent_token_db_sync, workspace_id
        )
        if error:
            context.set_code(
                grpc.StatusCode.NOT_FOUND
                if error == "not_found"
                else grpc.StatusCode.INTERNAL
            )
            context.set_details("Company not found" if error == "not_found" else error)
            return company_pb2.RevokeAgentTokenResponse(success=False)

        return company_pb2.RevokeAgentTokenResponse(success=success)

    def _list_entities_db_sync(
        self,
        search_query: str = "",
        action: str = "list-companies",
        workspace_id: str = "",
    ):
        with self.session_factory() as db:
            if action == "list-users":
                query = db.query(User, WorkspaceMembership.role).join(
                    WorkspaceMembership, WorkspaceMembership.user_id == User.id
                )
                if workspace_id:
                    query = query.filter(
                        WorkspaceMembership.workspace_id == workspace_id
                    )
                if search_query:
                    query = query.filter(
                        (User.name.ilike(f"%{search_query}%"))
                        | (User.email.ilike(f"%{search_query}%"))
                        | (User.id.cast(String).ilike(f"%{search_query}%"))
                    )
                users = query.order_by(User.name.asc()).all()
                result = []
                for u, membership_role in users:
                    summary_kwargs = {
                        "id": str(u.id),
                        "name": u.name,
                        "owner_id": str(u.workspace_id) if u.workspace_id else "",
                        "owner_email": u.email,
                        "deployment_token": membership_role.value,
                        "member_count": 0,
                        "org_type": 8 if u.is_active else 0,
                    }
                    # Defensive check for proto field existence
                    if hasattr(company_pb2.CompanySummary, "avatar_url"):
                        summary_kwargs["avatar_url"] = u.avatar_url or ""

                    result.append(company_pb2.CompanySummary(**summary_kwargs))
                return result
            else:
                # Company search logic
                query = db.query(Workspace).options(
                    joinedload(Workspace.owner), joinedload(Workspace.members)
                )
                if workspace_id:
                    query = query.filter(Workspace.id == workspace_id)
                if search_query:
                    query = query.filter(
                        (Workspace.name.ilike(f"%{search_query}%"))
                        | (Workspace.members.any(User.name.ilike(f"%{search_query}%")))
                        | (Workspace.members.any(User.email.ilike(f"%{search_query}%")))
                        | (Workspace.id.cast(String).ilike(f"%{search_query}%"))
                    )
                companies = query.all()

                # Sort: Aegis AI first
                companies.sort(key=lambda x: 0 if x.name == "Aegis AI" else 1)

                result = []
                for c in companies:
                    result.append(self._company_summary(c))
                return result

    @with_identity(verified_only=True)
    async def ListCompanies(
        self, request: company_pb2.ListCompaniesRequest, context, identity
    ) -> company_pb2.ListCompaniesResponse:
        # Check metadata for search and action
        metadata = dict(context.invocation_metadata())
        search_query = metadata.get("x-query", "")
        action = metadata.get("x-action", "list-companies")
        workspace_id = metadata.get("x-workspace-id", "")

        # RBAC: Only admin/superadmin/commercial can search everything
        # Owners can only search their own company users or see their own company
        allowed_roles = ["superadmin", "admin", "commercial"]
        if identity["role"] not in allowed_roles:
            user_workspace_id = str(identity.get("workspace_id", ""))
            if action == "list-users" and workspace_id == user_workspace_id:
                pass  # Allowed
            elif action == "list-companies":
                # Force visibility to their own company only
                workspace_id = user_workspace_id
                if not workspace_id:
                    context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                    return company_pb2.ListCompaniesResponse()
            else:
                context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                return company_pb2.ListCompaniesResponse()

        try:
            entities = await asyncio.to_thread(
                self._list_entities_db_sync, search_query, action, workspace_id
            )
            return company_pb2.ListCompaniesResponse(companies=entities)
        except Exception:
            logger.exception(f"Failed to execute action {action}")
            context.set_code(grpc.StatusCode.INTERNAL)
            return company_pb2.ListCompaniesResponse()

    def _create_user_db_sync(self, name, email, role, workspace_id):
        with self.session_factory() as db:
            # Check if email exists
            existing = db.query(User).filter(User.email == email).first()
            if existing:
                return None, None, None, "Email already in use"

            company = db.query(Workspace).filter(Workspace.id == workspace_id).first()
            if not company:
                return None, None, None, "Company not found"
            if company.visibility != "shared":
                return None, None, None, "Invitations require a shared workspace"

            try:
                user_role = UserRole(role)
            except ValueError:
                return None, None, None, "Invalid role"

            try:
                placeholder_password = uuid.uuid4().hex
                new_user = User(
                    name=name,
                    email=email,
                    password_hash=hash_password(placeholder_password),
                    role=user_role,
                    workspace_id=workspace_id,
                    is_active=False,
                    activation_status=UserActivationStatus.pending_activation,
                )
                db.add(new_user)
                db.flush()
                db.add(
                    WorkspaceMembership(
                        user_id=new_user.id, workspace_id=company.id, role=user_role
                    )
                )

                invitation_token = generate_opaque_token("aegis_inv_")
                invitation = OnboardingInvitation(
                    user_id=new_user.id,
                    token_hash=hash_token(invitation_token),
                    expires_at=datetime.now(timezone.utc)
                    + timedelta(hours=ONBOARDING_INVITATION_TTL_HOURS),
                )
                db.add(invitation)
                db.commit()
                # Broadcast user creation
                broadcaster.broadcast(
                    "team", ("USER_CREATED", str(workspace_id), str(new_user.id), name)
                )
                return str(new_user.id), invitation_token, company.name, None
            except Exception as e:
                db.rollback()
                return None, None, None, str(e)

    def _update_user_role_db_sync(self, user_id, role, workspace_id, identity):
        requester_id = str(identity.get("user_id") or "")
        if requester_id and requester_id == str(user_id):
            return None, "Cannot update your own role"
        if identity.get("role") not in {"superadmin", "admin", "commercial"} and str(
            workspace_id
        ) != str(identity.get("workspace_id")):
            return None, "User not found"

        with self.session_factory() as db:
            user_role, role_error = self._validate_managed_user_role(role, identity)
            if role_error:
                return None, role_error

            membership = db.get(WorkspaceMembership, (user_id, workspace_id))
            if not membership:
                return None, "User not found"
            if membership.role == UserRole.owner:
                return None, "Owners cannot change their role"
            membership.role = user_role
            db.commit()
            broadcaster.broadcast(
                "team",
                (
                    "USER_UPDATED",
                    str(workspace_id),
                    str(user_id),
                    membership.user.name or "",
                ),
            )
            return str(user_id), None

    def _set_user_active_db_sync(self, user_id, workspace_id, identity, is_active):
        requester_id = str(identity.get("user_id") or "")
        if requester_id and requester_id == str(user_id):
            return None, "Cannot change your own account status"
        if identity.get("role") not in {"superadmin", "admin", "commercial"} and str(
            workspace_id
        ) != str(identity.get("workspace_id")):
            return None, "User not found"

        with self.session_factory() as db:
            membership = db.get(WorkspaceMembership, (user_id, workspace_id))
            if not membership:
                return None, "User not found"
            if membership.role == UserRole.owner:
                return None, "Owners cannot change their account status"
            if (
                db.query(WorkspaceMembership)
                .filter(WorkspaceMembership.user_id == user_id)
                .count()
                > 1
            ):
                return None, "Cannot change account status across workspaces"

            user = membership.user
            user.is_active = is_active
            db.commit()
            event_type = "USER_REACTIVATED" if is_active else "USER_DEACTIVATED"
            broadcaster.broadcast(
                "team",
                (event_type, str(workspace_id), str(user.id), user.name or ""),
            )
            return str(user.id), None

    def _deactivate_user_db_sync(self, user_id, workspace_id, identity):
        return self._set_user_active_db_sync(user_id, workspace_id, identity, False)

    @with_identity(verified_only=True)
    async def CreateCompany(
        self, request: company_pb2.CreateCompanyRequest, context, identity
    ) -> company_pb2.CreateCompanyResponse:
        metadata = dict(context.invocation_metadata())
        action = metadata.get("x-action", "create-company")

        if action == "update-current-company":
            workspace_id, status_code, details = self._resolve_current_workspace_id(
                identity
            )
            if status_code:
                context.set_code(status_code)
                context.set_details(details)
                return company_pb2.CreateCompanyResponse()

            summary, error = await asyncio.to_thread(
                self._update_current_company_db_sync,
                workspace_id,
                request.name.strip(),
                request.org_size,
                request.org_type,
            )

            if error:
                context.set_code(grpc.StatusCode.NOT_FOUND)
                context.set_details(error)
                return company_pb2.CreateCompanyResponse()

            try:
                with self.session_factory() as db:
                    audit = AuditLog(
                        user_id=identity["user_id"],
                        workspace_id=workspace_id,
                        action="UPDATE_CURRENT_COMPANY",
                        target_type="COMPANY",
                        target_id=workspace_id,
                        ip_address=context.peer(),
                        details={
                            "name": request.name,
                            "org_size": ORG_SIZE_STORAGE_BY_VALUE.get(
                                request.org_size, ""
                            ),
                            "org_type": ORG_TYPE_STORAGE_BY_VALUE.get(
                                request.org_type, ""
                            ),
                        },
                    )
                    db.add(audit)
                    db.commit()
            except Exception:
                logger.exception("Failed to log audit for current company update")

            return company_pb2.CreateCompanyResponse(id=summary.id, name=summary.name)

        if action in {"update-user-role", "deactivate-user", "set-user-active"}:
            workspace_id, status_code, details = (
                self._resolve_user_management_workspace_id(
                    metadata.get("x-workspace-id", ""), identity
                )
            )
            if status_code:
                context.set_code(status_code)
                context.set_details(details)
                return company_pb2.CreateCompanyResponse()

            user_id = request.name
            if not user_id:
                context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
                context.set_details("Missing user_id")
                return company_pb2.CreateCompanyResponse()

            if action == "update-user-role":
                updated_id, error = await asyncio.to_thread(
                    self._update_user_role_db_sync,
                    user_id,
                    metadata.get("x-user-role", ""),
                    workspace_id,
                    identity,
                )
                audit_action = "UPDATE_USER_ROLE"
            elif action == "set-user-active":
                requested_status = metadata.get("x-user-active", "").lower()
                if requested_status not in {"true", "false"}:
                    context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
                    context.set_details("Missing or invalid x-user-active")
                    return company_pb2.CreateCompanyResponse()

                updated_id, error = await asyncio.to_thread(
                    self._set_user_active_db_sync,
                    user_id,
                    workspace_id,
                    identity,
                    requested_status == "true",
                )
                audit_action = (
                    "REACTIVATE_USER"
                    if requested_status == "true"
                    else "DEACTIVATE_USER"
                )
            else:
                updated_id, error = await asyncio.to_thread(
                    self._deactivate_user_db_sync, user_id, workspace_id, identity
                )
                audit_action = "DEACTIVATE_USER"

            if error:
                context.set_code(
                    grpc.StatusCode.NOT_FOUND
                    if error == "User not found"
                    else grpc.StatusCode.PERMISSION_DENIED
                    if error.startswith("Cannot") or error.startswith("Owners cannot")
                    else grpc.StatusCode.INVALID_ARGUMENT
                )
                context.set_details(error)
                return company_pb2.CreateCompanyResponse()

            try:
                with self.session_factory() as db:
                    audit = AuditLog(
                        user_id=identity["user_id"],
                        workspace_id=workspace_id,
                        action=audit_action,
                        target_type="USER",
                        target_id=updated_id,
                        ip_address=context.peer(),
                        details={
                            "workspace_id": workspace_id,
                            "role": metadata.get("x-user-role", ""),
                        },
                    )
                    db.add(audit)
                    db.commit()
            except Exception:
                logger.exception("Failed to log audit for %s", audit_action)

            return company_pb2.CreateCompanyResponse(id=updated_id, name=request.name)

        if action == "create-user":
            # Hijack for user creation
            workspace_id, status_code, details = (
                self._resolve_user_management_workspace_id(
                    metadata.get("x-workspace-id", ""), identity
                )
            )
            if status_code:
                context.set_code(status_code)
                context.set_details(details)
                return company_pb2.CreateCompanyResponse()

            user_role = metadata.get("x-user-role", "viewer")
            _, role_error = self._validate_managed_user_role(user_role, identity)
            if role_error:
                context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                context.set_details(role_error)
                return company_pb2.CreateCompanyResponse()

            user_id, invitation_token, company_name, error = await asyncio.to_thread(
                self._create_user_db_sync,
                request.name,
                request.owner_email,  # using owner_email field as user email
                user_role,
                workspace_id,
            )

            if error:
                context.set_code(grpc.StatusCode.INTERNAL)
                context.set_details(error)
                return company_pb2.CreateCompanyResponse()

            # Log the action
            try:
                with self.session_factory() as db:
                    audit = AuditLog(
                        user_id=identity["user_id"],
                        workspace_id=identity.get("workspace_id"),
                        action="CREATE_USER",
                        target_type="USER",
                        target_id=user_id,
                        ip_address=context.peer(),
                        details={
                            "name": request.name,
                            "email": request.owner_email,
                            "role": user_role,
                            "workspace_id": workspace_id,
                            "invitation_generated": bool(invitation_token),
                        },
                    )
                    db.add(audit)
                    db.commit()
            except Exception:
                logger.exception("Failed to log audit for user creation")

            try:
                await asyncio.to_thread(
                    send_user_invitation_email,
                    user_email=request.owner_email,
                    user_name=request.name,
                    company_name=company_name or "",
                    invitation_token=invitation_token,
                    email_service=self.email_service,
                )
            except Exception:
                logger.exception(
                    "Failed to send user invitation email to %s",
                    request.owner_email,
                )

            return company_pb2.CreateCompanyResponse(id=user_id, name=request.name)

        # Original CreateCompany logic
        if identity["role"] != "superadmin":
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return company_pb2.CreateCompanyResponse()

        company, error = await asyncio.to_thread(
            self._create_company_db_sync, request.name, request.owner_email
        )

        if error != CompanyCreateError.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return company_pb2.CreateCompanyResponse()

        # Log the action
        try:
            with self.session_factory() as db:
                audit = AuditLog(
                    user_id=identity["user_id"],
                    workspace_id=identity.get("workspace_id"),
                    action="CREATE_COMPANY",
                    target_type="COMPANY",
                    target_id=str(company.id),
                    ip_address=context.peer(),
                    details={"name": company.name, "owner_id": str(company.owner_id)},
                )
                db.add(audit)
                db.commit()
        except Exception:
            logger.exception("Failed to log company creation")

        return company_pb2.CreateCompanyResponse(id=str(company.id), name=company.name)

    @with_identity(verified_only=True)
    async def WatchCompanyUpdates(
        self, request: company_pb2.WatchCompanyUpdatesRequest, context, identity
    ) -> company_pb2.WatchCompanyUpdatesResponse:
        # RBAC: only admins/superadmins/commercial/owner can watch team changes
        allowed_roles = ["superadmin", "admin", "commercial", "owner"]
        if identity["role"] not in allowed_roles:
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return

        user_workspace_id = str(identity.get("workspace_id", ""))

        q = broadcaster.register()
        try:
            while True:
                try:
                    update = await asyncio.wait_for(q.get(), timeout=20.0)
                    event_type, data = update

                    if event_type != "team":
                        continue

                    evt, event_workspace_id, eid, ename = data

                    # Filter cross-tenant events if caller is an owner
                    if (
                        identity["role"] == "owner"
                        and event_workspace_id != user_workspace_id
                    ):
                        continue

                    yield company_pb2.WatchCompanyUpdatesResponse(
                        event_type=evt, entity_id=eid, entity_name=ename
                    )
                except asyncio.TimeoutError:
                    yield company_pb2.WatchCompanyUpdatesResponse(
                        event_type="HEARTBEAT", entity_id="", entity_name=""
                    )
        finally:
            broadcaster.unregister(q)

    @with_identity(verified_only=True)
    async def ListAuditLogs(
        self, request: company_pb2.ListAuditLogsRequest, context, identity
    ) -> company_pb2.ListAuditLogsResponse:
        # RBAC: only admins/superadmins can view audit logs
        if identity["role"] not in ["superadmin", "admin"]:
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return company_pb2.ListAuditLogsResponse()

        limit = request.limit if request.limit > 0 else 50
        offset = request.offset if request.offset >= 0 else 0

        workspace_id = request.workspace_id
        if identity["role"] != "superadmin":
            # An admin only ever sees their active workspace.
            active = str(identity.get("workspace_id") or "")
            if not active or (
                workspace_id and not self._same_uuid(workspace_id, active)
            ):
                context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                return company_pb2.ListAuditLogsResponse()
            workspace_id = active

        workspace_uuid = None
        if workspace_id:
            try:
                workspace_uuid = uuid.UUID(str(workspace_id))
            except (ValueError, AttributeError, TypeError):
                context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
                return company_pb2.ListAuditLogsResponse()

        logs, total, authors = await asyncio.to_thread(
            self._list_audit_logs_db_sync, limit, offset, workspace_uuid
        )

        logs_entries = []
        for log in logs:
            author_name, author_email = authors.get(log.user_id, ("", ""))
            entry = company_pb2.AuditLogEntry(
                id=str(log.id),
                user_id=str(log.user_id) if log.user_id else "",
                user_name=author_name,
                user_email=author_email,
                workspace_id=str(log.workspace_id) if log.workspace_id else "",
                action=log.action,
                target_type=log.target_type,
                target_id=log.target_id,
                details=json.dumps(log.details),
                ip_address=log.ip_address,
            )
            if log.timestamp:
                entry.timestamp.FromDatetime(log.timestamp)
            logs_entries.append(entry)

        return company_pb2.ListAuditLogsResponse(
            logs=logs_entries,
            total=total,
        )

    @staticmethod
    def _same_uuid(a: str, b: str) -> bool:
        try:
            return uuid.UUID(str(a)) == uuid.UUID(str(b))
        except (ValueError, AttributeError, TypeError):
            return False

    def _list_audit_logs_db_sync(self, limit, offset, workspace_id=None):
        with self.session_factory() as db:
            query = db.query(AuditLog)
            if workspace_id:
                query = query.filter(AuditLog.workspace_id == workspace_id)

            total = query.count()
            logs = (
                query.order_by(AuditLog.timestamp.desc())
                .limit(limit)
                .offset(offset)
                .all()
            )
            # One query for the whole page; deleted users are simply absent.
            user_ids = {log.user_id for log in logs if log.user_id}
            authors = {}
            if user_ids:
                rows = (
                    db.query(User.id, User.name, User.email)
                    .filter(User.id.in_(user_ids))
                    .all()
                )
                authors = {r.id: (r.name or "", r.email or "") for r in rows}
            return logs, total, authors
