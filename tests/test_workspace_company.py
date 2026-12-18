import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import grpc
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from aegis.v2 import company_pb2
from grpc_services.workspace import WorkspaceService
from grpc_services.utils import verified_identity
from models import (
    Base,
    Workspace,
    User,
    UserRole,
    WorkspaceInvitation,
    WorkspaceMembership,
)
from models.user import UserActivationStatus
from utils.token_utils import hash_token


@pytest.fixture
def workspace_db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


@pytest.mark.asyncio
async def test_create_list_and_convert_workspaces_without_credit(workspace_db):
    with Session(workspace_db.kw["bind"]) as db:
        owner = User(
            name="Owner",
            email="owner@example.com",
            password_hash="hash",
            role=UserRole.owner,
        )
        db.add(owner)
        db.flush()
        original = Workspace(
            name="Original", owner_id=owner.id, visibility="private", token_balance=100
        )
        db.add(original)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=owner.id, workspace_id=original.id, role=UserRole.owner
            )
        )
        owner.workspace_id = original.id
        db.commit()
        owner_id, original_id = str(owner.id), str(original.id)

    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    identity = verified_identity.set(
        {"user_id": owner_id, "workspace_id": original_id, "role": "owner"}
    )
    try:
        context = MagicMock()
        created = await service.CreateWorkspace(
            company_pb2.CreateWorkspaceRequest(name="Project", visibility="shared"),
            context,
        )
        assert created.workspace.name == "Project"
        assert created.workspace.role == "owner"
        listed = await service.ListWorkspaces(
            company_pb2.ListWorkspacesRequest(), MagicMock()
        )
        assert {item.id for item in listed.workspaces} == {
            original_id,
            created.workspace.id,
        }
        assert sum(item.active for item in listed.workspaces) == 1
        changed = await service.SetWorkspaceVisibility(
            company_pb2.SetWorkspaceVisibilityRequest(visibility="shared"), MagicMock()
        )
        assert changed.workspace.visibility == "shared"
        changed = await service.SetWorkspaceVisibility(
            company_pb2.SetWorkspaceVisibilityRequest(visibility="private"), MagicMock()
        )
        assert changed.workspace.visibility == "private"
    finally:
        verified_identity.reset(identity)
    with Session(workspace_db.kw["bind"]) as db:
        assert db.get(Workspace, uuid.UUID(created.workspace.id)).token_balance == 0
        assert db.get(Workspace, uuid.UUID(original_id)).token_balance == 100
        assert len(db.scalars(select(WorkspaceMembership)).all()) == 2


@pytest.mark.asyncio
async def test_shared_to_private_rejects_other_members(workspace_db):
    with Session(workspace_db.kw["bind"]) as db:
        owner = User(
            email="owner@example.com", password_hash="hash", role=UserRole.owner
        )
        guest = User(email="guest@example.com", password_hash="hash")
        db.add_all([owner, guest])
        db.flush()
        company = Workspace(name="Team", owner_id=owner.id, visibility="shared")
        db.add(company)
        db.flush()
        db.add_all(
            [
                WorkspaceMembership(
                    user_id=owner.id, workspace_id=company.id, role=UserRole.owner
                ),
                WorkspaceMembership(
                    user_id=guest.id, workspace_id=company.id, role=UserRole.viewer
                ),
            ]
        )
        db.commit()
        owner_id, workspace_id = str(owner.id), str(company.id)
    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    identity = verified_identity.set(
        {"user_id": owner_id, "workspace_id": workspace_id, "role": "owner"}
    )
    try:
        context = MagicMock()
        response = await service.SetWorkspaceVisibility(
            company_pb2.SetWorkspaceVisibilityRequest(visibility="private"), context
        )
        assert not response.HasField("workspace")
        context.set_code.assert_called_with(grpc.StatusCode.FAILED_PRECONDITION)
    finally:
        verified_identity.reset(identity)
    with Session(workspace_db.kw["bind"]) as db:
        assert db.get(Workspace, uuid.UUID(workspace_id)).visibility == "shared"


@pytest.mark.asyncio
async def test_invitation_is_shared_email_bound_expiring_and_single_use(workspace_db):
    with workspace_db() as db:
        owner = User(
            email="owner@example.com", password_hash="hash", role=UserRole.owner
        )
        guest = User(email="guest@example.com", password_hash="hash")
        db.add_all([owner, guest])
        db.flush()
        company = Workspace(name="Team", owner_id=owner.id, visibility="private")
        db.add(company)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=owner.id, workspace_id=company.id, role=UserRole.owner
            )
        )
        db.commit()
        owner_id, guest_id, workspace_id = str(owner.id), str(guest.id), str(company.id)

    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    owner_identity = verified_identity.set(
        {"user_id": owner_id, "workspace_id": workspace_id, "role": "owner"}
    )
    try:
        context = MagicMock()
        await service.InviteWorkspaceMember(
            company_pb2.InviteWorkspaceMemberRequest(
                email="guest@example.com", role="viewer"
            ),
            context,
        )
        context.set_code.assert_called_with(grpc.StatusCode.FAILED_PRECONDITION)
        await service.SetWorkspaceVisibility(
            company_pb2.SetWorkspaceVisibilityRequest(visibility="shared"), MagicMock()
        )
        invited = await service.InviteWorkspaceMember(
            company_pb2.InviteWorkspaceMemberRequest(
                email="Guest@Example.com", role="viewer"
            ),
            MagicMock(),
        )
        assert invited.invitation_token
    finally:
        verified_identity.reset(owner_identity)

    with workspace_db() as db:
        invitation = db.scalars(select(WorkspaceInvitation)).one()
        assert invitation.token_hash == hash_token(invited.invitation_token)
        assert invitation.email == "guest@example.com"

    wrong_identity = verified_identity.set(
        {"user_id": owner_id, "workspace_id": workspace_id, "role": "owner"}
    )
    try:
        context = MagicMock()
        await service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            context,
        )
        context.set_code.assert_called_with(grpc.StatusCode.PERMISSION_DENIED)
    finally:
        verified_identity.reset(wrong_identity)

    guest_identity = verified_identity.set(
        {"user_id": guest_id, "workspace_id": "", "role": "viewer"}
    )
    try:
        accepted = await service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            MagicMock(),
        )
        assert accepted.workspace.id == workspace_id
        context = MagicMock()
        await service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            context,
        )
        context.set_code.assert_called_with(grpc.StatusCode.INVALID_ARGUMENT)
    finally:
        verified_identity.reset(guest_identity)
    with workspace_db() as db:
        assert (
            db.get(
                WorkspaceMembership, (uuid.UUID(guest_id), uuid.UUID(workspace_id))
            ).role
            == UserRole.viewer
        )
        invitation = db.scalars(select(WorkspaceInvitation)).one()
        invitation.consumed_at = None
        invitation.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.delete(
            db.get(WorkspaceMembership, (uuid.UUID(guest_id), uuid.UUID(workspace_id)))
        )
        db.commit()

    guest_identity = verified_identity.set(
        {"user_id": guest_id, "workspace_id": "", "role": "viewer"}
    )
    try:
        context = MagicMock()
        await service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            context,
        )
        context.set_code.assert_called_with(grpc.StatusCode.INVALID_ARGUMENT)
    finally:
        verified_identity.reset(guest_identity)


@pytest.mark.asyncio
async def test_member_management_is_scoped_and_preserves_owner(workspace_db):
    with workspace_db() as db:
        owner = User(
            email="owner@example.com", password_hash="hash", role=UserRole.owner
        )
        guest = User(email="guest@example.com", password_hash="hash")
        db.add_all([owner, guest])
        db.flush()
        company = Workspace(name="Team", owner_id=owner.id, visibility="shared")
        db.add(company)
        db.flush()
        db.add_all(
            [
                WorkspaceMembership(
                    user_id=owner.id, workspace_id=company.id, role=UserRole.owner
                ),
                WorkspaceMembership(
                    user_id=guest.id, workspace_id=company.id, role=UserRole.viewer
                ),
            ]
        )
        db.commit()
        owner_id, guest_id, workspace_id = str(owner.id), str(guest.id), str(company.id)
    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    owner_identity = verified_identity.set(
        {"user_id": owner_id, "workspace_id": workspace_id, "role": "owner"}
    )
    try:
        members = await service.ListWorkspaceMembers(
            company_pb2.ListWorkspaceMembersRequest(), MagicMock()
        )
        assert {member.email for member in members.members} == {
            "owner@example.com",
            "guest@example.com",
        }
        context = MagicMock()
        await service.RemoveWorkspaceMember(
            company_pb2.RemoveWorkspaceMemberRequest(user_id=owner_id), context
        )
        context.set_code.assert_called_with(grpc.StatusCode.FAILED_PRECONDITION)
        updated = await service.UpdateWorkspaceMember(
            company_pb2.UpdateWorkspaceMemberRequest(
                user_id=guest_id, role="operateur"
            ),
            MagicMock(),
        )
        assert updated.member.role == "operateur"
        removed = await service.RemoveWorkspaceMember(
            company_pb2.RemoveWorkspaceMemberRequest(user_id=guest_id), MagicMock()
        )
        assert removed.success
    finally:
        verified_identity.reset(owner_identity)
    with workspace_db() as db:
        assert db.get(
            WorkspaceMembership, (uuid.UUID(owner_id), uuid.UUID(workspace_id))
        )
        assert (
            db.get(WorkspaceMembership, (uuid.UUID(guest_id), uuid.UUID(workspace_id)))
            is None
        )


def test_legacy_user_management_uses_membership_not_global_role(workspace_db):
    with workspace_db() as db:
        owner = User(
            email="owner@example.com", password_hash="hash", role=UserRole.owner
        )
        guest = User(
            email="guest@example.com", password_hash="hash", role=UserRole.viewer
        )
        db.add_all([owner, guest])
        db.flush()
        first = Workspace(name="First", owner_id=owner.id, visibility="shared")
        second = Workspace(name="Second", owner_id=guest.id, visibility="private")
        db.add_all([first, second])
        db.flush()
        db.add_all(
            [
                WorkspaceMembership(
                    user_id=owner.id, workspace_id=first.id, role=UserRole.owner
                ),
                WorkspaceMembership(
                    user_id=guest.id, workspace_id=first.id, role=UserRole.viewer
                ),
                WorkspaceMembership(
                    user_id=guest.id, workspace_id=second.id, role=UserRole.owner
                ),
            ]
        )
        guest.workspace_id = second.id
        db.commit()
        owner_id, guest_id, first_id, second_id = map(
            str, (owner.id, guest.id, first.id, second.id)
        )

    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    identity = {"user_id": owner_id, "workspace_id": first_id, "role": "owner"}
    listed = service._list_entities_db_sync(
        action="list-users", workspace_id=uuid.UUID(first_id)
    )
    assert {item.id for item in listed} == {owner_id, guest_id}
    assert (
        next(item for item in listed if item.id == guest_id).deployment_token
        == "viewer"
    )
    assert service._update_user_role_db_sync(
        uuid.UUID(guest_id), "operateur", uuid.UUID(first_id), identity
    ) == (guest_id, None)
    assert service._update_user_role_db_sync(
        uuid.UUID(guest_id), "viewer", uuid.UUID(second_id), identity
    ) == (None, "User not found")
    assert (
        service._set_user_active_db_sync(
            uuid.UUID(guest_id), uuid.UUID(first_id), identity, False
        )[0]
        is None
    )
    with workspace_db() as db:
        guest = db.get(User, uuid.UUID(guest_id))
        assert guest.is_active
        assert guest.role == UserRole.viewer
        assert (
            db.get(WorkspaceMembership, (guest.id, uuid.UUID(first_id))).role
            == UserRole.operateur
        )
        assert (
            db.get(WorkspaceMembership, (guest.id, uuid.UUID(second_id))).role
            == UserRole.owner
        )


def test_legacy_invitation_creates_membership_only_in_shared_workspace(workspace_db):
    with workspace_db() as db:
        owner = User(
            email="owner@example.com", password_hash="hash", role=UserRole.owner
        )
        db.add(owner)
        db.flush()
        private = Workspace(name="Private", owner_id=owner.id, visibility="private")
        shared = Workspace(name="Shared", owner_id=owner.id, visibility="shared")
        db.add_all([private, shared])
        db.commit()
        private_id, shared_id = str(private.id), str(shared.id)
    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    assert service._create_user_db_sync(
        "Guest", "private@example.com", "viewer", uuid.UUID(private_id)
    )[-1]
    user_id, token, _, error = service._create_user_db_sync(
        "Guest", "guest@example.com", "viewer", uuid.UUID(shared_id)
    )
    assert error is None and token
    with workspace_db() as db:
        user = db.get(User, uuid.UUID(user_id))
        assert user.activation_status == UserActivationStatus.pending_activation
        assert (
            db.get(WorkspaceMembership, (user.id, uuid.UUID(shared_id))).role
            == UserRole.viewer
        )
