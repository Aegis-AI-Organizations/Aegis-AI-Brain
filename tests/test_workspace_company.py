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
        again = await service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            context,
        )
        assert again.workspace.id == workspace_id  # same final state
        context.set_code.assert_not_called()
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


def _seed_shared_workspace(workspace_db, guest_email="guest@example.com"):
    """Owner + shared workspace (+ optional existing guest user)."""
    with workspace_db() as db:
        owner = User(
            email="owner@example.com", password_hash="hash", role=UserRole.owner
        )
        db.add(owner)
        guest = None
        if guest_email:
            guest = User(email=guest_email, password_hash="hash")
            db.add(guest)
        db.flush()
        company = Workspace(name="Team", owner_id=owner.id, visibility="shared")
        db.add(company)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=owner.id, workspace_id=company.id, role=UserRole.owner
            )
        )
        db.commit()
        return (
            str(owner.id),
            str(guest.id) if guest else None,
            str(company.id),
        )


def _service(workspace_db):
    service = WorkspaceService(email_service=MagicMock())
    service._session_factory = workspace_db
    return service


async def _invite(service, owner_id, workspace_id, email):
    token = verified_identity.set(
        {"user_id": owner_id, "workspace_id": workspace_id, "role": "owner"}
    )
    try:
        return await service.InviteWorkspaceMember(
            company_pb2.InviteWorkspaceMemberRequest(email=email, role="viewer"),
            MagicMock(),
        )
    finally:
        verified_identity.reset(token)


@pytest.mark.asyncio
async def test_invite_creates_notification_for_existing_user(workspace_db):
    from models.notification import Notification

    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    invited = await _invite(service, owner_id, workspace_id, "Guest@Example.com")
    assert invited.invitation_token
    with workspace_db() as db:
        invitation = db.scalars(select(WorkspaceInvitation)).one()
        row = db.scalars(select(Notification)).one()
        assert str(row.user_id) == guest_id
        assert row.type == "invitation_received"
        assert str(row.workspace_id) == workspace_id
        assert row.payload == {
            "invitation_id": str(invitation.id),
            "workspace_name": "Team",
            "role": "viewer",
            "invited_by_email": "owner@example.com",
        }
    subject = service.email_service.send_email.call_args.args[1]
    assert subject == "Invitation à Team"


@pytest.mark.asyncio
async def test_invite_unknown_email_creates_no_notification(workspace_db):
    from models.notification import Notification

    owner_id, _, workspace_id = _seed_shared_workspace(workspace_db, guest_email=None)
    service = _service(workspace_db)
    invited = await _invite(service, owner_id, workspace_id, "nobody@example.com")
    assert invited.invitation_token
    with workspace_db() as db:
        assert db.scalars(select(Notification)).all() == []
        assert len(db.scalars(select(WorkspaceInvitation)).all()) == 1


async def _as(user_id, fn):
    token = verified_identity.set({"user_id": user_id, "workspace_id": "", "role": ""})
    try:
        return await fn()
    finally:
        verified_identity.reset(token)


@pytest.mark.asyncio
async def test_accept_by_id_wrong_email_denied(workspace_db):
    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    await _invite(service, owner_id, workspace_id, "guest@example.com")
    with workspace_db() as db:
        invitation_id = str(db.scalars(select(WorkspaceInvitation)).one().id)

    for rpc, req, resp in (
        (
            service.AcceptWorkspaceInvitationById,
            company_pb2.AcceptWorkspaceInvitationByIdRequest,
            None,
        ),
        (
            service.DeclineWorkspaceInvitation,
            company_pb2.DeclineWorkspaceInvitationRequest,
            None,
        ),
        (
            service.GetWorkspaceInvitation,
            company_pb2.GetWorkspaceInvitationRequest,
            None,
        ),
    ):
        context = MagicMock()
        await _as(owner_id, lambda: rpc(req(invitation_id=invitation_id), context))
        context.set_code.assert_called_with(grpc.StatusCode.PERMISSION_DENIED)
    context = MagicMock()
    await _as(
        guest_id,
        lambda: service.GetWorkspaceInvitation(
            company_pb2.GetWorkspaceInvitationRequest(invitation_id=str(uuid.uuid4())),
            context,
        ),
    )
    context.set_code.assert_called_with(grpc.StatusCode.NOT_FOUND)
    with workspace_db() as db:
        assert db.get(
            WorkspaceMembership, (uuid.UUID(owner_id), uuid.UUID(workspace_id))
        )
        assert len(db.scalars(select(WorkspaceMembership)).all()) == 1


@pytest.mark.asyncio
async def test_accept_by_id_twice_is_idempotent(workspace_db):
    from models.notification import Notification

    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    await _invite(service, owner_id, workspace_id, "guest@example.com")
    with workspace_db() as db:
        invitation_id = str(db.scalars(select(WorkspaceInvitation)).one().id)

    got = await _as(
        guest_id,
        lambda: service.GetWorkspaceInvitation(
            company_pb2.GetWorkspaceInvitationRequest(invitation_id=invitation_id),
            MagicMock(),
        ),
    )
    assert got.state == "pending"
    assert got.workspace_name == "Team"
    assert got.invited_by_email == "owner@example.com"
    for _ in range(2):
        context = MagicMock()
        accepted = await _as(
            guest_id,
            lambda: service.AcceptWorkspaceInvitationById(
                company_pb2.AcceptWorkspaceInvitationByIdRequest(
                    invitation_id=invitation_id
                ),
                context,
            ),
        )
        assert accepted.workspace.id == workspace_id
        context.set_code.assert_not_called()
    with workspace_db() as db:
        assert len(db.scalars(select(WorkspaceMembership)).all()) == 2
        rows = db.scalars(
            select(Notification).where(Notification.type == "invitation_accepted")
        ).all()
        assert len(rows) == 1
        assert str(rows[0].user_id) == owner_id
        assert rows[0].payload == {
            "invitation_id": invitation_id,
            "workspace_name": "Team",
            "member_email": "guest@example.com",
        }


@pytest.mark.asyncio
async def test_decline_notifies_owner_and_allows_reinvite(workspace_db):
    from models.notification import Notification

    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    await _invite(service, owner_id, workspace_id, "guest@example.com")
    with workspace_db() as db:
        invitation_id = str(db.scalars(select(WorkspaceInvitation)).one().id)
    for _ in range(2):  # idempotent
        context = MagicMock()
        await _as(
            guest_id,
            lambda: service.DeclineWorkspaceInvitation(
                company_pb2.DeclineWorkspaceInvitationRequest(
                    invitation_id=invitation_id
                ),
                context,
            ),
        )
        context.set_code.assert_not_called()
    with workspace_db() as db:
        assert db.scalars(select(WorkspaceInvitation)).one().declined_at is not None
        rows = db.scalars(
            select(Notification).where(Notification.type == "invitation_declined")
        ).all()
        assert len(rows) == 1 and str(rows[0].user_id) == owner_id
        assert len(db.scalars(select(WorkspaceMembership)).all()) == 1
    # A declined invitation cannot be accepted any more...
    context = MagicMock()
    await _as(
        guest_id,
        lambda: service.AcceptWorkspaceInvitationById(
            company_pb2.AcceptWorkspaceInvitationByIdRequest(
                invitation_id=invitation_id
            ),
            context,
        ),
    )
    context.set_code.assert_called_with(grpc.StatusCode.INVALID_ARGUMENT)
    # ...but the owner can invite the same email again.
    again = await _invite(service, owner_id, workspace_id, "guest@example.com")
    assert again.invitation_token
    with workspace_db() as db:
        assert len(db.scalars(select(WorkspaceInvitation)).all()) == 2


@pytest.mark.asyncio
async def test_accept_by_token_after_accept_by_id_is_idempotent(workspace_db):
    from models.notification import Notification

    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    invited = await _invite(service, owner_id, workspace_id, "guest@example.com")
    with workspace_db() as db:
        invitation_id = str(db.scalars(select(WorkspaceInvitation)).one().id)
    await _as(
        guest_id,
        lambda: service.AcceptWorkspaceInvitationById(
            company_pb2.AcceptWorkspaceInvitationByIdRequest(
                invitation_id=invitation_id
            ),
            MagicMock(),
        ),
    )
    context = MagicMock()
    via_link = await _as(
        guest_id,
        lambda: service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            context,
        ),
    )
    assert via_link.workspace.id == workspace_id
    context.set_code.assert_not_called()
    with workspace_db() as db:
        assert len(db.scalars(select(WorkspaceMembership)).all()) == 2
        assert (
            len(
                db.scalars(
                    select(Notification).where(
                        Notification.type == "invitation_accepted"
                    )
                ).all()
            )
            == 1
        )
        # Consumed but the caller is no longer a member: still rejected.
        db.delete(
            db.get(WorkspaceMembership, (uuid.UUID(guest_id), uuid.UUID(workspace_id)))
        )
        db.commit()
    context = MagicMock()
    await _as(
        guest_id,
        lambda: service.AcceptWorkspaceInvitation(
            company_pb2.AcceptWorkspaceInvitationRequest(
                invitation_token=invited.invitation_token
            ),
            context,
        ),
    )
    context.set_code.assert_called_with(grpc.StatusCode.INVALID_ARGUMENT)


async def _as_owner(owner_id, workspace_id, fn):
    token = verified_identity.set(
        {"user_id": owner_id, "workspace_id": workspace_id, "role": "owner"}
    )
    try:
        return await fn()
    finally:
        verified_identity.reset(token)


def _add_member(workspace_db, guest_id, workspace_id):
    with workspace_db() as db:
        db.add(
            WorkspaceMembership(
                user_id=uuid.UUID(guest_id),
                workspace_id=uuid.UUID(workspace_id),
                role=UserRole.viewer,
            )
        )
        db.commit()


@pytest.mark.asyncio
async def test_role_change_notifies_member(workspace_db):
    from models.notification import Notification

    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    _add_member(workspace_db, guest_id, workspace_id)
    service = _service(workspace_db)

    def update(role):
        return lambda: service.UpdateWorkspaceMember(
            company_pb2.UpdateWorkspaceMemberRequest(user_id=guest_id, role=role),
            MagicMock(),
        )

    await _as_owner(owner_id, workspace_id, update("operateur"))
    # Same role again: no extra notification.
    await _as_owner(owner_id, workspace_id, update("operateur"))
    with workspace_db() as db:
        row = db.scalars(select(Notification)).one()
        assert str(row.user_id) == guest_id
        assert row.type == "role_changed"
        assert row.payload == {"workspace_name": "Team", "role": "operateur"}


@pytest.mark.asyncio
async def test_removal_notifies_member_and_hides_workspace_rows(workspace_db):
    from grpc_services.notifications import _visible
    from models.notification import Notification

    owner_id, guest_id, workspace_id = _seed_shared_workspace(workspace_db)
    _add_member(workspace_db, guest_id, workspace_id)
    service = _service(workspace_db)
    with workspace_db() as db:
        db.add(
            Notification(
                user_id=uuid.UUID(guest_id),
                workspace_id=uuid.UUID(workspace_id),
                type="scan_completed",
                payload={},
            )
        )
        db.commit()
    removed = await _as_owner(
        owner_id,
        workspace_id,
        lambda: service.RemoveWorkspaceMember(
            company_pb2.RemoveWorkspaceMemberRequest(user_id=guest_id), MagicMock()
        ),
    )
    assert removed.success
    with workspace_db() as db:
        row = db.scalars(
            select(Notification).where(Notification.type == "removed_from_workspace")
        ).one()
        assert str(row.user_id) == guest_id
        assert str(row.workspace_id) == workspace_id
        assert row.payload == {"workspace_name": "Team"}
        visible = db.scalars(
            select(Notification).where(
                _visible(uuid.UUID(guest_id), uuid.UUID(workspace_id))
            )
        ).all()
        assert [n.type for n in visible] == ["removed_from_workspace"]


@pytest.mark.asyncio
async def test_reinvite_pending_refreshes_without_second_notification(workspace_db):
    from models.notification import Notification

    owner_id, _, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    first = await _invite(service, owner_id, workspace_id, "guest@example.com")
    second = await _invite(service, owner_id, workspace_id, "Guest@Example.com")
    assert first.invitation_token != second.invitation_token
    with workspace_db() as db:
        invitation = db.scalars(select(WorkspaceInvitation)).one()
        assert invitation.token_hash == hash_token(second.invitation_token)
        assert len(db.scalars(select(Notification)).all()) == 1


@pytest.mark.asyncio
async def test_reinvite_after_decline_creates_new_invitation(workspace_db):
    owner_id, _, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    await _invite(service, owner_id, workspace_id, "guest@example.com")
    with workspace_db() as db:
        inv = db.scalars(select(WorkspaceInvitation)).one()
        inv.declined_at = datetime.now(timezone.utc)
        db.commit()
    await _invite(service, owner_id, workspace_id, "guest@example.com")
    with workspace_db() as db:
        assert len(db.scalars(select(WorkspaceInvitation)).all()) == 2


@pytest.mark.asyncio
async def test_invite_email_failure_still_returns_token(workspace_db):
    owner_id, _, workspace_id = _seed_shared_workspace(workspace_db)
    service = _service(workspace_db)
    service.email_service.send_email.side_effect = RuntimeError("smtp down")
    res = await _invite(service, owner_id, workspace_id, "guest@example.com")
    assert res.invitation_token
    with workspace_db() as db:
        assert len(db.scalars(select(WorkspaceInvitation)).all()) == 1
