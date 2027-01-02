import uuid

import grpc
import jwt
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from unittest.mock import MagicMock, patch

import aegis.v2.auth_pb2 as auth_pb2
from config.config import JWT_SECRET
from grpc_services.auth import AuthService
from grpc_services.interceptors import AuthInterceptor
from grpc_services.utils import verified_identity
from models import (
    Base,
    Workspace,
    RefreshToken,
    TokenLedger,
    User,
    UserRole,
    WorkspaceMembership,
)
from utils.auth_utils import verify_password
from unittest.mock import AsyncMock


@pytest.fixture
def registration_db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


def register(service, email="  SOLO@Example.com  "):
    return service._register_db_sync(
        auth_pb2.RegisterRequest(
            name="Solo", email=email, password="strong-password-123"
        )
    )


def test_registration_creates_one_private_workspace_and_one_credit(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    result, code = register(service)
    assert code.name == "SUCCESS"
    access_token, refresh_token = result
    with Session(registration_db.kw["bind"]) as db:
        user = db.scalars(select(User)).one()
        company = db.scalars(select(Workspace)).one()
        membership = db.scalars(select(WorkspaceMembership)).one()
        ledger = db.scalars(select(TokenLedger)).one()
        assert user.email == "solo@example.com"
        assert verify_password("strong-password-123", user.password_hash)
        assert user.is_active and user.role == UserRole.owner
        assert (
            user.workspace_id
            == company.id
            == membership.workspace_id
            == ledger.workspace_id
        )
        assert company.owner_id == user.id == membership.user_id
        assert company.visibility == "private"
        assert membership.role == UserRole.owner
        assert company.token_balance == ledger.amount == 100
        assert ledger.scan_id is None
        assert len(db.scalars(select(RefreshToken)).all()) == 1
        assert db.scalars(select(RefreshToken)).one().user_id == user.id
        assert jwt.decode(access_token, JWT_SECRET, algorithms=["HS256"])[
            "workspace_id"
        ] == str(company.id)
        assert refresh_token


def test_duplicate_registration_does_not_grant_credit_twice(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    assert register(service)[0] is not None
    result, code = register(service, "solo@example.com")
    assert result is None and code.name == "EMAIL_EXISTS"
    with Session(registration_db.kw["bind"]) as db:
        assert len(db.scalars(select(User)).all()) == 1
        assert len(db.scalars(select(Workspace)).all()) == 1
        assert len(db.scalars(select(TokenLedger)).all()) == 1


def test_registration_rolls_back_if_ledger_insert_fails(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    engine = registration_db.kw["bind"]

    @event.listens_for(engine, "before_cursor_execute")
    def reject_ledger(_conn, _cursor, statement, _params, _context, _many):
        if statement.startswith("INSERT INTO token_ledger"):
            raise RuntimeError("ledger unavailable")

    result, code = register(service)
    assert result is None and code.name == "DB_ERROR"
    event.remove(engine, "before_cursor_execute", reject_ledger)
    with Session(engine) as db:
        assert db.scalars(select(User)).all() == []
        assert db.scalars(select(Workspace)).all() == []
        assert db.scalars(select(WorkspaceMembership)).all() == []
        assert db.scalars(select(TokenLedger)).all() == []
        assert db.scalars(select(RefreshToken)).all() == []
    assert register(service)[0] is not None


def test_login_refresh_and_switch_use_current_workspace_role(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    (initial_token, refresh_token), _ = register(service)
    initial = jwt.decode(initial_token, JWT_SECRET, algorithms=["HS256"])
    with Session(registration_db.kw["bind"]) as db:
        second = Workspace(name="Shared", visibility="shared", token_balance=0)
        db.add(second)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=uuid.UUID(initial["sub"]),
                workspace_id=second.id,
                role=UserRole.viewer,
            )
        )
        db.commit()
        second_id = second.id
    switched, code = service._switch_workspace_db_sync(
        str(initial["sub"]), str(second_id), initial["session_id"]
    )
    assert code.name == "SUCCESS"
    claims = jwt.decode(switched, JWT_SECRET, algorithms=["HS256"])
    assert claims["workspace_id"] == str(second_id)
    assert claims["role"] == "viewer"
    login, code = service._login_db_sync(
        auth_pb2.LoginRequest(email="solo@example.com", password="strong-password-123")
    )
    assert code.name == "SUCCESS"
    assert jwt.decode(login[0], JWT_SECRET, algorithms=["HS256"])[
        "workspace_id"
    ] == str(second_id)
    renewed_pair, code = service._refresh_db_sync(refresh_token)
    assert code.name == "SUCCESS"
    renewed = renewed_pair[0]
    assert jwt.decode(renewed, JWT_SECRET, algorithms=["HS256"])["role"] == "viewer"
    with Session(registration_db.kw["bind"]) as db:
        db.query(WorkspaceMembership).filter_by(workspace_id=second_id).delete()
        db.commit()
    renewed_pair, code = service._refresh_db_sync(refresh_token)
    assert code.name == "SUCCESS"
    renewed = renewed_pair[0]
    assert (
        jwt.decode(renewed, JWT_SECRET, algorithms=["HS256"])["workspace_id"]
        == initial["workspace_id"]
    )
    denied, code = service._switch_workspace_db_sync(
        str(initial["sub"]), str(second_id), initial["session_id"]
    )
    assert denied is None and code.name == "FORBIDDEN"


@pytest.mark.asyncio
async def test_old_jwt_uses_current_membership_and_rejects_removed_user(
    registration_db,
):
    service = AuthService()
    service._session_factory = registration_db
    (token, _), _ = register(service)
    claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    interceptor = AuthInterceptor()
    interceptor._session_factory = registration_db

    class Details:
        method = "/aegis.v2.ScanService/StartScan"
        invocation_metadata = [("authorization", f"Bearer {token}")]

    continuation = AsyncMock(
        return_value=MagicMock(request_streaming=False, response_streaming=False)
    )
    with Session(registration_db.kw["bind"]) as db:
        db.get(
            WorkspaceMembership,
            (uuid.UUID(claims["sub"]), uuid.UUID(claims["workspace_id"])),
        ).role = UserRole.viewer
        db.commit()
    await interceptor.intercept_service(continuation, Details())
    assert verified_identity.get()["role"] == "viewer"

    with Session(registration_db.kw["bind"]) as db:
        db.query(WorkspaceMembership).filter_by(
            user_id=uuid.UUID(claims["sub"])
        ).delete()
        db.commit()
    result = await interceptor.intercept_service(continuation, Details())
    assert verified_identity.get() is None
    assert result is not continuation.return_value


class _FakeRedis:
    """In-memory stand-in so the real session_revocation functions run."""

    def __init__(self):
        self.keys = {}

    def setex(self, key, _ttl, value):
        self.keys[key] = value

    def exists(self, key):
        return int(key in self.keys)


@pytest.mark.asyncio
async def test_switched_workspace_token_stays_bound_to_revocable_session(
    registration_db,
):
    service = AuthService()
    service._session_factory = registration_db
    register(service)
    (login_token, _, _device), code = service._login_db_sync(
        auth_pb2.LoginRequest(email="solo@example.com", password="strong-password-123")
    )
    assert code.name == "SUCCESS"
    login_claims = jwt.decode(login_token, JWT_SECRET, algorithms=["HS256"])
    session_id = login_claims["session_id"]
    assert session_id
    with Session(registration_db.kw["bind"]) as db:
        shared = Workspace(name="Team", visibility="shared", token_balance=0)
        db.add(shared)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=uuid.UUID(login_claims["sub"]),
                workspace_id=shared.id,
                role=UserRole.viewer,
            )
        )
        db.commit()
        shared_id = str(shared.id)

    interceptor = AuthInterceptor()
    interceptor._session_factory = registration_db
    continuation = AsyncMock(
        return_value=MagicMock(request_streaming=False, response_streaming=False)
    )

    def details(token):
        return MagicMock(
            method="/aegis.v2.AuthService/SwitchWorkspace",
            invocation_metadata=[("authorization", f"Bearer {token}")],
        )

    fake_redis = _FakeRedis()
    with patch("services.session_revocation._redis_client", return_value=fake_redis):
        await interceptor.intercept_service(continuation, details(login_token))
        assert verified_identity.get()["session_id"] == session_id
        response = await service.SwitchWorkspace(
            auth_pb2.SwitchWorkspaceRequest(workspace_id=shared_id), MagicMock()
        )
        switched = response.access_token
        switched_claims = jwt.decode(switched, JWT_SECRET, algorithms=["HS256"])
        assert switched_claims["workspace_id"] == shared_id
        assert switched_claims["session_id"] == session_id

        # The switched token resolves to the same session (so it is "current").
        await interceptor.intercept_service(continuation, details(switched))
        assert verified_identity.get()["session_id"] == session_id

        revoke_code = service._revoke_session_db_sync(login_claims["sub"], session_id)
        assert revoke_code.name == "SUCCESS"

        result = await interceptor.intercept_service(continuation, details(switched))
        assert verified_identity.get() is None
        assert result is not continuation.return_value

    # Even if Redis lost the mark, a revoked session cannot mint new tokens.
    denied, code = service._switch_workspace_db_sync(
        login_claims["sub"], shared_id, session_id
    )
    assert denied is None and code.name == "FORBIDDEN"


def test_switch_workspace_rejects_sessionless_or_foreign_session(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    (token, _), _ = register(service)
    claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    for bad_session in (None, "not-a-uuid", str(uuid.uuid4())):
        denied, code = service._switch_workspace_db_sync(
            claims["sub"], claims["workspace_id"], bad_session
        )
        assert denied is None and code.name == "FORBIDDEN"


@pytest.mark.asyncio
async def test_get_me_reports_workspace_from_access_token(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    (token, _), _ = register(service)
    claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    with Session(registration_db.kw["bind"]) as db:
        shared = Workspace(name="Team", visibility="shared", token_balance=0)
        db.add(shared)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=uuid.UUID(claims["sub"]),
                workspace_id=shared.id,
                role=UserRole.viewer,
            )
        )
        db.commit()
        shared_id = str(shared.id)
    service._switch_workspace_db_sync(claims["sub"], shared_id, claims["session_id"])
    identity_token = verified_identity.set(
        {
            "user_id": claims["sub"],
            "workspace_id": claims["workspace_id"],
            "role": "owner",
        }
    )
    try:
        response = await service.GetMe(auth_pb2.GetMeRequest(), MagicMock())
    finally:
        verified_identity.reset(identity_token)
    assert response.workspace_id == claims["workspace_id"]
    assert response.role == "owner"
    assert response.workspace_visibility == "private"


@pytest.mark.asyncio
async def test_register_rejects_invalid_input_without_writing(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    context = MagicMock()
    response = await service.Register(
        auth_pb2.RegisterRequest(name="Solo", email="invalid", password="short"),
        context,
    )
    assert response.access_token == ""
    context.set_code.assert_called_with(grpc.StatusCode.INVALID_ARGUMENT)
    with Session(registration_db.kw["bind"]) as db:
        assert db.scalars(select(User)).all() == []


@pytest.mark.asyncio
async def test_register_reports_duplicate_email(registration_db):
    service = AuthService()
    service._session_factory = registration_db
    request = auth_pb2.RegisterRequest(
        name="Solo", email="solo@example.com", password="strong-password-123"
    )
    assert (await service.Register(request, MagicMock())).access_token
    context = MagicMock()
    assert (await service.Register(request, context)).access_token == ""
    context.set_code.assert_called_with(grpc.StatusCode.ALREADY_EXISTS)
