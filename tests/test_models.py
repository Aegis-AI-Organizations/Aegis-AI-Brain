import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from models import (
    Base,
    Workspace,
    User,
    UserActivationStatus,
    UserRole,
    OnboardingInvitation,
    RefreshToken,
    License,
    Scan,
    Vulnerability,
    Evidence,
    Notification,
    WorkspaceInvitation,
)
from datetime import datetime, timedelta, UTC
import uuid


@pytest.fixture
def db_session():
    """In-memory SQLite session for testing models."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def test_company_creation(db_session: Session):
    """Tests the Workspace model creation and its basic fields."""
    name = "Test Corporation"
    logo = "https://example.com/logo.png"

    company = Workspace(name=name, logo_url=logo)
    db_session.add(company)
    db_session.commit()

    assert company.id is not None
    assert isinstance(company.id, uuid.UUID)
    assert company.name == name
    assert company.logo_url == logo
    assert company.is_active is True
    assert isinstance(company.created_at, datetime)


def test_user_creation_and_role_enum(db_session: Session):
    """Tests the User model, including the role enum and default fields."""
    email = "admin@example.com"
    pwd_hash = "mock_hash_123"

    user = User(email=email, password_hash=pwd_hash, role=UserRole.superadmin)
    db_session.add(user)
    db_session.commit()

    assert user.id is not None
    assert user.email == email
    assert user.password_hash == pwd_hash
    assert user.role == UserRole.superadmin
    assert user.is_active is True
    assert user.activation_status == UserActivationStatus.active


def test_company_user_relationships(db_session: Session):
    """Tests complex relationships between companies and users (owner/members)."""
    owner = User(email="owner@test.com", password_hash="hash", role=UserRole.owner)
    db_session.add(owner)
    db_session.commit()

    company = Workspace(name="Linked Corp", owner_id=owner.id)
    db_session.add(company)
    db_session.commit()

    owner.workspace_id = company.id

    member = User(
        email="member@test.com",
        password_hash="hash",
        role=UserRole.viewer,
        workspace_id=company.id,
    )
    db_session.add(member)

    db_session.commit()

    db_session.refresh(company)
    db_session.refresh(owner)

    assert company.owner_id == owner.id
    assert owner.owned_workspace == [company]

    assert len(company.members) == 2
    assert owner in company.members
    assert member in company.members


def test_refresh_token(db_session: Session):
    """Tests the RefreshToken model and its relationship to a user."""
    user = User(email="user@test.com", password_hash="hash")
    expires = datetime.now(UTC) + timedelta(days=7)
    token = RefreshToken(user=user, token_hash="token_hash_abc", expires_at=expires)

    db_session.add_all([user, token])
    db_session.commit()

    assert token.user_id == user.id
    assert token.user == user
    assert user.refresh_tokens == [token]
    assert token.revoked is False


def test_onboarding_invitation(db_session: Session):
    """Tests first-login invitation persistence and relationship to a user."""
    user = User(email="invitee@test.com", password_hash="hash")
    expires = datetime.now(UTC) + timedelta(hours=72)
    invitation = OnboardingInvitation(
        user=user,
        token_hash="invitation_hash_abc",
        expires_at=expires,
    )

    db_session.add_all([user, invitation])
    db_session.commit()

    assert invitation.user_id == user.id
    assert invitation.user == user
    assert user.onboarding_invitations == [invitation]
    assert invitation.is_used is False
    assert invitation.is_expired is False


def test_scan_vulnerability_evidence_chain(db_session: Session):
    """Tests the full chain of scans, vulnerabilities, and evidences."""
    scan = Scan(temporal_workflow_id="wf-99", target_image="vuln-app:latest")

    vuln = Vulnerability(
        scan=scan, vuln_type="XSS", severity="MEDIUM", description="Reflected XSS found"
    )

    evidence = Evidence(
        vulnerability=vuln,
        payload_used="<script>alert(1)</script>",
        loot_data={"found": True},
    )

    db_session.add_all([scan, vuln, evidence])
    db_session.commit()

    assert len(scan.vulnerabilities) == 1
    assert scan.vulnerabilities[0] == vuln

    assert len(vuln.evidences) == 1
    assert vuln.evidences[0] == evidence
    assert evidence.vulnerability == vuln

    assert evidence.loot_data == {"found": True}
    assert vuln.scan_id == scan.id


def test_license_model(db_session: Session):
    """Tests the basic License model."""
    license_name = "Enterprise v1"
    lic = License(name=license_name)

    db_session.add(lic)
    db_session.commit()

    assert lic.id is not None
    assert lic.name == license_name
    assert lic.license_status == "active"


def test_password_reset_token_is_expired_and_is_used():
    from models.password_reset_token import PasswordResetToken

    token = PasswordResetToken(
        user_id=uuid.uuid4(),
        token_hash="h",
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    assert token.is_expired is True
    assert token.is_used is False
    token.used_at = datetime.now(UTC)
    assert token.is_used is True


def test_notification_and_declined_invitation(db_session: Session):
    """Notifications persist with JSON payload; invitations record declined_at."""
    workspace = Workspace(name="Notif Co")
    user = User(email="notif@test.com", password_hash="hash")
    db_session.add_all([workspace, user])
    db_session.commit()

    notification = Notification(
        user_id=user.id,
        workspace_id=workspace.id,
        type="invitation_declined",
        payload={"email": "x@test.com"},
    )
    declined_at = datetime.now(UTC)
    invitation = WorkspaceInvitation(
        workspace_id=workspace.id,
        email="x@test.com",
        role=UserRole.admin,
        token_hash="decl_hash",
        expires_at=declined_at + timedelta(hours=1),
        invited_by=user.id,
        declined_at=declined_at,
    )
    db_session.add_all([notification, invitation])
    db_session.commit()
    db_session.expire_all()

    assert notification.id is not None
    assert notification.read_at is None
    assert notification.payload == {"email": "x@test.com"}
    assert notification.created_at is not None
    assert invitation.declined_at is not None
