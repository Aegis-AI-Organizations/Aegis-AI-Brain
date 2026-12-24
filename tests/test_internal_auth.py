import uuid

import pytest
from unittest.mock import MagicMock, patch

import aegis.v2.internal_auth_pb2 as internal_auth_pb2

from grpc_services.internal_auth import InternalAuthService
from utils.token_utils import hash_token

VALID_AGENT_TOKEN = "ag_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg"


def test_verify_token_success():
    """Valid active token returns the associated workspace_id."""
    service = InternalAuthService()
    mock_conn = MagicMock()
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = ("company-abc",)

    with patch("grpc_services.internal_auth.get_db_connection", return_value=mock_conn):
        result = service._verify_token_db_sync(VALID_AGENT_TOKEN)

    assert result == "company-abc"
    mock_cursor.execute.assert_called_once_with(
        "SELECT id FROM workspaces WHERE deployment_token = %s AND deployment_token_expires_at > NOW()",
        (hash_token(VALID_AGENT_TOKEN),),
    )
    mock_conn.close.assert_called_once()


def test_verify_token_not_found():
    """Unknown or inactive token returns None."""
    service = InternalAuthService()
    mock_conn = MagicMock()
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = None

    with patch("grpc_services.internal_auth.get_db_connection", return_value=mock_conn):
        result = service._verify_token_db_sync(VALID_AGENT_TOKEN)

    assert result is None
    mock_conn.close.assert_called_once()


def test_verify_token_rejects_expired_token():
    """The query filters on deployment_token_expires_at, so an expired token matches no row."""
    service = InternalAuthService()
    mock_conn = MagicMock()
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = None

    with patch("grpc_services.internal_auth.get_db_connection", return_value=mock_conn):
        result = service._verify_token_db_sync(VALID_AGENT_TOKEN)

    assert result is None
    executed_sql = mock_cursor.execute.call_args[0][0]
    assert "deployment_token_expires_at > NOW()" in executed_sql


def test_verify_token_accepts_unexpired_token():
    """A token whose expiry is still in the future resolves to its workspace."""
    service = InternalAuthService()
    mock_conn = MagicMock()
    mock_cursor = mock_conn.cursor.return_value
    workspace_id = str(uuid.uuid4())
    mock_cursor.fetchone.return_value = (workspace_id,)

    with patch("grpc_services.internal_auth.get_db_connection", return_value=mock_conn):
        result = service._verify_token_db_sync(VALID_AGENT_TOKEN)

    assert result is not None
    assert result == workspace_id
    executed_sql = mock_cursor.execute.call_args[0][0]
    assert "deployment_token_expires_at > NOW()" in executed_sql


def test_verify_token_db_exception():
    """DB error returns None gracefully (does not raise)."""
    service = InternalAuthService()

    with patch(
        "grpc_services.internal_auth.get_db_connection",
        side_effect=Exception("DB connection failed"),
    ):
        result = service._verify_token_db_sync(VALID_AGENT_TOKEN)

    assert result is None


def test_verify_token_invalid_format_skips_database():
    """Invalid token formats fail before DB lookup."""
    service = InternalAuthService()

    with patch("grpc_services.internal_auth.get_db_connection") as mock_get_db:
        result = service._verify_token_db_sync("ag_too-short")

    assert result is None
    mock_get_db.assert_not_called()


@pytest.mark.asyncio
async def test_redeem_registry_credential_found():
    service = InternalAuthService()
    with patch(
        "grpc_services.internal_auth.redeem_registry_credential",
        return_value={
            "host": "registry.example.com",
            "username": "bot",
            "password": "hunter2",
        },
    ):
        response = await service.RedeemRegistryCredential(
            internal_auth_pb2.RedeemRegistryCredentialRequest(ref="scan-123"), None
        )
    assert response.found is True
    assert response.host == "registry.example.com"
    assert response.username == "bot"
    assert response.password == "hunter2"


@pytest.mark.asyncio
async def test_redeem_registry_credential_not_found():
    service = InternalAuthService()
    with patch(
        "grpc_services.internal_auth.redeem_registry_credential", return_value=None
    ):
        response = await service.RedeemRegistryCredential(
            internal_auth_pb2.RedeemRegistryCredentialRequest(ref="scan-123"), None
        )
    assert response.found is False
