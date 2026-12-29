import pytest
import jwt
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from unittest.mock import AsyncMock, patch
from config.config import JWT_SECRET
from grpc_services.interceptors import AuthInterceptor
from grpc_services.utils import verified_identity


class MockHandlerCallDetails:
    def __init__(self, metadata, method="/aegis.v2.ScanService/StartScan"):
        self.invocation_metadata = metadata
        self.method = method


@pytest.mark.asyncio
async def test_mfa_challenge_token_rejected_on_protected_route():
    verified_identity.set(None)
    interceptor = AuthInterceptor()
    user_id = str(uuid4())
    workspace_id = str(uuid4())
    token = jwt.encode(
        {
            "sub": user_id,
            "workspace_id": workspace_id,
            "typ": "mfa_challenge",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=2),
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    metadata = [("authorization", f"Bearer {token}")]
    handler_details = MockHandlerCallDetails(metadata)

    continuation = AsyncMock()
    with patch.object(
        interceptor,
        "_resolve_identity",
        return_value={
            "user_id": user_id,
            "workspace_id": workspace_id,
            "role": "admin",
        },
    ):
        await interceptor.intercept_service(continuation, handler_details)

    continuation.assert_called_once_with(handler_details)
    assert verified_identity.get() is None


@pytest.mark.asyncio
async def test_verify_totp_login_is_public():
    """The second login step carries the mfa_token in the body, not a bearer."""
    interceptor = AuthInterceptor()
    continuation = AsyncMock(return_value="handler")
    details = MockHandlerCallDetails([], method="/aegis.v2.AuthService/VerifyTotpLogin")

    result = await interceptor.intercept_service(continuation, details)

    continuation.assert_awaited_once()
    assert result == "handler"
