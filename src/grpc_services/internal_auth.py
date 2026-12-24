import logging
import asyncio
import aegis.v2.internal_auth_pb2 as internal_auth_pb2
import aegis.v2.internal_auth_pb2_grpc as internal_auth_pb2_grpc
from config.db import get_db_connection
from services.registry_credentials import redeem_registry_credential
from utils.token_utils import hash_token, is_valid_agent_token_format

logger = logging.getLogger(__name__)


class InternalAuthService(internal_auth_pb2_grpc.InternalAuthServiceServicer):
    """gRPC service for verifying agent deployment tokens. Caching is handled by the API Gateway."""

    def _verify_token_db_sync(self, token: str) -> str:
        """Synchronously verifies an agent token and returns the workspace_id."""
        if not is_valid_agent_token_format(token):
            return None

        conn = None
        try:
            token_hash = hash_token(token)
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute(
                "SELECT id FROM workspaces WHERE deployment_token = %s AND deployment_token_expires_at > NOW()",
                (token_hash,),
            )
            row = cur.fetchone()
            cur.close()
            if row:
                return str(row[0])
            return None
        except Exception as e:
            logger.error(f"Database error during token verification: {e}")
            return None
        finally:
            if conn:
                conn.close()

    async def VerifyToken(
        self, request: internal_auth_pb2.VerifyTokenRequest, context
    ) -> internal_auth_pb2.VerifyTokenResponse:
        """gRPC handler for token verification."""
        workspace_id = await asyncio.to_thread(
            self._verify_token_db_sync, request.token
        )

        if not workspace_id:
            return internal_auth_pb2.VerifyTokenResponse(valid=False, tenant_id="")

        return internal_auth_pb2.VerifyTokenResponse(valid=True, tenant_id=workspace_id)

    async def RedeemRegistryCredential(
        self, request: internal_auth_pb2.RedeemRegistryCredentialRequest, context
    ) -> internal_auth_pb2.RedeemRegistryCredentialResponse:
        """gRPC handler for redeeming a short-lived registry credential by ref."""
        credential = await asyncio.to_thread(redeem_registry_credential, request.ref)
        if not credential:
            return internal_auth_pb2.RedeemRegistryCredentialResponse(found=False)
        return internal_auth_pb2.RedeemRegistryCredentialResponse(
            found=True, **credential
        )
