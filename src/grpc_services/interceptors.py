import asyncio
import grpc
import jwt
import logging
from uuid import UUID
from config.config import JWT_SECRET
from config.db import get_session_factory
from grpc_services.utils import verified_identity
from models.user import User, UserRole
from models.workspace_membership import WorkspaceMembership
from services.session_revocation import is_session_revoked

logger = logging.getLogger("aegis_brain_auth")


class AuthInterceptor(grpc.aio.ServerInterceptor):
    """gRPC interceptor for JWT validation and verified identity injection."""

    _PUBLIC_METHODS = {
        "/aegis.v2.AuthService/Register",
        "/aegis.v2.AuthService/Login",
        "/aegis.v2.AuthService/VerifyTotpLogin",
        "/aegis.v2.AuthService/StartPasskeyLogin",
        "/aegis.v2.AuthService/FinishPasskeyLogin",
        "/aegis.v2.AuthService/RequestSecurityRecovery",
        "/aegis.v2.AuthService/GetSecurityRecovery",
        "/aegis.v2.AuthService/CancelSecurityRecovery",
        "/aegis.v2.AuthService/CompleteSecurityRecovery",
        "/aegis.v2.AuthService/Refresh",
        "/aegis.v2.AuthService/Logout",
        "/aegis.v2.AuthService/SetupPassword",
        "/aegis.v2.PingService/Ping",
        "/aegis.v2.ScanService/UpdateScanStatus",
        "/aegis.v2.InternalAuthService/VerifyToken",
        "/aegis.v2.InternalAuthService/RedeemRegistryCredential",
        "/aegis.v2.AgentService/RegisterAgent",
        "/aegis.v2.AgentService/UpdateAgentStatus",
        "/aegis.v2.AgentService/GetUploadLink",
        "/aegis.v2.AgentService/VerifyAgentSecret",
    }

    def _resolve_identity(self, payload):
        try:
            user_id = UUID(payload["sub"])
            workspace_id = UUID(payload["workspace_id"])
            with (
                getattr(self, "_session_factory", None) or get_session_factory()
            )() as db:
                user = db.get(User, user_id)
                if not user or not user.is_active:
                    return None
                session_id = payload.get("session_id")
                if session_id and is_session_revoked(session_id):
                    return None
                if (
                    user.role
                    in {
                        UserRole.superadmin,
                        UserRole.admin,
                        UserRole.billing_aegis,
                        UserRole.technicien,
                        UserRole.support,
                        UserRole.commercial,
                    }
                    and user.workspace_id is None
                ):
                    return {
                        "user_id": str(user_id),
                        "workspace_id": str(workspace_id),
                        "role": user.role.value,
                        "session_id": session_id,
                    }
                membership = db.get(WorkspaceMembership, (user_id, workspace_id))
                if membership:
                    return {
                        "user_id": str(user_id),
                        "workspace_id": str(workspace_id),
                        "role": membership.role.value,
                        "session_id": session_id,
                    }
        except (KeyError, ValueError, TypeError):
            return None
        return None

    @staticmethod
    def _unauthenticated_abort_message():
        return "Missing or invalid bearer token"

    def _build_unauthenticated_handler(self, handler):
        async def unary_unary(request, context):
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED,
                self._unauthenticated_abort_message(),
            )

        async def unary_stream(request, context):
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED,
                self._unauthenticated_abort_message(),
            )
            if False:
                yield None

        async def stream_unary(request_iterator, context):
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED,
                self._unauthenticated_abort_message(),
            )

        async def stream_stream(request_iterator, context):
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED,
                self._unauthenticated_abort_message(),
            )
            if False:
                yield None

        if handler.request_streaming and handler.response_streaming:
            return grpc.stream_stream_rpc_method_handler(
                stream_stream,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        if handler.request_streaming:
            return grpc.stream_unary_rpc_method_handler(
                stream_unary,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        if handler.response_streaming:
            return grpc.unary_stream_rpc_method_handler(
                unary_stream,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        return grpc.unary_unary_rpc_method_handler(
            unary_unary,
            request_deserializer=handler.request_deserializer,
            response_serializer=handler.response_serializer,
        )

    async def intercept_service(self, continuation, handler_call_details):
        verified_identity.set(None)
        metadata = dict(handler_call_details.invocation_metadata)
        auth_header = metadata.get("authorization") or metadata.get("Authorization", "")
        method = handler_call_details.method
        is_authenticated = False

        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1]
            if token:
                try:
                    payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
                    if payload.get("typ") == "mfa_challenge":
                        logger.warning(
                            "Rejected mfa_challenge token presented as a bearer token."
                        )
                    else:
                        identity = None
                        if payload.get("sub") and payload.get("workspace_id"):
                            identity = await asyncio.to_thread(
                                self._resolve_identity, payload
                            )
                        if identity:
                            verified_identity.set(identity)
                            is_authenticated = True
                            logger.debug(
                                f"Identity verified for user: {identity['user_id']}"
                            )
                        else:
                            logger.warning("JWT missing required identity claims.")
                except jwt.ExpiredSignatureError:
                    logger.warning("Expired JWT token received.")
                except jwt.InvalidTokenError as e:
                    logger.warning(f"Invalid JWT token received: {e}")
                except Exception:
                    logger.exception("Failed to verify workspace membership")

        handler = await continuation(handler_call_details)
        if handler is None:
            return None

        if method in self._PUBLIC_METHODS or is_authenticated:
            return handler

        logger.warning(f"Unauthenticated access denied for method: {method}")
        return self._build_unauthenticated_handler(handler)
