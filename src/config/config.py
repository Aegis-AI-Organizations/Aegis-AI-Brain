import logging
import os
import sys
from urllib.parse import urlparse

TEMPORAL_HOST = os.getenv("TEMPORAL_HOST", "localhost:7233")
TEMPORAL_NAMESPACE = os.getenv("TEMPORAL_NAMESPACE", "default")
GRPC_PORT = os.getenv("GRPC_PORT", "50051")
BRAIN_TASK_QUEUE = os.getenv("BRAIN_TASK_QUEUE", "BRAIN_TASK_QUEUE")
DEPLOYER_TASK_QUEUE = os.getenv("DEPLOYER_TASK_QUEUE", "DEPLOYER_TASK_QUEUE")
GRAPH_PENTEST_TASK_QUEUE = os.getenv("GRAPH_PENTEST_TASK_QUEUE", "PENTEST_TASK_QUEUE")
CREWAI_TASK_QUEUE = os.getenv("CREWAI_TASK_QUEUE", "CREWAI_TASK_QUEUE")

# Token balance below which workspace owners get a "low balance" notification.
LOW_BALANCE_THRESHOLD = int(os.getenv("LOW_BALANCE_THRESHOLD", "50"))

# Proof-schema enforcement at Brain ingestion.
# Default false: the Brain keeps its contract §6 behaviour (reject a
# non-conforming finding and continue). When true (reference scenario), a
# worker report that violates schemas/finding.schema.json fails the scan.
FINDINGS_SCHEMA_STRICT = os.getenv("FINDINGS_SCHEMA_STRICT", "false").lower() == "true"

# CrewAI orchestration policy
# When CREWAI_REQUIRED is true, a missing/failed CrewAI run makes the whole scan
# fail instead of degrading to best-effort. Kept false by default so prod/dev
# tolerate a cold or absent CrewAI worker; the E2E reference scenario sets it to
# true so a "successful" scan always proves the AI produced something.
CREWAI_REQUIRED = os.getenv("CREWAI_REQUIRED", "false").lower() == "true"
# Schedule-to-start budget (seconds) for the CrewAI activity. Brain enqueues
# without checking for pollers, so this must cover KEDA scaling crewai-worker
# from zero: queue polling, pod scheduling, image pull and worker startup.
CREWAI_SCHEDULE_TO_START_TIMEOUT_SECONDS = int(
    os.getenv("CREWAI_SCHEDULE_TO_START_TIMEOUT_SECONDS", "300")
)

# gRPC TLS Configuration
TLS_ENABLE = os.getenv("BRAIN_TLS_ENABLE", "false").lower() == "true"
TLS_CA_CERT = os.getenv("BRAIN_TLS_CA_CERT", "/etc/brain/certs/ca.crt")
TLS_SERVER_CERT = os.getenv("BRAIN_TLS_SERVER_CERT", "/etc/brain/certs/tls.crt")
TLS_SERVER_KEY = os.getenv("BRAIN_TLS_SERVER_KEY", "/etc/brain/certs/tls.key")

# Database Configuration
_DB_HOST_ENV = os.getenv("DB_HOST", "localhost:5432")
DB_HOST = _DB_HOST_ENV
DB_PORT = "5432"

if _DB_HOST_ENV and ":" in _DB_HOST_ENV:
    DB_HOST, DB_PORT = _DB_HOST_ENV.split(":", 1)

DB_NAME = os.getenv("POSTGRES_DB", "aegis_db")
DB_USER = os.getenv("POSTGRES_USER", "aegis_admin")
DB_PASSWORD = os.getenv("POSTGRES_PASSWORD")

# Redis Configuration
_REDIS_HOST_ENV = os.getenv("REDIS_HOST", "localhost:6379")
REDIS_HOST = _REDIS_HOST_ENV
REDIS_PORT = "6379"
if ":" in _REDIS_HOST_ENV:
    REDIS_HOST, REDIS_PORT = _REDIS_HOST_ENV.split(":", 1)
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD")

# SQL Engine Debugging
SQLALCHEMY_ECHO = os.getenv("SQLALCHEMY_ECHO", "False").lower() == "true"

# Authentication
JWT_SECRET = os.getenv("JWT_SECRET")
TOTP_ENCRYPTION_KEY = os.getenv("TOTP_ENCRYPTION_KEY")

# WebAuthn (passkeys). RP ID and origins are tied to the public domain.
WEBAUTHN_RP_ID = os.getenv("WEBAUTHN_RP_ID")
WEBAUTHN_RP_NAME = os.getenv("WEBAUTHN_RP_NAME", "Aegis AI")
_WEBAUTHN_ORIGINS_ENV = os.getenv("WEBAUTHN_ORIGINS", "")
WEBAUTHN_ORIGINS = [o.strip() for o in _WEBAUTHN_ORIGINS_ENV.split(",") if o.strip()]

# MinIO Configuration
MINIO_ENDPOINT = os.getenv("MINIO_ENDPOINT", "minio:9000")
MINIO_ACCESS_KEY = os.getenv("MINIO_ACCESS_KEY", "minioadmin")
MINIO_SECRET_KEY = os.getenv("MINIO_SECRET_KEY", "minioadmin")
MINIO_SECURE = os.getenv("MINIO_SECURE", "false").lower() == "true"
MINIO_INGEST_BUCKET = os.getenv("MINIO_INGEST_BUCKET", "aegis-ingest")
MINIO_BUCKET = os.getenv("MINIO_BUCKET", "aegis-telemetry")
MINIO_EXTERNAL_ENDPOINT = os.getenv("MINIO_EXTERNAL_ENDPOINT", "storage.aegis-ai.fr")
MINIO_EXTERNAL_SECURE = os.getenv("MINIO_EXTERNAL_SECURE", "true").lower() == "true"

# Neo4j Configuration
NEO4J_URL = os.getenv(
    "NEO4J_URL", "http://aegis-neo4j-mvp.aegis-system.svc.cluster.local:7474"
)
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "neo4j_password")
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE", "neo4j")

# Onboarding email configuration
ONBOARDING_EMAIL_ENABLED = (
    os.getenv("ONBOARDING_EMAIL_ENABLED", "false").lower() == "true"
)
PASSWORD_RESET_TTL_HOURS = int(os.getenv("PASSWORD_RESET_TTL_HOURS", "1"))
SMTP_HOST = os.getenv("SMTP_HOST", "localhost")
SMTP_PORT = int(os.getenv("SMTP_PORT", "1025"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "false").lower() == "true"
SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", "onboarding@aegis-ai.local")
FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "http://localhost")
AEGIS_EMAIL_API_KEY = os.getenv("AEGIS_EMAIL_API_KEY", "")
AEGIS_EMAIL_API_URL = os.getenv("AEGIS_EMAIL_API_URL", "https://api.resend.com/emails")

# Optional MaxMind GeoLite2 City database for approximate login location.
# Unset or missing file => geo lookups return None (no error).
GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH")


def validate_webauthn_config(rp_id: str, origins: list[str]) -> None:
    """Production-only check: every origin must be https and on the RP ID host
    (or one of its subdomains). A mismatch would break every passkey."""
    rp_id = (rp_id or "").lower()
    for origin in origins:
        parsed = urlparse(origin)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https":
            raise RuntimeError(
                f"WEBAUTHN_ORIGINS entry {origin!r} must use https in production."
            )
        if not rp_id or not (host == rp_id or host.endswith("." + rp_id)):
            raise RuntimeError(
                f"WEBAUTHN_ORIGINS entry {origin!r} must match WEBAUTHN_RP_ID "
                f"{rp_id!r} or be one of its subdomains."
            )


def _is_lower_env() -> bool:
    _ENV = os.getenv("ENV", "").lower()
    _DEBUG = os.getenv("DEBUG", "").lower() == "true"
    _CI = os.getenv("CI", "").lower() == "true"
    _TESTING = "pytest" in os.getenv("PYTEST_CURRENT_TEST", "") or _CI
    # PYTEST_CURRENT_TEST is unset while pytest imports modules at collection
    # time, hence the sys.modules check.
    return _ENV == "dev" or _DEBUG or _TESTING or "pytest" in sys.modules


# In production, we strictly require JWT_SECRET for security.
if not JWT_SECRET:
    _ENV = os.getenv("ENV", "").lower()
    _DEBUG = os.getenv("DEBUG", "").lower() == "true"
    _CI = os.getenv("CI", "").lower() == "true"
    _TESTING = "pytest" in os.getenv("PYTEST_CURRENT_TEST", "") or _CI

    if _ENV == "dev" or _DEBUG or _TESTING:
        # Developers should set this in their .env file (see .env.example)
        # We only allow it to be missing here if we are in a lower environment.
        JWT_SECRET = "insecure-dev-secret-only"
        logging.getLogger(__name__).warning(
            "JWT_SECRET not set. Using default insecure secret for development."
        )
    else:
        raise RuntimeError("JWT_SECRET must be set in production environments.")

# In production, we strictly require TOTP_ENCRYPTION_KEY for security.
if not TOTP_ENCRYPTION_KEY:
    _ENV = os.getenv("ENV", "").lower()
    _DEBUG = os.getenv("DEBUG", "").lower() == "true"
    _CI = os.getenv("CI", "").lower() == "true"
    _TESTING = "pytest" in os.getenv("PYTEST_CURRENT_TEST", "") or _CI

    if _ENV == "dev" or _DEBUG or _TESTING:
        # Developers should set this in their .env file (see .env.example)
        # We only allow it to be missing here if we are in a lower environment.
        TOTP_ENCRYPTION_KEY = "lF8BS1CIEsXITw13JvAXp5nOG5sCAKlggK_Mq7emo7g="
        logging.getLogger(__name__).warning(
            "TOTP_ENCRYPTION_KEY not set. Using default insecure secret for development."
        )
    else:
        raise RuntimeError(
            "TOTP_ENCRYPTION_KEY must be set in production environments."
        )

# In production, the WebAuthn relying party must be configured explicitly: a wrong
# default would silently break every passkey after a domain change.
if not WEBAUTHN_RP_ID or not WEBAUTHN_ORIGINS:
    _ENV = os.getenv("ENV", "").lower()
    _DEBUG = os.getenv("DEBUG", "").lower() == "true"
    _CI = os.getenv("CI", "").lower() == "true"
    _TESTING = "pytest" in os.getenv("PYTEST_CURRENT_TEST", "") or _CI

    if _ENV == "dev" or _DEBUG or _TESTING:
        WEBAUTHN_RP_ID = WEBAUTHN_RP_ID or "localhost"
        WEBAUTHN_ORIGINS = WEBAUTHN_ORIGINS or [
            "http://localhost:3000",
            "http://localhost",
        ]
    else:
        raise RuntimeError(
            "WEBAUTHN_RP_ID and WEBAUTHN_ORIGINS must be set in production environments."
        )

if not _is_lower_env():
    validate_webauthn_config(WEBAUTHN_RP_ID, WEBAUTHN_ORIGINS)
    if len(JWT_SECRET) < 32:
        # Warn only: the current production secret may be short and raising
        # would cause an outage.
        logging.getLogger(__name__).warning(
            "JWT_SECRET is shorter than 32 characters; rotate it to a stronger value."
        )
