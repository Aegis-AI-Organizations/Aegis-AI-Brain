import logging
import asyncio
import grpc

from sqlalchemy.exc import IntegrityError

import aegis.v2.billing_pb2 as billing_pb2
import aegis.v2.billing_pb2_grpc as billing_pb2_grpc
from config.db import get_session_factory
from models.workspace import Workspace
from models.token_ledger import TokenLedger
from grpc_services.utils import with_identity
from services.notifications import notify_low_balance

logger = logging.getLogger(__name__)

# Pricing Matrix as per Step 3 requirements
PRICING_MATRIX = {"IP": 1, "API": 3, "WEBAPP": 5}
TOKEN_ADJUSTMENT_ROLES = {"superadmin", "billing_aegis"}
TOKEN_CONSUMPTION_ROLES = {"superadmin", "admin", "owner", "operateur", "billing_aegis"}
MAX_LEDGER_REASON_LENGTH = 255


class BillingService(billing_pb2_grpc.BillingServiceServicer):
    """BillingService handles token balance and ledger management."""

    def __init__(self):
        self._session_factory = None

    @property
    def session_factory(self):
        if self._session_factory is None:
            self._session_factory = get_session_factory()
        return self._session_factory

    def _get_balance_db_sync(self, workspace_id: str):
        with self.session_factory() as db:
            company = db.query(Workspace).filter(Workspace.id == workspace_id).first()
            if not company:
                return None
            return company.token_balance

    @with_identity(verified_only=True)
    async def GetBalance(
        self, request: billing_pb2.GetBalanceRequest, context, identity
    ) -> billing_pb2.GetBalanceResponse:
        # RBAC: Owners/Viewers can only see their own balance, admins can see any
        if identity["role"] not in ["superadmin", "admin", "commercial"]:
            if str(identity.get("workspace_id")) != request.workspace_id:
                context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                return billing_pb2.GetBalanceResponse()

        balance = await asyncio.to_thread(
            self._get_balance_db_sync, request.workspace_id
        )
        if balance is None:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("Company not found")
            return billing_pb2.GetBalanceResponse()

        return billing_pb2.GetBalanceResponse(
            workspace_id=request.workspace_id, balance=balance
        )

    def _get_ledger_db_sync(self, workspace_id: str, limit: int, offset: int):
        with self.session_factory() as db:
            query = db.query(TokenLedger).filter(
                TokenLedger.workspace_id == workspace_id
            )
            total = query.count()
            entries = (
                query.order_by(TokenLedger.created_at.desc())
                .limit(limit)
                .offset(offset)
                .all()
            )
            return entries, total

    @with_identity(verified_only=True)
    async def GetLedger(
        self, request: billing_pb2.GetLedgerRequest, context, identity
    ) -> billing_pb2.GetLedgerResponse:
        # RBAC: Owners/Viewers can only see their own ledger, admins can see any
        if identity["role"] not in ["superadmin", "admin", "commercial"]:
            if str(identity.get("workspace_id")) != request.workspace_id:
                context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                return billing_pb2.GetLedgerResponse()

        limit = request.limit if request.limit > 0 else 50
        offset = request.offset if request.offset >= 0 else 0

        entries, total = await asyncio.to_thread(
            self._get_ledger_db_sync, request.workspace_id, limit, offset
        )

        proto_entries = []
        for e in entries:
            entry = billing_pb2.LedgerEntry(
                id=str(e.id),
                workspace_id=str(e.workspace_id),
                amount=e.amount,
                reason=e.reason,
                scan_id=str(e.scan_id) if e.scan_id else "",
            )
            if e.created_at:
                entry.created_at.FromDatetime(e.created_at)
            proto_entries.append(entry)

        return billing_pb2.GetLedgerResponse(entries=proto_entries, total=total)

    def _adjust_tokens_db_sync(
        self, workspace_id: str, amount: int, reason: str, scan_id: str | None = None
    ):
        with self.session_factory() as db:
            try:
                # Use FOR UPDATE to prevent race conditions on balance
                company = (
                    db.query(Workspace)
                    .filter(Workspace.id == workspace_id)
                    .with_for_update()
                    .first()
                )
                if not company:
                    return None, "Company not found"

                # Check for negative balance if subtracting
                if amount < 0 and company.token_balance + amount < 0:
                    return None, "Insufficient token balance"

                # ACID Transaction: Update balance and create ledger entry
                old_balance = company.token_balance
                company.token_balance += amount
                if amount < 0:
                    notify_low_balance(
                        db, company.id, old_balance, company.token_balance
                    )

                ledger_entry = TokenLedger(
                    workspace_id=company.id,
                    amount=amount,
                    reason=normalize_ledger_reason(reason),
                    scan_id=scan_id,
                )
                db.add(ledger_entry)

                try:
                    db.commit()
                except IntegrityError as integrity_error:
                    if "ix_token_ledger_scan_id_reason_unique" not in str(
                        integrity_error
                    ):
                        raise
                    # A retried Temporal activity re-sends the same (scan_id, reason)
                    # refund/debit; the partial unique index rejects the duplicate
                    # ledger row. Treat it as an idempotent no-op: discard the
                    # in-memory balance mutation (never persisted) and report the
                    # balance as it stands after the earlier, successful attempt.
                    db.rollback()
                    fresh_company = (
                        db.query(Workspace).filter(Workspace.id == workspace_id).first()
                    )
                    return fresh_company.token_balance, None

                return company.token_balance, None
            except Exception as e:
                db.rollback()
                logger.exception("Failed to adjust tokens")
                return None, str(e)

    @with_identity(verified_only=True)
    async def AdjustTokens(
        self, request: billing_pb2.AdjustTokensRequest, context, identity
    ) -> billing_pb2.AdjustTokensResponse:
        if not can_adjust_tokens(identity, request.workspace_id, request.amount):
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return billing_pb2.AdjustTokensResponse()

        balance, error = await asyncio.to_thread(
            self._adjust_tokens_db_sync,
            request.workspace_id,
            request.amount,
            request.reason,
        )

        if error:
            status_code = (
                grpc.StatusCode.FAILED_PRECONDITION
                if "Insufficient" in error
                else grpc.StatusCode.INTERNAL
            )
            context.set_code(status_code)
            context.set_details(error)
            return billing_pb2.AdjustTokensResponse()

        return billing_pb2.AdjustTokensResponse(
            workspace_id=request.workspace_id, balance=balance
        )

    @with_identity(verified_only=True)
    async def PreFlightCheck(
        self, request: billing_pb2.PreFlightCheckRequest, context, identity
    ) -> billing_pb2.PreFlightCheckResponse:
        if (
            identity["role"] not in ["superadmin", "admin", "commercial"]
            and str(identity.get("workspace_id")) != request.workspace_id
        ):
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return billing_pb2.PreFlightCheckResponse()

        # 1. Calculate estimated cost based on Pricing Matrix
        estimated_cost = (
            request.target_config.ip_count * PRICING_MATRIX["IP"]
            + request.target_config.api_count * PRICING_MATRIX["API"]
            + request.target_config.webapp_count * PRICING_MATRIX["WEBAPP"]
        )

        # 2. Get current balance
        balance = await asyncio.to_thread(
            self._get_balance_db_sync, request.workspace_id
        )
        if balance is None:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            return billing_pb2.PreFlightCheckResponse()
        return billing_pb2.PreFlightCheckResponse(
            sufficient_balance=(balance >= estimated_cost),
            estimated_cost=estimated_cost,
            current_balance=balance,
        )

    def _get_usage_stats_db_sync(self, workspace_id: str, days: int):
        from sqlalchemy import func, cast, Date
        from datetime import datetime, timedelta, timezone

        with self.session_factory() as db:
            since = datetime.now(timezone.utc) - timedelta(days=days)

            # Query: Aggregate daily negative amounts (consumption)
            # We filter for amount < 0 to only count "spending"
            stats = (
                db.query(
                    cast(TokenLedger.created_at, Date).label("day"),
                    func.abs(func.sum(TokenLedger.amount)).label("total"),
                )
                .filter(TokenLedger.workspace_id == workspace_id)
                .filter(TokenLedger.created_at >= since)
                .filter(TokenLedger.amount < 0)
                .group_by(cast(TokenLedger.created_at, Date))
                .order_by("day")
                .all()
            )

            total_period = sum(s.total for s in stats)
            usage_days = [
                billing_pb2.UsageDay(date=s.day.isoformat(), total_consumed=s.total)
                for s in stats
            ]

            return usage_days, total_period

    @with_identity(verified_only=True)
    async def GetUsageStats(
        self, request: billing_pb2.GetUsageStatsRequest, context, identity
    ) -> billing_pb2.GetUsageStatsResponse:
        if (
            identity["role"] not in ["superadmin", "admin", "commercial"]
            and str(identity.get("workspace_id")) != request.workspace_id
        ):
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
            return billing_pb2.GetUsageStatsResponse()

        days = request.days if request.days > 0 else 30

        usage_days, total_period = await asyncio.to_thread(
            self._get_usage_stats_db_sync, request.workspace_id, days
        )

        return billing_pb2.GetUsageStatsResponse(
            days=usage_days, total_period=total_period
        )


def can_adjust_tokens(identity, workspace_id: str, amount: int) -> bool:
    role = identity.get("role")
    if role in TOKEN_ADJUSTMENT_ROLES:
        return True

    if amount >= 0 or role not in TOKEN_CONSUMPTION_ROLES:
        return False

    return str(identity.get("workspace_id") or "") == workspace_id


def normalize_ledger_reason(reason: str) -> str:
    return (reason or "")[:MAX_LEDGER_REASON_LENGTH]
