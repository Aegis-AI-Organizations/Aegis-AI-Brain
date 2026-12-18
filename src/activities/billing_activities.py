import asyncio
import logging

from temporalio import activity

from grpc_services.billing import BillingService

logger = logging.getLogger(__name__)


@activity.defn
async def refund_scan_tokens(scan_id: str, workspace_id: str, amount: int) -> str:
    if amount <= 0:
        return f"No refund needed for scan {scan_id}"

    service = BillingService()
    balance, error = await asyncio.to_thread(
        service._adjust_tokens_db_sync,
        workspace_id,
        amount,
        "SCAN_FAILURE_REFUND",
        scan_id,
    )
    if error:
        raise Exception(f"Failed to refund tokens for scan {scan_id}: {error}")
    logger.info(
        f"Refunded {amount} tokens to company {workspace_id} for scan {scan_id}"
    )
    return f"Refunded {amount} tokens to company {workspace_id} for scan {scan_id} (balance={balance})"
