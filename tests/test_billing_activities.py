import uuid
from unittest.mock import patch

import pytest

from activities.billing_activities import refund_scan_tokens


@pytest.mark.asyncio
@patch("activities.billing_activities.BillingService._adjust_tokens_db_sync")
async def test_refund_scan_tokens_calls_adjust_with_positive_amount(mock_adjust):
    mock_adjust.return_value = (100, None)
    company_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())

    result = await refund_scan_tokens(scan_id, company_id, 5)

    mock_adjust.assert_called_once_with(
        company_id, 5, "SCAN_FAILURE_REFUND", scan_id
    )
    assert "Refunded" in result


@pytest.mark.asyncio
@patch("activities.billing_activities.BillingService._adjust_tokens_db_sync")
async def test_refund_scan_tokens_zero_amount_is_noop(mock_adjust):
    result = await refund_scan_tokens("scan-1", "company-1", 0)

    mock_adjust.assert_not_called()
    assert "No refund needed" in result


@pytest.mark.asyncio
@patch("activities.billing_activities.BillingService._adjust_tokens_db_sync")
async def test_refund_scan_tokens_raises_on_error(mock_adjust):
    mock_adjust.return_value = (None, "boom")

    with pytest.raises(Exception):
        await refund_scan_tokens("scan-1", "company-1", 5)
