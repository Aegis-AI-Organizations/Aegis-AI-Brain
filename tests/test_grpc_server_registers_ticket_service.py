import asyncio

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from grpc_server import serve


@pytest.mark.asyncio
@patch("grpc_server.TicketStorageClient")
@patch("grpc.aio.server")
async def test_ticket_service_registered(mock_server_class, mock_storage_client):
    mock_server = MagicMock()
    mock_server.start = AsyncMock()
    mock_server.wait_for_termination = AsyncMock()
    registered_service_names = []

    def _capture_generic_handler(generic_rpc_handlers):
        for handler in generic_rpc_handlers:
            service_name = getattr(handler, "service_name", None)
            if callable(service_name):
                registered_service_names.append(service_name())

    mock_server.add_generic_rpc_handlers.side_effect = _capture_generic_handler
    mock_server_class.return_value = mock_server

    task = asyncio.create_task(serve("50051", MagicMock()))
    await asyncio.sleep(0.1)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass

    assert "aegis.v2.TicketService" in registered_service_names
