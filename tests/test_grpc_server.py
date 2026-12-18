import asyncio
import grpc
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime

from aegis.v2 import ping_pb2, scan_pb2, vulnerability_pb2
from grpc_services.ping import PingService
from grpc_services.scans import ScanService
from grpc_services.vulnerabilities import VulnerabilityService
from grpc_services.utils import verified_identity


class MockContext:
    def __init__(self, metadata=None):
        self._metadata = metadata or [
            ("workspace-id", "test-workspace"),
            ("user-id", "test-user"),
            ("role", "operator"),
        ]
        metadata_map = dict(self._metadata)
        if metadata_map.get("user-id") and metadata_map.get("workspace-id"):
            verified_identity.set(
                {
                    "user_id": metadata_map.get("user-id"),
                    "workspace_id": metadata_map.get("workspace-id"),
                    "role": metadata_map.get("role"),
                }
            )
        else:
            verified_identity.set(None)
        self.abort = MagicMock(side_effect=grpc.RpcError("Aborted"))

    def invocation_metadata(self):
        return self._metadata


@pytest.mark.asyncio
async def test_ping_service():
    servicer = PingService()
    request = ping_pb2.PingRequest()
    response = await servicer.Ping(request, MockContext())
    assert response.message == "pong"


@pytest.mark.asyncio
@patch("grpc_services.scans.BillingService._adjust_tokens_db_sync")
@patch("grpc_services.scans.Minio")
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_start(mock_get_db, mock_minio, mock_adjust):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (datetime.now(),)
    mock_adjust.return_value = (995, None)

    temporal_client = AsyncMock()
    servicer = ScanService(temporal_client)
    request = scan_pb2.StartScanRequest(target_image="nginx:latest")
    response = await servicer.StartScan(request, MockContext())
    assert response.status == "PENDING"
    assert response.scan_id != ""
    assert response.started_at is not None
    temporal_client.start_workflow.assert_awaited_once()
    args, kwargs = temporal_client.start_workflow.call_args
    assert args[0] == "GraphDrivenPentestWorkflow"
    # Plain custom images are routed through a MinIO topology artifact.
    assert kwargs["args"][1] == (f"minio:custom-image-scans/{response.scan_id}.json")
    assert kwargs["args"][2] == "test-workspace"
    assert kwargs["args"][3] == ""
    assert kwargs["args"][4] == 5

    mock_adjust.assert_called_once_with(
        "test-workspace", -5, "SCAN_START", response.scan_id
    )


@pytest.mark.asyncio
@patch("grpc_services.scans.BillingService._adjust_tokens_db_sync")
@patch("grpc_services.scans.build_sandbox_topology")
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_start_persists_short_topology_target(
    mock_get_db, mock_build_topology, mock_adjust
):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (datetime.now(),)
    mock_build_topology.return_value = {"containers": [{}, {}]}
    mock_adjust.return_value = (990, None)

    target_image = "topology:container-a,container-b"

    temporal_client = AsyncMock()
    servicer = ScanService(temporal_client)
    request = scan_pb2.StartScanRequest(target_image=target_image)

    response = await servicer.StartScan(request, MockContext())

    assert response.status == "PENDING"
    insert_params = mock_cursor.execute.call_args_list[0].args[1]
    assert insert_params[3] == "topology:selection:2"

    _, kwargs = temporal_client.start_workflow.call_args
    assert kwargs["args"][1] == target_image
    assert kwargs["args"][4] == 10
    mock_adjust.assert_called_once_with(
        "test-workspace", -10, "SCAN_START", response.scan_id
    )


@pytest.mark.asyncio
@patch("grpc_services.scans.BillingService._adjust_tokens_db_sync")
@patch("grpc_services.scans.build_sandbox_topology")
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_start_persists_long_topology_target(
    mock_get_db, mock_build_topology, mock_adjust
):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (datetime.now(),)
    mock_build_topology.return_value = {"containers": [{}, {}]}
    mock_adjust.return_value = (990, None)

    target_ids = [f"container-{index:03d}" for index in range(40)]
    target_image = "topology:" + ",".join(target_ids)

    temporal_client = AsyncMock()
    servicer = ScanService(temporal_client)
    request = scan_pb2.StartScanRequest(target_image=target_image)

    response = await servicer.StartScan(request, MockContext())

    assert response.status == "PENDING"
    insert_params = mock_cursor.execute.call_args_list[0].args[1]
    assert insert_params[3] == "topology:selection:40"
    assert len(insert_params[3]) <= 255

    _, kwargs = temporal_client.start_workflow.call_args
    assert kwargs["args"][1] == target_image
    assert kwargs["args"][4] == 10


@pytest.mark.asyncio
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_status(mock_get_db):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (
        "COMPLETED",
        datetime.now(),
        datetime.now(),
        "nginx:latest",
        "wf-1",
        "s3://aegis-debug/debug-bundles/test-id/bundle.tar.gz",
        '{"status":"FAILED","summary":"CrewAI pentest failed."}',
        "# CrewAI Pentest Report",
    )

    temporal_client = AsyncMock()
    servicer = ScanService(temporal_client)
    request = scan_pb2.GetScanStatusRequest(scan_id="test-id")
    response = await servicer.GetScanStatus(request, MockContext())
    assert response.scan_id == "test-id"
    assert response.status == "COMPLETED"
    assert (
        response.debug_bundle == "s3://aegis-debug/debug-bundles/test-id/bundle.tar.gz"
    )
    assert (
        response.crew_report_json
        == '{"status":"FAILED","summary":"CrewAI pentest failed."}'
    )
    assert response.crew_report_markdown == "# CrewAI Pentest Report"


@pytest.mark.asyncio
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_list(mock_get_db):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchall.return_value = [
        (
            "test-id",
            "wf-1",
            "nginx",
            "COMPLETED",
            datetime.now(),
            None,
            "Workspace X",
            "s3://aegis-debug/debug-bundles/test-id/bundle.tar.gz",
        )
    ]

    temporal_client = AsyncMock()
    servicer = ScanService(temporal_client)
    request = scan_pb2.ListScansRequest()
    response = await servicer.ListScans(request, MockContext())
    assert len(response.scans) == 1
    assert response.scans[0].scan_id == "test-id"
    assert (
        response.scans[0].debug_bundle
        == "s3://aegis-debug/debug-bundles/test-id/bundle.tar.gz"
    )


@pytest.mark.asyncio
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_report(mock_get_db):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (b"fake-pdf",)

    temporal_client = AsyncMock()
    servicer = ScanService(temporal_client)
    request = scan_pb2.GetScanReportRequest(scan_id="test-id")
    response = await servicer.GetScanReport(request, MockContext())
    assert response.pdf_data == b"fake-pdf"


@pytest.mark.asyncio
@patch("grpc_services.vulnerabilities.get_db_connection")
async def test_vulnerability_service_get(mock_get_db):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchall.return_value = [
        (
            "v-1",
            "SQLi",
            "HIGH",
            "/",
            "desc",
            datetime.now(),
            {
                "exfiltration": {"proof_marker": "aegis-flag-1234"},
                "sample_records": [{"email": "admin@example.test"}],
            },
            "worker-pentest",
            "exploited",
            "Use parameterized queries.",
        ),
        ("v-2", "SQLi", "CRITICAL", "/", "desc", None, None, None, None, None),
    ]

    servicer = VulnerabilityService()
    request = vulnerability_pb2.GetVulnerabilitiesRequest(scan_id="test-id")
    response = await servicer.GetVulnerabilities(request, MockContext())
    assert len(response.vulnerabilities) == 2
    assert response.vulnerabilities[0].id == "v-1"
    assert response.vulnerabilities[0].loot_proof == "aegis-flag-1234"
    assert response.vulnerabilities[0].exfiltrated_data == (
        '[{"email": "admin@example.test"}]'
    )
    assert response.vulnerabilities[0].source == "worker-pentest"
    assert response.vulnerabilities[0].proof_level == "exploited"
    assert response.vulnerabilities[0].remediation == "Use parameterized queries."
    assert response.vulnerabilities[1].remediation == ""
    # Rows written before the proof contract have no source/proof_level.
    assert response.vulnerabilities[1].source == ""
    assert response.vulnerabilities[1].proof_level == ""

    query = mock_cursor.execute.call_args.args[0]
    assert "seed_flag_extracted" in query.split("ORDER BY")[1]


@pytest.mark.asyncio
@patch("grpc_services.vulnerabilities.get_db_connection")
async def test_vulnerability_service_evidences(mock_get_db):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchall.return_value = [
        ("e-1", "1=1", '{"data":"test"}', datetime.now())
    ]

    servicer = VulnerabilityService()
    request = vulnerability_pb2.GetEvidencesRequest(vulnerability_id="v-1")
    response = await servicer.GetEvidences(request, MockContext())
    assert len(response.evidences) == 1
    assert response.evidences[0].id == "e-1"


@pytest.mark.asyncio
@patch("grpc_services.scans.BillingService._adjust_tokens_db_sync")
@patch("grpc_services.scans.Minio")
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_start_failure_compensation(
    mock_get_db, mock_minio, mock_adjust
):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (datetime.now(),)
    mock_adjust.side_effect = [(995, None), (1000, None)]

    temporal_client = AsyncMock()
    temporal_client.start_workflow.side_effect = Exception("Temporal error")

    servicer = ScanService(temporal_client)
    request = scan_pb2.StartScanRequest(target_image="nginx:latest")

    context = MockContext()
    with pytest.raises(grpc.RpcError):
        await servicer.StartScan(request, context)
    # Verify compensation update was called
    assert mock_cursor.execute.call_count >= 2

    # Verify the debited amount was refunded, tied to the same scan_id
    assert mock_adjust.call_count == 2
    debit_call, refund_call = mock_adjust.call_args_list
    assert debit_call.args[1] == -5
    assert refund_call.args[1] == 5
    assert refund_call.args[3] == debit_call.args[3]
    # Must match the reason used by the workflow-side refund activity
    # (activities/billing_activities.py) so the (scan_id, reason) unique
    # index also dedupes a refund issued on this path against one issued
    # on that path for the same scan.
    assert refund_call.args[2] == "SCAN_FAILURE_REFUND"


def test_parse_topology_target_ids_returns_none_for_plain_image():
    from grpc_services.scans import _parse_topology_target_ids

    assert _parse_topology_target_ids("nginx:latest") is None


def test_parse_topology_target_ids_returns_empty_list_for_all():
    from grpc_services.scans import _parse_topology_target_ids

    assert _parse_topology_target_ids("topology:all") == []


def test_parse_topology_target_ids_returns_ids():
    from grpc_services.scans import _parse_topology_target_ids

    assert _parse_topology_target_ids("topology:a, b") == ["a", "b"]


@pytest.mark.asyncio
async def test_resolve_workload_count_simple_image_is_one():
    servicer = ScanService(AsyncMock())

    count = await servicer._resolve_workload_count("nginx:latest", "company-1")

    assert count == 1


@pytest.mark.asyncio
@patch("grpc_services.scans.build_sandbox_topology")
async def test_resolve_workload_count_topology_counts_containers(mock_build_topology):
    mock_build_topology.return_value = {"containers": [{}, {}, {}]}
    servicer = ScanService(AsyncMock())

    count = await servicer._resolve_workload_count("topology:all", "company-1")

    assert count == 3
    mock_build_topology.assert_called_once_with("company-1", [])


@pytest.mark.asyncio
@patch("grpc_services.scans.build_sandbox_topology")
async def test_resolve_workload_count_topology_empty_floors_to_one(mock_build_topology):
    mock_build_topology.return_value = {"containers": []}
    servicer = ScanService(AsyncMock())

    count = await servicer._resolve_workload_count("topology:all", "company-1")

    assert count == 1


@pytest.mark.asyncio
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_status_not_found(mock_get_db):
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = None

    servicer = ScanService(AsyncMock())
    request = scan_pb2.GetScanStatusRequest(scan_id="missing-id")
    context = MockContext()

    with pytest.raises(grpc.RpcError):
        await servicer.GetScanStatus(request, context)
    context.abort.assert_called_once_with(
        grpc.StatusCode.NOT_FOUND, "Scan not found or access denied"
    )


@pytest.mark.asyncio
@patch("grpc_services.scans.get_db_connection")
async def test_scan_service_watch_status(mock_get_db):
    from grpc_services.broadcaster import broadcaster

    # Mock status for watch ownership check
    mock_conn = mock_get_db.return_value
    mock_cursor = mock_conn.cursor.return_value
    mock_cursor.fetchone.return_value = (
        "RUNNING",
        datetime.now(),
        None,
        "nginx",
        "wf-1",
        "",
    )

    servicer = ScanService(AsyncMock())
    request = scan_pb2.WatchScanStatusRequest(scan_id="test-id")

    # Simulate a background update
    async def simulate_update():
        await asyncio.sleep(0.1)
        broadcaster.broadcast("scan", ("test-id", "COMPLETED"))
        # Send a different one to check filtering
        broadcaster.broadcast("scan", ("other-id", "RUNNING"))

    asyncio.create_task(simulate_update())

    stream = servicer.WatchScanStatus(request, MockContext())
    async for response in stream:
        if response.scan_id == "ping":
            continue
        assert response.scan_id == "test-id"
        assert response.status == "COMPLETED"
        break  # Only expect one for this test


@pytest.mark.asyncio
async def test_scan_service_watch_all_ignores_other_workspace():
    from grpc_services.broadcaster import broadcaster

    servicer = ScanService(AsyncMock())
    servicer._get_scan_status_db = MagicMock(
        side_effect=lambda scan_id, workspace_id: ("RUNNING",)
        if scan_id == "own-scan" and workspace_id == "test-workspace"
        else None
    )
    stream = servicer.WatchScanStatus(scan_pb2.WatchScanStatusRequest(), MockContext())
    next_update = asyncio.create_task(anext(stream))
    await asyncio.sleep(0)
    broadcaster.broadcast("scan", ("foreign-scan", "COMPLETED"))
    broadcaster.broadcast("scan", ("own-scan", "RUNNING"))
    try:
        response = await asyncio.wait_for(next_update, 1)
        assert (response.scan_id, response.status) == ("own-scan", "RUNNING")
    finally:
        await stream.aclose()
