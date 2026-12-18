import json
from unittest.mock import AsyncMock, MagicMock, patch

import grpc
import pytest

import aegis.v2.scan_pb2 as scan_pb2
from grpc_services.scans import (
    ScanService,
    _build_custom_image_topology,
    _is_custom_image_target,
    _upload_custom_image_artifact,
)
from grpc_services.utils import verified_identity


@pytest.fixture
def scan_service():
    service = ScanService(temporal_client=MagicMock())
    service.temporal_client.start_workflow = AsyncMock()
    service._start_scan_db = MagicMock(return_value=None)
    service.billing_service = MagicMock()
    service.billing_service._adjust_tokens_db_sync.return_value = (100, None)
    service.session_factory = MagicMock()
    return service


async def _start_scan(service, request):
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.peer = MagicMock(return_value="ipv4:127.0.0.1:1")
    token = verified_identity.set(
        {"user_id": "user-1", "company_id": "company-1", "role": "owner"}
    )
    try:
        with patch("grpc_services.scans.to_pb_timestamp", return_value=None):
            return await service.StartScan(request, context)
    finally:
        verified_identity.reset(token)


def _uploaded_artifact(mock_client):
    args, kwargs = mock_client.put_object.call_args
    data = args[2].getvalue()
    return args[1], json.loads(data)


@pytest.mark.asyncio
async def test_custom_image_without_registry_builds_zero_port_topology(scan_service):
    mock_client = MagicMock()
    mock_client.bucket_exists.return_value = True
    with patch("grpc_services.scans.Minio", return_value=mock_client), patch(
        "grpc_services.scans.store_registry_credential"
    ) as store:
        await _start_scan(
            scan_service, scan_pb2.StartScanRequest(target_image="gitea/gitea:1.22")
        )

    store.assert_not_called()
    key, artifact = _uploaded_artifact(mock_client)
    assert artifact["target_image"] == "gitea/gitea:1.22"
    assert artifact["topology"] == {
        "workloads": [{"name": "target", "image": "gitea/gitea:1.22"}],
        "databaseSchemas": [],
        "externalMocks": [],
    }
    args = scan_service.temporal_client.start_workflow.call_args.kwargs["args"]
    assert args[1] == f"minio:{key}"
    assert key.startswith("custom-image-scans/") and key.endswith(".json")


@pytest.mark.asyncio
async def test_custom_image_with_registry_stores_credential_and_passes_only_ref(
    scan_service,
):
    mock_client = MagicMock()
    mock_client.bucket_exists.return_value = True
    request = scan_pb2.StartScanRequest(
        target_image="registry.example.com/app:1",
        registry=scan_pb2.RegistryAuth(
            host="registry.example.com", username="bot", password="hunter2"
        ),
    )
    with patch("grpc_services.scans.Minio", return_value=mock_client), patch(
        "grpc_services.scans.store_registry_credential"
    ) as store:
        response = await _start_scan(scan_service, request)

    scan_id = response.scan_id
    store.assert_called_once_with(scan_id, "registry.example.com", "bot", "hunter2")
    _, artifact = _uploaded_artifact(mock_client)
    assert artifact["topology"]["workloads"][0]["registry"] == {"ref": scan_id}
    assert "hunter2" not in json.dumps(artifact)
    args = scan_service.temporal_client.start_workflow.call_args.kwargs["args"]
    assert "hunter2" not in json.dumps(args)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target", ["topology:all", "topology:a,b", "minio:foo/bar.json", "s3://b/k.json"]
)
async def test_non_custom_targets_bypass_custom_image_branch(scan_service, target):
    assert _is_custom_image_target(target) is False
    with patch("grpc_services.scans.Minio") as minio_cls, patch(
        "grpc_services.scans.store_registry_credential"
    ) as store, patch(
        "grpc_services.scans.build_sandbox_topology", return_value={"containers": []}
    ):
        await _start_scan(scan_service, scan_pb2.StartScanRequest(target_image=target))

    minio_cls.assert_not_called()
    store.assert_not_called()
    args = scan_service.temporal_client.start_workflow.call_args.kwargs["args"]
    assert args[1] == target


def test_is_custom_image_target_cases():
    assert _is_custom_image_target("nginx:latest") is True
    assert _is_custom_image_target("") is False
    assert _is_custom_image_target("  ") is False


def test_build_custom_image_topology_registry_ref_only_when_given():
    assert _build_custom_image_topology("img:1", None) == {
        "workloads": [{"name": "target", "image": "img:1"}],
        "databaseSchemas": [],
        "externalMocks": [],
    }
    with_ref = _build_custom_image_topology("img:1", "r")
    assert with_ref["workloads"][0]["registry"] == {"ref": "r"}
    assert with_ref["databaseSchemas"] == [] and with_ref["externalMocks"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("registry_ref", [None, "scan-ref"])
async def test_custom_image_topology_passes_real_sandbox_validation(registry_ref):
    from activities.minio_artifacts import _artifact_payload
    from services.sandbox_topology_validation import (
        validate_sandbox_topology_request,
    )
    from workflows.graph_pentest_workflow import GraphDrivenPentestWorkflow

    topology = _build_custom_image_topology("gitea/gitea:1.22", registry_ref)
    content = json.dumps(
        {"topology": topology, "target_image": "gitea/gitea:1.22"},
        separators=(",", ":"),
    )
    payload = _artifact_payload("bucket", "custom-image-scans/s.json", content)
    sandbox_request = await GraphDrivenPentestWorkflow()._build_sandbox_request(
        scan_id="s",
        target_image=payload["target_image"],
        workspace_id="c",
        selected_target_ids=None,
        attack_targets=[],
        artifact_sandbox_request=payload["sandbox_request"],
    )
    validate_sandbox_topology_request(sandbox_request)


def test_upload_creates_bucket_when_missing():
    mock_client = MagicMock()
    mock_client.bucket_exists.return_value = False
    with patch("grpc_services.scans.Minio", return_value=mock_client):
        ref = _upload_custom_image_artifact("sid", "img:1", {"workloads": []})
    mock_client.make_bucket.assert_called_once()
    assert ref == "minio:custom-image-scans/sid.json"
