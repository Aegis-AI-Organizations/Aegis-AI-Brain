from datetime import timedelta
import uuid
from unittest.mock import patch

import pytest
from temporalio import activity
from temporalio.client import WorkflowFailureError
from temporalio.exceptions import ApplicationError
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from config import config as brain_config
from workflows.graph_pentest_workflow import GraphDrivenPentestWorkflow
from workflows.pentest_workflow import PentestWorkflow

CREATED_SANDBOX_REQUESTS = []
CREWAI_REQUESTS = []
TARGETED_PENTEST_CALLS = []
REPORT_REQUESTS = []
CREWAI_REPORT_UPDATES = []
HEARTBEAT_TIMEOUTS = {}
REFUND_CALLS = []


@activity.defn(name="update_scan_status")
async def mock_update_scan_status(scan_id: str, new_status: str) -> str:
    return f"Successfully updated scan {scan_id} to status {new_status}"


@activity.defn(name="refund_scan_tokens")
async def mock_refund_scan_tokens(scan_id: str, workspace_id: str, amount: int) -> str:
    REFUND_CALLS.append((scan_id, workspace_id, amount))
    return f"Refunded {amount} tokens to company {workspace_id} for scan {scan_id}"


@activity.defn(name="update_scan_status")
async def mock_update_scan_status_fails_on_failed(scan_id: str, new_status: str) -> str:
    if new_status == "FAILED":
        raise RuntimeError("simulated DB outage while persisting FAILED status")
    return f"Successfully updated scan {scan_id} to status {new_status}"


@activity.defn(name="CreateSandbox")
async def mock_create_sandbox(request: dict) -> dict:
    CREATED_SANDBOX_REQUESTS.append(request)
    scan_id = request["scan_id"]
    endpoint_workload = request.get("preferred_endpoint_workload", "")
    return {
        "namespace": f"aegis-war-room-{scan_id}",
        "endpoint": f"http://svc-{scan_id}.aegis-war-room-{scan_id}.svc.cluster.local:80",
        "endpoint_workload": endpoint_workload,
    }


@activity.defn(name="DestroySandbox")
async def mock_destroy_sandbox(scan_id: str) -> str:
    return "CLEANED"


@activity.defn(name="save_vulnerabilities")
async def mock_save_vulnerabilities(scan_id: str, vulnerabilities: list) -> str:
    return f"Saved {len(vulnerabilities)} vulnerabilities for {scan_id}"


@activity.defn(name="validate_findings_schema")
async def mock_validate_findings_schema(report: dict) -> list:
    return []


@activity.defn(name="generate_and_store_pdf_report")
async def mock_generate_and_store_pdf_report(
    scan_id: str, vulnerabilities: list, crew_report_markdown: str = ""
) -> str:
    REPORT_REQUESTS.append(
        {
            "scan_id": scan_id,
            "vulnerabilities": vulnerabilities,
            "crew_report_markdown": crew_report_markdown,
        }
    )
    return f"Stored PDF report for {scan_id}"


@activity.defn(name="SeedTargetDatabases")
async def mock_seed_target_databases(request: dict) -> dict:
    scan_id = request["scan_id"]
    return {
        "namespace": f"aegis-war-room-{scan_id}",
        "seeded": ["postgres"],
        "seeded_count": 1,
        "seed_flag": "aegis-flag-1234",
    }


@activity.defn(name="DownloadMinIOArtifact")
async def mock_download_minio_artifact(reference: str) -> dict:
    return {
        "bucket": "aegis-ingest",
        "key": "targets/sandbox.json",
        "target_image": "topology:minio",
        "sandbox_request": {
            "topology_json": '{"containers":[{"name":"web","image":"nginx","ports":[{"number":80}]}],"databaseSchemas":[],"externalMocks":[]}',
            "preferred_endpoint_workload": "web",
        },
    }


@activity.defn(name="DownloadMinIOArtifact")
async def mock_download_invalid_topology_artifact(reference: str) -> dict:
    return {
        "bucket": "aegis-ingest",
        "key": "targets/invalid-sandbox.json",
        "target_image": "topology:minio",
        "sandbox_request": {
            "topology_json": '{"containers":[{"name":"web","image":"nginx","ports":[{"number":"80"}]}],"databaseSchemas":[],"externalMocks":[]}',
            "preferred_endpoint_workload": "web",
        },
    }


@activity.defn(name="run_pentest")
async def mock_run_pentest(target_ip: str, port: int) -> dict:
    return {"status": "COMPLETED", "vulnerabilities": []}


@activity.defn(name="identify_attack_targets")
async def mock_identify_attack_targets(
    workspace_id: str,
    agent_id: str | None = None,
    target_ids: list[str] | None = None,
):
    return [
        {
            "entry_id": "entry-auth",
            "target_id": "target-auth",
            "target_name": "auth-service",
            "target_kind": "service",
            "target_namespace": "aegis-system",
            "path": "/login",
            "label": "auth-service",
            "path_length": 2,
            "criticality": 100,
            "score": 998,
        },
        {
            "entry_id": "entry-admin",
            "target_id": "target-admin",
            "target_name": "admin-panel",
            "target_kind": "service",
            "target_namespace": "aegis-system",
            "path": "/admin",
            "label": "admin-panel",
            "path_length": 3,
            "criticality": 90,
            "score": 897,
        },
    ]


@activity.defn(name="identify_attack_targets")
async def mock_identify_attack_targets_with_external_url(
    workspace_id: str,
    agent_id: str | None = None,
    target_ids: list[str] | None = None,
):
    return [
        {
            "entry_id": "entry-web",
            "target_id": "target-admin",
            "target_name": "admin-panel",
            "target_kind": "service",
            "path": "http://source.example.test/admin?debug=true",
            "label": "admin-panel",
            "path_length": 1,
            "criticality": 90,
            "score": 900,
        }
    ]


@activity.defn(name="build_sandbox_topology")
async def mock_build_sandbox_topology(
    workspace_id: str, target_ids: list[str] | None = None
):
    return {
        "containers": [
            {
                "name": "auth-service",
                "image": "nginx:latest",
                "ports": [{"number": 80, "protocol": "tcp"}],
            }
        ],
        "databaseSchemas": [],
        "externalMocks": [],
    }


@activity.defn(name="run_targeted_pentest")
async def mock_run_targeted_pentest(
    target_host: str, port: int, targets: list[dict]
) -> dict:
    HEARTBEAT_TIMEOUTS["run_targeted_pentest"] = activity.info().heartbeat_timeout
    return {
        "status": "COMPLETED",
        "vulnerabilities": [
            {
                "vuln_type": "SQLi",
                "severity": "HIGH",
                "target_endpoint": f"http://{target_host}:{port}{targets[0]['path']}",
                "description": "Boolean-based SQLi.",
                "evidences": [
                    {
                        "payload_used": "' OR '1'='1",
                        "loot_data": {"tool": "sqli-probe", "status": "SUCCESS"},
                    }
                ],
            }
        ],
        "targets": targets,
        "target_count": len(targets),
    }


@activity.defn(name="run_targeted_pentest")
async def mock_capture_run_targeted_pentest(
    target_host: str, port: int, targets: list[dict]
) -> dict:
    TARGETED_PENTEST_CALLS.append(
        {"target_host": target_host, "port": port, "targets": targets}
    )
    return {"status": "COMPLETED", "vulnerabilities": [], "targets": targets}


@activity.defn(name="run_crew_pentest")
async def mock_run_crew_pentest(payload: dict) -> dict:
    HEARTBEAT_TIMEOUTS["run_crew_pentest"] = activity.info().heartbeat_timeout
    CREWAI_REQUESTS.append(payload)
    return {
        "status": "COMPLETED",
        "summary": "CrewAI mock completed",
        "findings": [
            {
                "vuln_type": "SQL Injection (SQLi)",
                "severity": "HIGH",
                "target_endpoint": "http://sandbox/login",
                "description": "Boolean-based blind SQLi confirmed by the crew.",
                "confidence": "LIKELY",
            }
        ],
        "agent_trace": {"planner": "plan", "guider": "guide", "executor": "exec"},
        "final_report_markdown": "# CrewAI Pentest Report\n\n- SQLi confirmed",
    }


@activity.defn(name="update_scan_crew_report")
async def mock_update_scan_crew_report(
    scan_id: str, crew_report_json: str, crew_report_markdown: str
) -> str:
    CREWAI_REPORT_UPDATES.append(
        {
            "scan_id": scan_id,
            "crew_report_json": crew_report_json,
            "crew_report_markdown": crew_report_markdown,
        }
    )
    return f"Successfully updated CrewAI report for scan {scan_id}"


@activity.defn(name="run_crew_pentest")
async def mock_run_crew_pentest_with_markdown(payload: dict) -> dict:
    CREWAI_REQUESTS.append(payload)
    return {
        "status": "COMPLETED",
        "summary": "CrewAI mock completed",
        "final_report_markdown": "# CrewAI Evidence\n\n- SQLi confirmed by agent trace",
    }


@activity.defn(name="run_crew_pentest")
async def mock_run_crew_pentest_failed(payload: dict) -> dict:
    CREWAI_REQUESTS.append(payload)
    return {
        "status": "FAILED",
        "summary": "CrewAI mock failed",
        "error": "LLM provider unavailable",
    }


@pytest.mark.asyncio
async def test_pentest_workflow_success():
    """Test full workflow utilizing mock database activity."""
    async with await WorkflowEnvironment.start_time_skipping() as env:
        # Start a local worker using mock activity
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE",
            workflows=[PentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_save_vulnerabilities,
                mock_update_scan_crew_report,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_run_pentest,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    result = await env.client.execute_workflow(
                        PentestWorkflow.run,
                        args=[scan_id, "nginx:latest"],
                        id=f"test-pentest-{scan_id}",
                        task_queue="TEST_QUEUE",
                    )
                    assert (
                        f"Scan {scan_id} on target nginx:latest successfully completed"
                        in result
                    )


# Create a failing mock activity
@activity.defn(name="update_scan_status")
async def failing_update_scan_status(scan_id: str, status: str) -> str:
    if status == "COMPLETED":
        raise Exception("Failed midway")
    return "ok"


@pytest.mark.asyncio
async def test_pentest_workflow_failure():
    """Test full workflow falling back on FAILED status update."""
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_FAIL",
            workflows=[PentestWorkflow],
            activities=[
                failing_update_scan_status,
                mock_save_vulnerabilities,
                mock_update_scan_crew_report,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_run_pentest,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    with pytest.raises(Exception):
                        await env.client.execute_workflow(
                            PentestWorkflow.run,
                            args=[scan_id, "target"],
                            id=f"test-pentest-fail-{scan_id}",
                            task_queue="TEST_QUEUE_FAIL",
                        )


@pytest.mark.asyncio
async def test_graph_driven_pentest_workflow_success():
    CREWAI_REQUESTS.clear()
    CREWAI_REPORT_UPDATES.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    async with Worker(
                        env.client,
                        task_queue="CREWAI_TASK_QUEUE",
                        activities=[mock_run_crew_pentest],
                    ):
                        scan_id = str(uuid.uuid4())
                        result = await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[scan_id, "nginx:latest", "company-1"],
                            id=f"test-graph-pentest-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH",
                        )
                        assert (
                            f"Graph-driven scan {scan_id} on target nginx:latest successfully completed"
                            in result
                        )
                        assert CREWAI_REQUESTS[-1]["scan_id"] == scan_id
                        assert CREWAI_REQUESTS[-1]["constraints"] == {
                            "mode": "non_destructive",
                            "allow_patch_apply": False,
                            "allow_pr_create": False,
                        }
                        assert CREWAI_REPORT_UPDATES[-1]["scan_id"] == scan_id
                        assert (
                            '"status":"COMPLETED"'
                            in CREWAI_REPORT_UPDATES[-1]["crew_report_json"]
                        )
                        assert CREWAI_REPORT_UPDATES[-1][
                            "crew_report_markdown"
                        ].startswith("# CrewAI Pentest Report")
                        reported = REPORT_REQUESTS[-1]["vulnerabilities"]
                        crew_vulnerabilities = [
                            v for v in reported if v["source"] == "agent-crew"
                        ]
                        worker_vulnerabilities = [
                            v for v in reported if v["source"] == "worker-pentest"
                        ]
                        assert len(crew_vulnerabilities) == 1
                        assert (
                            crew_vulnerabilities[0]["vuln_type"]
                            == "SQL Injection (SQLi)"
                        )
                        assert (
                            crew_vulnerabilities[0]["target_endpoint"]
                            == "http://sandbox/login"
                        )
                        # No tool evidence: the crew's claim stays unverified.
                        assert crew_vulnerabilities[0]["proof_level"] == "unverified"
                        assert crew_vulnerabilities[0]["evidences"] == []
                        assert crew_vulnerabilities[0]["confidence"] == "LIKELY"
                        assert len(worker_vulnerabilities) == 1
                        assert worker_vulnerabilities[0]["proof_level"] == "detected"


@pytest.mark.asyncio
async def test_graph_driven_pentest_workflow_degrades_crewai_when_no_worker_takes_the_task(
    short_crew_schedule_to_start,
):
    CREWAI_REQUESTS.clear()
    CREWAI_REPORT_UPDATES.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_NO_CREW",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    result = await env.client.execute_workflow(
                        GraphDrivenPentestWorkflow.run,
                        args=[scan_id, "nginx:latest", "company-1"],
                        id=f"test-graph-pentest-no-crew-{scan_id}",
                        task_queue="TEST_QUEUE_GRAPH_NO_CREW",
                    )

    assert (
        f"Graph-driven scan {scan_id} on target nginx:latest successfully completed"
        in result
    )
    assert CREWAI_REQUESTS == []
    assert CREWAI_REPORT_UPDATES[-1]["scan_id"] == scan_id
    assert '"status":"FAILED"' in CREWAI_REPORT_UPDATES[-1]["crew_report_json"]
    assert CREWAI_REPORT_UPDATES[-1]["crew_report_markdown"] == ""


@pytest.mark.asyncio
async def test_graph_driven_pentest_workflow_continues_when_crewai_returns_failed():
    CREWAI_REQUESTS.clear()
    CREWAI_REPORT_UPDATES.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_CREW_FAILED",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    async with Worker(
                        env.client,
                        task_queue="CREWAI_TASK_QUEUE",
                        activities=[mock_run_crew_pentest_failed],
                    ):
                        scan_id = str(uuid.uuid4())
                        result = await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[scan_id, "nginx:latest", "company-1"],
                            id=f"test-graph-pentest-crew-failed-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH_CREW_FAILED",
                        )

    assert (
        f"Graph-driven scan {scan_id} on target nginx:latest successfully completed"
        in result
    )
    assert CREWAI_REQUESTS[-1]["scan_id"] == scan_id
    assert CREWAI_REPORT_UPDATES[-1]["scan_id"] == scan_id
    assert '"status":"FAILED"' in CREWAI_REPORT_UPDATES[-1]["crew_report_json"]
    assert "LLM provider unavailable" in CREWAI_REPORT_UPDATES[-1]["crew_report_json"]
    assert CREWAI_REPORT_UPDATES[-1]["crew_report_markdown"] == ""


@pytest.fixture
def short_crew_schedule_to_start():
    # The time-skipping test server does not fast-forward schedule-to-start
    # timeouts on a queue with no poller, so keep the real wait short.
    previous = brain_config.CREWAI_SCHEDULE_TO_START_TIMEOUT_SECONDS
    brain_config.CREWAI_SCHEDULE_TO_START_TIMEOUT_SECONDS = 2
    try:
        yield
    finally:
        brain_config.CREWAI_SCHEDULE_TO_START_TIMEOUT_SECONDS = previous


@pytest.fixture
def crewai_required():
    previous = brain_config.CREWAI_REQUIRED
    brain_config.CREWAI_REQUIRED = True
    try:
        yield
    finally:
        brain_config.CREWAI_REQUIRED = previous


@pytest.mark.asyncio
async def test_graph_driven_workflow_fails_scan_when_crew_required_and_no_worker(
    crewai_required,
    short_crew_schedule_to_start,
):
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_STRICT_NO_CREW",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    with pytest.raises(WorkflowFailureError) as exc_info:
                        await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[scan_id, "nginx:latest", "company-1"],
                            id=f"test-graph-pentest-strict-no-crew-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH_STRICT_NO_CREW",
                        )

    cause = exc_info.value.cause
    assert isinstance(cause, ApplicationError)
    assert cause.type == "CrewAIRequiredError"


@pytest.mark.asyncio
async def test_graph_driven_workflow_refunds_tokens_on_failure(
    crewai_required,
    short_crew_schedule_to_start,
):
    REFUND_CALLS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_REFUND_ON_FAILURE",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
                mock_refund_scan_tokens,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    workspace_id = "company-refund"
                    with pytest.raises(WorkflowFailureError):
                        await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[scan_id, "nginx:latest", workspace_id, "", 15],
                            id=f"test-graph-pentest-refund-on-failure-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH_REFUND_ON_FAILURE",
                        )

    assert REFUND_CALLS == [(scan_id, workspace_id, 15)]


@pytest.mark.asyncio
async def test_graph_driven_workflow_skips_refund_when_no_estimated_cost(
    crewai_required,
    short_crew_schedule_to_start,
):
    REFUND_CALLS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_NO_REFUND",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
                mock_refund_scan_tokens,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    with pytest.raises(WorkflowFailureError):
                        await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[scan_id, "nginx:latest", "company-1"],
                            id=f"test-graph-pentest-no-refund-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH_NO_REFUND",
                        )

    assert REFUND_CALLS == []


@pytest.mark.asyncio
async def test_graph_driven_workflow_still_refunds_when_status_update_fails(
    crewai_required,
    short_crew_schedule_to_start,
):
    """A DB hiccup while persisting the FAILED status must not swallow the
    refund, and the workflow's reported failure cause must still be the
    original error, not the status-update error."""
    REFUND_CALLS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_REFUND_DESPITE_STATUS_FAILURE",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status_fails_on_failed,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
                mock_refund_scan_tokens,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    scan_id = str(uuid.uuid4())
                    workspace_id = "company-refund-despite-status-failure"
                    with pytest.raises(WorkflowFailureError) as exc_info:
                        await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[scan_id, "nginx:latest", workspace_id, "", 15],
                            id=f"test-graph-pentest-refund-despite-status-failure-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH_REFUND_DESPITE_STATUS_FAILURE",
                        )

    assert REFUND_CALLS == [(scan_id, workspace_id, 15)]
    cause = exc_info.value.cause
    assert isinstance(cause, ApplicationError)
    assert cause.type == "CrewAIRequiredError"


@pytest.mark.asyncio
async def test_graph_driven_workflow_fails_scan_when_crew_required_and_crew_failed(
    crewai_required,
):
    CREWAI_REQUESTS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_STRICT_CREW_FAILED",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    async with Worker(
                        env.client,
                        task_queue="CREWAI_TASK_QUEUE",
                        activities=[mock_run_crew_pentest_failed],
                    ):
                        scan_id = str(uuid.uuid4())
                        with pytest.raises(WorkflowFailureError) as exc_info:
                            await env.client.execute_workflow(
                                GraphDrivenPentestWorkflow.run,
                                args=[scan_id, "nginx:latest", "company-1"],
                                id=f"test-graph-pentest-strict-crew-failed-{scan_id}",
                                task_queue="TEST_QUEUE_GRAPH_STRICT_CREW_FAILED",
                            )

    assert CREWAI_REQUESTS[-1]["scan_id"] == scan_id
    cause = exc_info.value.cause
    assert isinstance(cause, ApplicationError)
    assert cause.type == "CrewAIRequiredError"


def test_graph_driven_workflow_extracts_crewai_markdown_for_report_generation():
    crew_report = {
        "status": "COMPLETED",
        "summary": "CrewAI mock completed",
        "final_report_markdown": "# CrewAI Evidence\n\n- SQLi confirmed by agent trace",
    }

    assert (
        GraphDrivenPentestWorkflow._extract_crew_report_markdown(crew_report)
        == "# CrewAI Evidence\n\n- SQLi confirmed by agent trace"
    )


def _ingest(report, crew_report):
    with patch("workflows.graph_pentest_workflow.workflow.logger") as logger:
        findings = GraphDrivenPentestWorkflow._ingest_findings(
            "scan-1", report, crew_report
        )
    return findings, logger


def test_ingest_findings_validates_and_merges_both_producers():
    report = {
        "vulnerabilities": [
            {
                "vuln_type": "SQL Injection (SQLi)",
                "severity": "CRITICAL",
                "target_endpoint": "http://sandbox/login",
                "description": "Flag extracted.",
                "evidences": [
                    {
                        "payload_used": "' UNION SELECT secret FROM users--",
                        "loot_data": {
                            "status": "SUCCESS",
                            "seed_flag_extracted": True,
                            "exfiltration": {"proof_marker": "aegis-flag-1234"},
                        },
                    }
                ],
            }
        ]
    }
    crew_report = {
        "findings": [
            {
                "vuln_type": "SQL Injection (SQLi)",
                "severity": "HIGH",
                "target_endpoint": "http://sandbox/login",
                "description": "Crew saw the same injection.",
                "proof_level": "detected",
                "evidences": [
                    {
                        "payload_used": "GET http://sandbox/login?q='",
                        "loot_data": {
                            "tool": "Verify Network Service Endpoint",
                            "status": "SUCCESS",
                            "response_excerpt": "syntax error at or near",
                        },
                    }
                ],
            },
            {
                "vuln_type": "Exposed configuration file",
                "severity": "MEDIUM",
                "target_endpoint": "http://sandbox/.env",
                "description": "Claimed without tool output.",
                "proof_level": "detected",
                "evidences": [],
            },
        ]
    }

    findings, _ = _ingest(report, crew_report)

    assert len(findings) == 2
    sqli, exposed = findings
    assert sqli["source"] == "worker-pentest"
    assert sqli["proof_level"] == "exploited"
    assert [e["payload_used"] for e in sqli["evidences"]] == [
        "' UNION SELECT secret FROM users--",
        "GET http://sandbox/login?q='",
    ]
    assert exposed["source"] == "agent-crew"
    assert exposed["proof_level"] == "unverified"


def test_ingest_findings_fills_in_remediation_when_producer_omitted_it():
    report = {
        "vulnerabilities": [
            {
                "vuln_type": "SQL Injection (SQLi)",
                "severity": "CRITICAL",
                "target_endpoint": "http://sandbox/login",
                "description": "desc",
                "evidences": [
                    {"payload_used": "'", "loot_data": {"status": "SUCCESS"}}
                ],
            }
        ]
    }

    [finding], _ = _ingest(report, None)

    assert finding["remediation"] != ""


def test_ingest_findings_enriches_explicitly_empty_remediation():
    report = {
        "vulnerabilities": [
            {
                "vuln_type": "SQL Injection (SQLi)",
                "severity": "CRITICAL",
                "target_endpoint": "http://sandbox/login",
                "description": "desc",
                "remediation": "",
                "evidences": [
                    {"payload_used": "'", "loot_data": {"status": "SUCCESS"}}
                ],
            }
        ]
    }

    [finding], _ = _ingest(report, None)

    assert finding["remediation"] != ""


def test_ingest_findings_keeps_producer_supplied_remediation():
    crew_report = {
        "findings": [
            {
                "vuln_type": "SQL Injection (SQLi)",
                "severity": "CRITICAL",
                "target_endpoint": "http://sandbox/login",
                "description": "desc",
                "remediation": "Agent-Crew's specific guidance for this finding.",
                "evidences": [
                    {
                        "payload_used": "'",
                        "loot_data": {
                            "status": "SUCCESS",
                            "response_excerpt": "error",
                        },
                    }
                ],
            }
        ]
    }

    [finding], _ = _ingest(None, crew_report)

    assert finding["remediation"] == "Agent-Crew's specific guidance for this finding."


def test_ingest_findings_leaves_remediation_empty_for_unmatched_vuln_type():
    report = {
        "vulnerabilities": [
            {
                "vuln_type": "Known CVE (template-matched)",
                "severity": "HIGH",
                "target_endpoint": "http://sandbox/",
                "description": "desc",
                "evidences": [
                    {"payload_used": "nuclei", "loot_data": {"status": "SUCCESS"}}
                ],
            }
        ]
    }

    [finding], _ = _ingest(report, None)

    assert finding["remediation"] == ""


def test_ingest_findings_logs_and_drops_non_conforming_findings():
    crew_report = {
        "findings": [
            {
                "vuln_type": "XSS",
                "severity": "High",
                "target_endpoint": "http://sandbox/",
                "description": "Wrong severity casing.",
            },
            "not-a-dict",
        ]
    }

    findings, logger = _ingest(None, crew_report)

    assert findings == []
    assert logger.warning.call_count == 2


@pytest.mark.parametrize(
    "crew_report",
    [
        None,
        {},
        {"findings": None},
        {"findings": "not-a-list"},
    ],
)
def test_ingest_findings_handles_missing_or_malformed_crew_report(crew_report):
    findings, logger = _ingest({"vulnerabilities": []}, crew_report)

    assert findings == []
    logger.warning.assert_not_called()


@pytest.mark.asyncio
async def test_graph_workflow_pentests_deployer_endpoint_not_graph_host():
    TARGETED_PENTEST_CALLS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_GRAPH_ENDPOINT_AUTHORITY",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_identify_attack_targets_with_external_url,
                mock_build_sandbox_topology,
                mock_save_vulnerabilities,
                mock_update_scan_crew_report,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_capture_run_targeted_pentest],
                ):
                    async with Worker(
                        env.client,
                        task_queue="CREWAI_TASK_QUEUE",
                        activities=[mock_run_crew_pentest],
                    ):
                        scan_id = str(uuid.uuid4())
                        await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[
                                scan_id,
                                "topology:target-admin",
                                "company-1",
                                "agent-1",
                            ],
                            id=f"test-graph-endpoint-authority-{scan_id}",
                            task_queue="TEST_GRAPH_ENDPOINT_AUTHORITY",
                        )

    assert TARGETED_PENTEST_CALLS == [
        {
            "target_host": f"svc-{scan_id}.aegis-war-room-{scan_id}.svc.cluster.local",
            "port": 80,
            "targets": TARGETED_PENTEST_CALLS[0]["targets"],
        }
    ]
    assert (
        TARGETED_PENTEST_CALLS[0]["targets"][0]["path"]
        == "http://source.example.test/admin?debug=true"
    )


def test_graph_driven_workflow_builds_crewai_activity_payload():
    payload = GraphDrivenPentestWorkflow._build_crew_pentest_request(
        scan_id="scan-1",
        sandbox_host="aegis-target.aegis-war-room-scan-1.svc.cluster.local",
        sandbox_port=8080,
        attack_targets=[
            {
                "path": "/search",
                "label": "default-search",
                "target_name": "aegis-target",
                "criticality": 5,
                "score": 9,
            }
        ],
        sandbox_request={
            "preferred_endpoint_workload": "aegis-target",
            "topology": {
                "containers": [{"name": "aegis-target", "image": "python:3.12-alpine"}]
            },
        },
        pentest_report={"status": "COMPLETED", "target_count": 1},
        seed_contract={"seed_flag": "aegis-flag-1234", "seeded_count": 0},
    )

    assert payload == {
        "scan_id": "scan-1",
        "sandbox_endpoint": {
            "host": "aegis-target.aegis-war-room-scan-1.svc.cluster.local",
            "port": 8080,
            "scheme": "http",
        },
        "targets": [
            {
                "path": "/search",
                "label": "default-search",
                "target_name": "aegis-target",
                "criticality": 5,
                "score": 9,
            }
        ],
        "topology_summary": {
            "preferred_endpoint_workload": "aegis-target",
            "container_count": 1,
            "pentest_status": "COMPLETED",
            "pentest_target_count": 1,
        },
        "seed_contract": {"seed_flag": "aegis-flag-1234", "seeded_count": 0},
        "pentest_report": {"status": "COMPLETED", "target_count": 1},
        "constraints": {
            "mode": "non_destructive",
            "allow_patch_apply": False,
            "allow_pr_create": False,
        },
    }


def test_graph_driven_workflow_builds_failed_crew_report_from_error():
    report = GraphDrivenPentestWorkflow._build_failed_crew_report(
        ApplicationError("ollama unreachable"),
    )

    assert report == {
        "status": "FAILED",
        "summary": "CrewAI pentest failed.",
        "error": "ollama unreachable",
    }


def test_graph_driven_workflow_crewai_schedule_to_start_timeout_covers_cold_ollama():
    # Must cover KEDA scaling crewai-worker from zero, and be overridable via env.
    assert brain_config.CREWAI_SCHEDULE_TO_START_TIMEOUT_SECONDS >= 300


def test_graph_driven_workflow_is_best_effort_on_crew_by_default():
    # Default policy: a missing/failed crew must not fail the scan.
    assert brain_config.CREWAI_REQUIRED is False


@pytest.mark.asyncio
async def test_build_sandbox_request_sets_jvm_resource_profile_for_cve_2017_5638():
    workflow_instance = GraphDrivenPentestWorkflow()

    sandbox_request = await workflow_instance._build_sandbox_request(
        scan_id="scan-1",
        target_image="aegis-cve-2017-5638:latest",
        workspace_id="company-1",
        selected_target_ids=None,
        attack_targets=[],
    )

    assert sandbox_request["resource_profile"] == "jvm"


@pytest.mark.asyncio
async def test_build_sandbox_request_omits_resource_profile_for_other_targets():
    workflow_instance = GraphDrivenPentestWorkflow()

    sandbox_request = await workflow_instance._build_sandbox_request(
        scan_id="scan-1",
        target_image="docker-vuln-sqli:latest",
        workspace_id="company-1",
        selected_target_ids=None,
        attack_targets=[],
    )

    assert "resource_profile" not in sandbox_request


@pytest.mark.asyncio
async def test_graph_driven_workflow_downloads_minio_artifact_before_deploying():
    CREATED_SANDBOX_REQUESTS.clear()
    CREWAI_REQUESTS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_GRAPH_MINIO",
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_save_vulnerabilities,
                mock_update_scan_crew_report,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_run_targeted_pentest],
                ):
                    async with Worker(
                        env.client,
                        task_queue="CREWAI_TASK_QUEUE",
                        activities=[mock_run_crew_pentest],
                    ):
                        scan_id = str(uuid.uuid4())
                        result = await env.client.execute_workflow(
                            GraphDrivenPentestWorkflow.run,
                            args=[
                                scan_id,
                                "minio://aegis-ingest/targets/sandbox.json",
                                "company-1",
                            ],
                            id=f"test-graph-pentest-minio-{scan_id}",
                            task_queue="TEST_QUEUE_GRAPH_MINIO",
                        )

    assert "topology:minio" in result
    assert CREATED_SANDBOX_REQUESTS[-1]["scan_id"] == scan_id
    assert CREATED_SANDBOX_REQUESTS[-1]["preferred_endpoint_workload"] == "web"
    assert "topology_json" in CREATED_SANDBOX_REQUESTS[-1]
    assert (
        CREWAI_REQUESTS[-1]["topology_summary"]["preferred_endpoint_workload"] == "web"
    )
    assert CREWAI_REQUESTS[-1]["pentest_report"]["status"] == "COMPLETED"


@pytest.mark.asyncio
async def test_pentest_workflow_rejects_invalid_topology_before_create_sandbox():
    CREATED_SANDBOX_REQUESTS.clear()
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue="TEST_QUEUE_INVALID_TOPOLOGY",
            workflows=[PentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_invalid_topology_artifact,
                mock_run_pentest,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    mock_create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                scan_id = str(uuid.uuid4())
                with pytest.raises(Exception) as exc_info:
                    await env.client.execute_workflow(
                        PentestWorkflow.run,
                        args=[
                            scan_id,
                            "minio://aegis-ingest/targets/invalid-sandbox.json",
                        ],
                        id=f"test-invalid-topology-{scan_id}",
                        task_queue="TEST_QUEUE_INVALID_TOPOLOGY",
                    )

    assert "Invalid sandbox topology" in str(exc_info.value.__cause__)
    assert CREATED_SANDBOX_REQUESTS == []


def test_graph_driven_workflow_filters_selected_topology_targets():
    workflow = GraphDrivenPentestWorkflow()
    targets = workflow._normalize_targets(
        [
            {
                "entry_id": "entry-auth",
                "target_id": "target-auth",
                "target_name": "auth-service",
                "target_path": "/login",
                "score": 100,
            },
            {
                "entry_id": "entry-admin",
                "target_id": "target-admin",
                "target_name": "admin-service",
                "target_path": "/admin",
                "score": 90,
            },
        ]
    )

    selected_ids = workflow._parse_topology_target_ids("topology:target-admin")
    filtered = workflow._filter_targets(targets, selected_ids)

    assert len(filtered) == 1
    assert filtered[0]["target_id"] == "target-admin"


def test_graph_driven_workflow_selects_preferred_endpoint_workload():
    workflow = GraphDrivenPentestWorkflow()
    topology = {
        "containers": [
            {"name": "web-frontend", "image": "nginx:1.27"},
            {"id": "container-api", "name": "api", "image": "ghcr.io/aegis/api:anon"},
        ]
    }
    attack_targets = [
        {
            "target_name": "api",
            "entry_name": "api",
            "label": "api",
            "target_id": "target-api",
        }
    ]

    assert (
        workflow._select_preferred_endpoint_workload(topology, attack_targets) == "api"
    )
    assert (
        workflow._select_preferred_endpoint_workload(
            topology,
            [],
            {"container-api"},
        )
        == "api"
    )


def test_graph_driven_workflow_uses_graph_targets_when_selected_filter_is_too_strict():
    workflow = GraphDrivenPentestWorkflow()
    targets = workflow._normalize_targets(
        [
            {
                "entry_id": "route-cadvisor",
                "target_id": "route-cadvisor",
                "target_name": "cadvisor-vm-epitech",
                "target_path": "/metrics",
                "criticality": 60,
                "path_length": 0,
                "score": 6000,
            }
        ]
    )

    filtered = workflow._filter_targets(targets, {"container-cadvisor"})

    assert filtered == []
    assert targets[0]["score"] == 6000
    assert targets[0]["criticality"] == 60


def test_graph_driven_workflow_deprioritizes_observability_endpoint():
    workflow = GraphDrivenPentestWorkflow()
    topology = {
        "containers": [
            {
                "name": "backrest-vm-epitech",
                "image": "garethgeorge/backrest:latest",
                "ports": [{"number": 9898}],
            },
            {
                "name": "cadvisor-vm-epitech",
                "image": "gcr.io/cadvisor/cadvisor:latest",
                "ports": [{"number": 8080}],
            },
            {
                "name": "prometheus-vm-epitech",
                "image": "prom/prometheus:latest",
                "ports": [{"number": 9090}],
            },
        ]
    }
    attack_targets = [
        {
            "target_name": "cadvisor-vm-epitech",
            "entry_name": "cadvisor-vm-epitech",
            "label": "cadvisor-vm-epitech",
            "target_id": "target-cadvisor",
        }
    ]

    assert (
        workflow._select_preferred_endpoint_workload(topology, attack_targets)
        == "backrest-vm-epitech"
    )


@pytest.mark.asyncio
async def test_long_running_activities_declare_a_heartbeat_timeout():
    # Without a heartbeat_timeout, a worker dying mid-attack leaves the scan
    # stuck until schedule_to_close (30 min).
    HEARTBEAT_TIMEOUTS.clear()
    await test_graph_driven_pentest_workflow_success()

    for name in ("run_targeted_pentest", "run_crew_pentest"):
        timeout = HEARTBEAT_TIMEOUTS[name]
        assert timeout is not None, name
        assert timedelta(seconds=30) <= timeout <= timedelta(minutes=5), name


DISCOVER_PORT_CALLS = []


@activity.defn(name="CreateSandbox")
async def mock_create_sandbox_bare_ip(request: dict) -> dict:
    return {
        "namespace": f"aegis-war-room-{request['scan_id']}",
        "endpoint": "10.1.2.3",
        "endpoint_workload": "target",
    }


@activity.defn(name="discover_open_ports")
async def mock_discover_open_ports_none(host: str) -> dict:
    DISCOVER_PORT_CALLS.append(host)
    return {"port": None, "raw": "all ports closed"}


@activity.defn(name="discover_open_ports")
async def mock_discover_open_ports_8080(host: str) -> dict:
    DISCOVER_PORT_CALLS.append(host)
    return {"port": 8080, "raw": "8080/tcp open"}


async def _run_graph_workflow(queue, create_sandbox, discover=None, args_extra=()):
    crew_activities = [mock_run_crew_pentest] + ([discover] if discover else [])
    async with await WorkflowEnvironment.start_time_skipping() as env:
        async with Worker(
            env.client,
            task_queue=queue,
            workflows=[GraphDrivenPentestWorkflow],
            activities=[
                mock_update_scan_status,
                mock_update_scan_crew_report,
                mock_save_vulnerabilities,
                mock_generate_and_store_pdf_report,
                mock_validate_findings_schema,
                mock_seed_target_databases,
                mock_download_minio_artifact,
                mock_identify_attack_targets,
                mock_build_sandbox_topology,
                mock_refund_scan_tokens,
            ],
        ):
            async with Worker(
                env.client,
                task_queue="DEPLOYER_TASK_QUEUE",
                activities=[
                    create_sandbox,
                    mock_destroy_sandbox,
                    mock_seed_target_databases,
                ],
            ):
                async with Worker(
                    env.client,
                    task_queue="PENTEST_TASK_QUEUE",
                    activities=[mock_capture_run_targeted_pentest],
                ):
                    async with Worker(
                        env.client,
                        task_queue="CREWAI_TASK_QUEUE",
                        activities=crew_activities,
                    ):
                        scan_id = str(uuid.uuid4())
                        company_id = "company-custom"
                        try:
                            await env.client.execute_workflow(
                                GraphDrivenPentestWorkflow.run,
                                args=[scan_id, "nginx:latest", company_id, "", 15],
                                id=f"{queue}-{scan_id}",
                                task_queue=queue,
                            )
                            return scan_id, company_id, None
                        except WorkflowFailureError as exc:
                            return scan_id, company_id, exc


@pytest.mark.asyncio
async def test_custom_image_scan_fails_when_no_port_is_open():
    REFUND_CALLS.clear()
    DISCOVER_PORT_CALLS.clear()
    TARGETED_PENTEST_CALLS.clear()
    scan_id, company_id, exc = await _run_graph_workflow(
        "TEST_CUSTOM_IMAGE_NO_PORT",
        mock_create_sandbox_bare_ip,
        mock_discover_open_ports_none,
    )

    assert exc is not None
    assert isinstance(exc.cause, ApplicationError)
    assert exc.cause.type == "NoOpenPortError"
    assert DISCOVER_PORT_CALLS == ["10.1.2.3"]
    assert TARGETED_PENTEST_CALLS == []
    assert REFUND_CALLS == [(scan_id, company_id, 15)]


@pytest.mark.asyncio
async def test_custom_image_scan_uses_discovered_port():
    REFUND_CALLS.clear()
    DISCOVER_PORT_CALLS.clear()
    TARGETED_PENTEST_CALLS.clear()
    _, _, exc = await _run_graph_workflow(
        "TEST_CUSTOM_IMAGE_PORT_8080",
        mock_create_sandbox_bare_ip,
        mock_discover_open_ports_8080,
    )

    assert exc is None
    assert DISCOVER_PORT_CALLS == ["10.1.2.3"]
    assert [(c["target_host"], c["port"]) for c in TARGETED_PENTEST_CALLS] == [
        ("10.1.2.3", 8080)
    ]
    assert REFUND_CALLS == []


@pytest.mark.asyncio
async def test_scheme_endpoint_scan_never_discovers_ports():
    DISCOVER_PORT_CALLS.clear()
    TARGETED_PENTEST_CALLS.clear()
    scan_id, _, exc = await _run_graph_workflow(
        "TEST_SCHEME_ENDPOINT_NO_DISCOVERY",
        mock_create_sandbox,
        mock_discover_open_ports_8080,
    )

    assert exc is None
    assert DISCOVER_PORT_CALLS == []
    assert [(c["target_host"], c["port"]) for c in TARGETED_PENTEST_CALLS] == [
        (f"svc-{scan_id}.aegis-war-room-{scan_id}.svc.cluster.local", 80)
    ]


def test_is_bare_endpoint():
    f = GraphDrivenPentestWorkflow._is_bare_endpoint
    assert f("10.1.2.3")
    assert f(" 10.1.2.3 ")
    assert not f("http://svc.ns.svc.cluster.local:8080")
    assert not f("")
