import json
from pathlib import Path

from temporalio import activity
from temporalio.api.enums.v1.task_queue_pb2 import TASK_QUEUE_TYPE_ACTIVITY
from temporalio.api.taskqueue.v1 import TaskQueue
from temporalio.api.workflowservice.v1 import DescribeTaskQueueRequest

from config.config import TEMPORAL_NAMESPACE
from services.temporal_client_holder import get_temporal_client

# Executable proof contract (vendored from Aegis-AI-Proto/schemas/). Loaded and
# evaluated here, inside an activity, so jsonschema never runs in the Temporal
# workflow sandbox.
_FINDING_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "services" / "finding.schema.json"
_finding_validator = None


def _get_finding_validator():
    global _finding_validator
    if _finding_validator is None:
        from jsonschema import Draft202012Validator

        schema = json.loads(_FINDING_SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        _finding_validator = Draft202012Validator(schema)
    return _finding_validator


@activity.defn
async def validate_findings_schema(report: dict) -> list[str]:
    """Validate a producer report against the shared proof schema.

    Returns the list of human-readable violations (empty when conformant).
    The workflow decides whether violations are fatal (reference scenario) or
    merely logged (contract §6 default). Never raises on a non-conforming
    finding, so the caller owns the policy.
    """
    findings = report.get("vulnerabilities") if isinstance(report, dict) else None
    if not isinstance(findings, list):
        return ["report.vulnerabilities must be a list"]
    validator = _get_finding_validator()
    violations: list[str] = []
    for index, finding in enumerate(findings):
        for error in sorted(validator.iter_errors(finding), key=lambda e: list(e.path)):
            location = "/".join(str(p) for p in error.path) or "<root>"
            violations.append(f"finding[{index}] {location}: {error.message}")
    return violations


@activity.defn
async def check_task_queue_pollers(task_queue: str) -> bool:
    client = get_temporal_client()
    response = await client.workflow_service.describe_task_queue(
        DescribeTaskQueueRequest(
            namespace=TEMPORAL_NAMESPACE,
            task_queue=TaskQueue(name=task_queue),
            task_queue_type=TASK_QUEUE_TYPE_ACTIVITY,
        )
    )
    return len(response.pollers) > 0
