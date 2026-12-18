import asyncio
import io
import json
import logging
import uuid
import grpc
from minio import Minio
from config.db import get_db_connection
import aegis.v2.scan_pb2 as scan_pb2
import aegis.v2.scan_pb2_grpc as scan_pb2_grpc
from .utils import to_pb_timestamp, with_identity
from .broadcaster import broadcaster
from .billing import BillingService, PRICING_MATRIX
from config.config import (
    BRAIN_TASK_QUEUE,
    MINIO_ACCESS_KEY,
    MINIO_ENDPOINT,
    MINIO_INGEST_BUCKET,
    MINIO_SECRET_KEY,
    MINIO_SECURE,
)
from models.audit_log import AuditLog
from config.db import get_session_factory
from services.neo4j_sandbox_topology import build_sandbox_topology
from services.registry_credentials import store_registry_credential

logger = logging.getLogger("aegis_brain_grpc")

MAX_SCAN_TARGET_IMAGE_LENGTH = 255


def _parse_topology_target_ids(target_image: str) -> list[str] | None:
    """Returns None if target_image is not a topology target, else the list of raw
    target ids (empty list means "all")."""
    value = (target_image or "").strip()
    if not value.lower().startswith("topology:"):
        return None
    _, raw_targets = value.split(":", 1)
    if raw_targets.strip().lower() == "all":
        return []
    return [item.strip() for item in raw_targets.split(",") if item.strip()]


def normalize_persisted_target_image(target_image: str) -> str:
    target_ids = _parse_topology_target_ids(target_image)
    if target_ids is not None:
        if not target_ids:
            return "topology:all"
        return f"topology:selection:{len(target_ids)}"

    value = (target_image or "").strip()
    if len(value) <= MAX_SCAN_TARGET_IMAGE_LENGTH:
        return value

    return value[: MAX_SCAN_TARGET_IMAGE_LENGTH - 3] + "..."


def _is_custom_image_target(target_image: str) -> bool:
    value = (target_image or "").strip().lower()
    if not value:
        return False
    if _parse_topology_target_ids(target_image) is not None:
        return False
    return not value.startswith(("minio://", "s3://", "minio:"))


def _build_custom_image_topology(target_image: str, registry_ref: str | None) -> dict:
    workload = {"name": "target", "image": target_image}
    if registry_ref:
        workload["registry"] = {"ref": registry_ref}
    return {"workloads": [workload], "databaseSchemas": [], "externalMocks": []}


def _upload_custom_image_artifact(
    scan_id: str, target_image: str, topology: dict
) -> str:
    client = Minio(
        MINIO_ENDPOINT,
        access_key=MINIO_ACCESS_KEY,
        secret_key=MINIO_SECRET_KEY,
        secure=MINIO_SECURE,
    )
    try:
        if not client.bucket_exists(MINIO_INGEST_BUCKET):
            client.make_bucket(MINIO_INGEST_BUCKET)
    except Exception as bucket_err:
        logger.warning(
            f"Failed to check/create bucket {MINIO_INGEST_BUCKET}: {bucket_err}"
        )
    key = f"custom-image-scans/{scan_id}.json"
    data = json.dumps(
        {"topology": topology, "target_image": target_image}, separators=(",", ":")
    ).encode("utf-8")
    client.put_object(
        MINIO_INGEST_BUCKET,
        key,
        io.BytesIO(data),
        length=len(data),
        content_type="application/json",
    )
    return f"minio:{key}"


class ScanService(scan_pb2_grpc.ScanServiceServicer):
    def __init__(self, temporal_client):
        self.temporal_client = temporal_client
        self.session_factory = get_session_factory()
        self.billing_service = BillingService()

    def _start_scan_db(
        self, scan_id, workflow_id, target_image, workspace_id, estimated_cost
    ):
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO scans (id, workspace_id, temporal_workflow_id, target_image, estimated_cost, status) VALUES (%s, %s, %s, %s, %s, 'PENDING') RETURNING started_at",
                (scan_id, workspace_id, workflow_id, target_image, estimated_cost),
            )
            started_at = cur.fetchone()[0]
            conn.commit()
            cur.close()
            return started_at
        finally:
            conn.close()

    async def _resolve_workload_count(
        self, target_image: str, workspace_id: str
    ) -> int:
        target_ids = _parse_topology_target_ids(target_image)
        if target_ids is None:
            return 1
        topology = await asyncio.to_thread(
            build_sandbox_topology, workspace_id, target_ids
        )
        containers = (
            topology.get("containers", []) if isinstance(topology, dict) else []
        )
        return max(len(containers), 1)

    def _update_scan_status_db(self, scan_id, status):
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute(
                "UPDATE scans SET status = %s WHERE id = %s",
                (status, scan_id),
            )
            conn.commit()
            cur.close()
        finally:
            conn.close()

    @with_identity
    async def StartScan(self, request, context, identity):
        workspace_id = identity.get("workspace_id")
        if not workspace_id:
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED, "Authentication required"
            )

        scan_id = str(uuid.uuid4())
        workflow_id = f"graph-pentest-workflow-{scan_id}"

        effective_target_image = request.target_image
        if _is_custom_image_target(effective_target_image):
            registry_ref = (
                scan_id
                if (request.HasField("registry") and request.registry.host)
                else None
            )
            try:
                if registry_ref:
                    await asyncio.to_thread(
                        store_registry_credential,
                        scan_id,
                        request.registry.host,
                        request.registry.username,
                        request.registry.password,
                    )
                effective_target_image = await asyncio.to_thread(
                    _upload_custom_image_artifact,
                    scan_id,
                    request.target_image,
                    _build_custom_image_topology(effective_target_image, registry_ref),
                )
            except Exception:
                logger.exception("Failed to prepare custom image scan artifact")
                await context.abort(
                    grpc.StatusCode.INTERNAL, "Failed to prepare custom image scan"
                )

        persisted_target_image = normalize_persisted_target_image(
            effective_target_image
        )

        try:
            workload_count = await self._resolve_workload_count(
                effective_target_image, workspace_id
            )
        except Exception:
            logger.exception("Failed to resolve workload count for scan cost")
            await context.abort(grpc.StatusCode.INTERNAL, "Failed to resolve scan cost")
        estimated_cost = workload_count * PRICING_MATRIX["WEBAPP"]

        started_at = await asyncio.to_thread(
            self._start_scan_db,
            scan_id,
            workflow_id,
            persisted_target_image,
            workspace_id,
            estimated_cost,
        )

        balance, error = await asyncio.to_thread(
            self.billing_service._adjust_tokens_db_sync,
            workspace_id,
            -estimated_cost,
            "SCAN_START",
            scan_id,
        )
        if error:
            await asyncio.to_thread(self._update_scan_status_db, scan_id, "FAILED")
            status_code = (
                grpc.StatusCode.FAILED_PRECONDITION
                if "Insufficient" in error
                else grpc.StatusCode.INTERNAL
            )
            await context.abort(status_code, error)

        # Log to Audit Trail
        try:
            with self.session_factory() as db:
                audit = AuditLog(
                    user_id=identity["user_id"],
                    workspace_id=workspace_id,
                    action="START_SCAN",
                    target_type="SCAN",
                    target_id=scan_id,
                    ip_address=context.peer(),
                    details={
                        "target_image": request.target_image,
                        "estimated_cost": estimated_cost,
                    },
                )
                db.add(audit)
                db.commit()
        except Exception:
            logger.exception("Failed to log scan start to audit trail")

        try:
            await self.temporal_client.start_workflow(
                "GraphDrivenPentestWorkflow",
                args=[
                    scan_id,
                    effective_target_image,
                    workspace_id,
                    "",
                    estimated_cost,
                ],
                id=workflow_id,
                task_queue=BRAIN_TASK_QUEUE,
            )
        except Exception as e:
            logger.error(f"Failed to start workflow: {e}")
            await asyncio.to_thread(self._update_scan_status_db, scan_id, "FAILED")
            _, refund_error = await asyncio.to_thread(
                self.billing_service._adjust_tokens_db_sync,
                workspace_id,
                estimated_cost,
                "SCAN_FAILURE_REFUND",
                scan_id,
            )
            if refund_error:
                logger.error(
                    f"Failed to refund {estimated_cost} tokens for scan {scan_id}: {refund_error}"
                )
            await context.abort(grpc.StatusCode.INTERNAL, "Failed to start workflow")

        logger.info(
            f"Started scan {scan_id} for image: {request.target_image} (Company: {workspace_id})"
        )
        return scan_pb2.StartScanResponse(
            scan_id=scan_id, status="PENDING", started_at=to_pb_timestamp(started_at)
        )

    def _get_scan_status_db(self, scan_id, workspace_id=None):
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            if workspace_id:
                cur.execute(
                    "SELECT status, started_at, completed_at, target_image, temporal_workflow_id, debug_bundle, crew_report_json, crew_report_markdown FROM scans WHERE id = %s AND workspace_id = %s",
                    (scan_id, workspace_id),
                )
            else:
                cur.execute(
                    "SELECT status, started_at, completed_at, target_image, temporal_workflow_id, debug_bundle, crew_report_json, crew_report_markdown FROM scans WHERE id = %s",
                    (scan_id,),
                )
            row = cur.fetchone()
            cur.close()
            return row
        finally:
            conn.close()

    @with_identity
    async def GetScanStatus(self, request, context, identity):
        workspace_id = identity.get("workspace_id")
        role = identity.get("role")

        # Superadmin/Admin can see all scans
        if role in ["superadmin", "admin"]:
            workspace_id = None
        elif not workspace_id:
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED, "Authentication required"
            )

        row = await asyncio.to_thread(
            self._get_scan_status_db, request.scan_id, workspace_id
        )
        if not row:
            await context.abort(
                grpc.StatusCode.NOT_FOUND, "Scan not found or access denied"
            )

        (
            status,
            started_at,
            completed_at,
            target_image,
            wf_id,
            debug_bundle,
            crew_report_json,
            crew_report_markdown,
        ) = row
        resp = scan_pb2.GetScanStatusResponse(
            scan_id=str(request.scan_id),
            status=str(status) if status else "",
            temporal_workflow_id=str(wf_id) if wf_id else "",
            target_image=str(target_image) if target_image else "",
            debug_bundle=str(debug_bundle) if debug_bundle else "",
            crew_report_json=str(crew_report_json) if crew_report_json else "",
            crew_report_markdown=str(crew_report_markdown)
            if crew_report_markdown
            else "",
        )
        if started_at:
            resp.started_at.CopyFrom(to_pb_timestamp(started_at))
        if completed_at:
            resp.completed_at.CopyFrom(to_pb_timestamp(completed_at))
        return resp

    def _list_scans_db(self, workspace_id=None):
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            if workspace_id:
                cur.execute(
                    "SELECT s.id, s.temporal_workflow_id, s.target_image, s.status, s.started_at, s.completed_at, c.name, s.debug_bundle FROM scans s JOIN workspaces c ON s.workspace_id = c.id WHERE s.workspace_id = %s ORDER BY s.started_at DESC",
                    (workspace_id,),
                )
            else:
                cur.execute(
                    "SELECT s.id, s.temporal_workflow_id, s.target_image, s.status, s.started_at, s.completed_at, c.name, s.debug_bundle FROM scans s JOIN workspaces c ON s.workspace_id = c.id ORDER BY s.started_at DESC"
                )
            rows = cur.fetchall()
            cur.close()
            return rows
        finally:
            conn.close()

    @with_identity
    async def ListScans(self, request, context, identity):
        workspace_id = identity.get("workspace_id")
        role = identity.get("role")

        # Superadmin/Admin see all scans
        if role in ["superadmin", "admin"]:
            workspace_id = None
        elif not workspace_id:
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED, "Authentication required"
            )

        rows = await asyncio.to_thread(self._list_scans_db, workspace_id)
        scans = []
        for row in rows:
            (
                scan_id,
                wf_id,
                target,
                status,
                started,
                completed,
                company_name,
                debug_bundle,
            ) = row
            detail = scan_pb2.ScanDetails(
                scan_id=str(scan_id) if scan_id else "",
                temporal_workflow_id=str(wf_id) if wf_id else "",
                target_image=str(target) if target else "",
                status=str(status) if status else "",
                company_name=str(company_name) if company_name else "",
                debug_bundle=str(debug_bundle) if debug_bundle else "",
            )
            if started:
                detail.started_at.CopyFrom(to_pb_timestamp(started))
            if completed:
                detail.completed_at.CopyFrom(to_pb_timestamp(completed))
            scans.append(detail)
        return scan_pb2.ListScansResponse(scans=scans)

    def _get_scan_report_db(self, scan_id, workspace_id=None):
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            if workspace_id:
                cur.execute(
                    "SELECT report_pdf FROM scans WHERE id = %s AND workspace_id = %s",
                    (scan_id, workspace_id),
                )
            else:
                cur.execute(
                    "SELECT report_pdf FROM scans WHERE id = %s",
                    (scan_id,),
                )
            row = cur.fetchone()
            cur.close()
            return row[0] if row else None
        finally:
            conn.close()

    @with_identity
    async def GetScanReport(self, request, context, identity):
        workspace_id = identity.get("workspace_id")
        role = identity.get("role")

        if role in ["superadmin", "admin"]:
            workspace_id = None
        elif not workspace_id:
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED, "Authentication required"
            )

        pdf_bytes = await asyncio.to_thread(
            self._get_scan_report_db, request.scan_id, workspace_id
        )
        if pdf_bytes is None:
            await context.abort(
                grpc.StatusCode.NOT_FOUND, "Scan/report not found or access denied"
            )
        return scan_pb2.GetScanReportResponse(pdf_data=pdf_bytes)

    @with_identity
    async def WatchScanStatus(self, request, context, identity):
        workspace_id = identity.get("workspace_id")
        if not workspace_id:
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED, "Authentication required"
            )

        # Optional: verify that the requested scan_id belongs to the company before registering
        if request.scan_id:
            row = await asyncio.to_thread(
                self._get_scan_status_db, request.scan_id, workspace_id
            )
            if not row:
                await context.abort(
                    grpc.StatusCode.NOT_FOUND, "Scan not found or access denied"
                )

        q = broadcaster.register()
        try:
            while True:
                try:
                    update = await asyncio.wait_for(q.get(), timeout=20.0)
                    event_type, data = update

                    if event_type != "scan":
                        continue

                    scan_id, status = data

                    if request.scan_id:
                        if request.scan_id != scan_id:
                            continue
                    elif not await asyncio.to_thread(
                        self._get_scan_status_db, scan_id, workspace_id
                    ):
                        continue
                    yield scan_pb2.WatchScanStatusResponse(
                        scan_id=scan_id, status=status
                    )
                except asyncio.TimeoutError:
                    yield scan_pb2.WatchScanStatusResponse(
                        scan_id="ping", status="HEARTBEAT"
                    )
        finally:
            broadcaster.unregister(q)
