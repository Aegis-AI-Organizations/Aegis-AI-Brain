from temporalio import activity
from config.db import get_db_connection
import logging
import json
from reports.engine import build_report
from services.proof_contract import dedupe_findings
from services.notifications import notify_workspace_members

logger = logging.getLogger(__name__)

TERMINAL_SCAN_STATUSES = {"COMPLETED", "FAILED", "CANCELLED"}
NOTIFY_STATUS_TYPES = {"COMPLETED": "scan_completed", "FAILED": "scan_failed"}


def _notify_scan_members(
    cur,
    scan_id: str,
    type: str,
    extra: dict | None = None,
    scan_row=None,
    dedupe: bool = False,
) -> None:
    """Fan a notification out to the scan's workspace members, never raising.

    Runs inside a SAVEPOINT so a failed INSERT cannot abort the caller's
    transaction. ``scan_row`` is an optional ``(workspace_id, target)`` tuple.
    """
    try:
        cur.execute("SAVEPOINT notif")
        try:
            if scan_row is None:
                cur.execute(
                    "SELECT workspace_id, target_image FROM scans WHERE id = %s",
                    (scan_id,),
                )
                scan_row = cur.fetchone()
            workspace_id, target = scan_row[0], scan_row[1]
            if workspace_id is None:
                cur.execute("RELEASE SAVEPOINT notif")
                return
            payload = {"scan_id": str(scan_id)}
            if type in NOTIFY_STATUS_TYPES.values():
                payload["target"] = target or ""
            payload.update(extra or {})
            opts = {"dedupe_by_scan": True} if dedupe else {}
            notify_workspace_members(cur, workspace_id, type, payload, **opts)
            cur.execute("RELEASE SAVEPOINT notif")
        except Exception:
            cur.execute("ROLLBACK TO SAVEPOINT notif")
            raise
    except Exception as e:
        logger.warning(f"Could not create {type} notification for scan {scan_id}: {e}")


def _execute_status_update(scan_id: str, new_status: str):
    """Internal helper to execute the SQL update."""
    logger.info(f"Updating scan {scan_id} status to {new_status}...")
    conn = get_db_connection()
    if not conn:
        raise Exception("Database connection failed")

    try:
        cur = conn.cursor()
        notify_type = NOTIFY_STATUS_TYPES.get(new_status)
        previous = None
        if notify_type:
            cur.execute(
                "SELECT status, workspace_id, target_image FROM scans WHERE id = %s FOR UPDATE",
                (scan_id,),
            )
            previous = cur.fetchone()
        if new_status in TERMINAL_SCAN_STATUSES:
            cur.execute(
                "UPDATE scans SET status = %s, completed_at = CURRENT_TIMESTAMP WHERE id = %s",
                (new_status, scan_id),
            )
        else:
            cur.execute(
                "UPDATE scans SET status = %s WHERE id = %s", (new_status, scan_id)
            )

        if cur.rowcount == 0:
            raise Exception(f"Scan ID {scan_id} not found to update")

        if notify_type and previous is not None and previous[0] != new_status:
            _notify_scan_members(
                cur, scan_id, notify_type, scan_row=(previous[1], previous[2])
            )

        conn.commit()
        cur.close()
        logger.info(f"Scan {scan_id} status updated to {new_status}")

        # Notify gRPC streams
        from grpc_services.broadcaster import broadcaster

        broadcaster.broadcast("scan", (scan_id, new_status))
    except Exception as e:
        conn.rollback()
        logger.error(f"Error updating scan {scan_id} status: {e}")
        raise e
    finally:
        conn.close()


@activity.defn
async def update_scan_status(scan_id: str, new_status: str) -> str:
    """
    Updates the status of a specific scan in the PostgreSQL database.
    """
    logger.info(f"Activity update_scan_status started for scan {scan_id}")
    _execute_status_update(scan_id, new_status)
    return f"Successfully updated scan {scan_id} to status {new_status}"


def _execute_update_scan_debug_bundle(scan_id: str, debug_bundle: str):
    """Internal helper to persist the latest sandbox debug bundle reference."""
    logger.info(f"Updating scan {scan_id} debug bundle reference...")
    conn = get_db_connection()
    if not conn:
        raise Exception("Database connection failed")

    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE scans SET debug_bundle = %s WHERE id = %s",
            (debug_bundle, scan_id),
        )

        if cur.rowcount == 0:
            raise Exception(f"Scan ID {scan_id} not found to update debug bundle")

        conn.commit()
        cur.close()
        logger.info(f"Scan {scan_id} debug bundle reference updated")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error updating scan {scan_id} debug bundle reference: {e}")
        raise e
    finally:
        conn.close()


@activity.defn
async def update_scan_debug_bundle(scan_id: str, debug_bundle: str) -> str:
    """
    Stores the latest Deployer debug bundle reference for a scan.
    """
    if not debug_bundle:
        return f"No debug bundle reference to update for scan {scan_id}"

    logger.info(f"Activity update_scan_debug_bundle started for scan {scan_id}")
    _execute_update_scan_debug_bundle(scan_id, debug_bundle)
    return f"Successfully updated scan {scan_id} debug bundle"


def _execute_update_scan_crew_report(
    scan_id: str, crew_report_json: str, crew_report_markdown: str
):
    """Internal helper to persist the latest CrewAI JSON and markdown output."""
    logger.info(f"Updating scan {scan_id} CrewAI report artifacts...")
    conn = get_db_connection()
    if not conn:
        raise Exception("Database connection failed")

    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE scans SET crew_report_json = %s, crew_report_markdown = %s WHERE id = %s",
            (crew_report_json, crew_report_markdown, scan_id),
        )

        if cur.rowcount == 0:
            raise Exception(f"Scan ID {scan_id} not found to update CrewAI report")

        conn.commit()
        cur.close()
        logger.info(f"Scan {scan_id} CrewAI report artifacts updated")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error updating scan {scan_id} CrewAI report artifacts: {e}")
        raise e
    finally:
        conn.close()


@activity.defn
async def update_scan_crew_report(
    scan_id: str, crew_report_json: str, crew_report_markdown: str
) -> str:
    """Stores the latest CrewAI report artifacts for a scan."""
    if not crew_report_json and not crew_report_markdown:
        return f"No CrewAI report to update for scan {scan_id}"

    logger.info(f"Activity update_scan_crew_report started for scan {scan_id}")
    _execute_update_scan_crew_report(scan_id, crew_report_json, crew_report_markdown)
    return f"Successfully updated CrewAI report for scan {scan_id}"


def _execute_save_vulnerabilities(scan_id: str, vulnerabilities: list) -> int:
    """Internal helper to insert vulnerabilities and their evidences."""

    vulnerabilities = dedupe_findings(vulnerabilities)
    logger.info(f"Saving {len(vulnerabilities)} vulnerabilities for scan {scan_id}...")
    conn = get_db_connection()
    if not conn:
        raise Exception("Database connection failed")

    try:
        cur = conn.cursor()
        for v in vulnerabilities:
            cur.execute(
                """
                INSERT INTO vulnerabilities (scan_id, vuln_type, severity, target_endpoint, description, source, proof_level, remediation)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id;
                """,
                (
                    scan_id,
                    v.get("vuln_type"),
                    v.get("severity"),
                    v.get("target_endpoint"),
                    v.get("description"),
                    v.get("source"),
                    v.get("proof_level"),
                    v.get("remediation"),
                ),
            )
            vuln_id = cur.fetchone()[0]

            for ev in v.get("evidences", []):
                cur.execute(
                    """
                    INSERT INTO evidences (vulnerability_id, payload_used, loot_data)
                    VALUES (%s, %s, %s);
                    """,
                    (
                        vuln_id,
                        ev.get("payload_used"),
                        json.dumps(ev.get("loot_data"))
                        if ev.get("loot_data")
                        else None,
                    ),
                )

        critical_count = sum(
            1
            for v in vulnerabilities
            if str(v.get("severity") or "").upper() == "CRITICAL"
        )
        if critical_count:
            _notify_scan_members(
                cur,
                scan_id,
                "critical_vulnerability",
                {"count": critical_count},
                dedupe=True,
            )

        conn.commit()
        cur.close()
        logger.info(f"Saved {len(vulnerabilities)} vulnerabilities for scan {scan_id}")
        return len(vulnerabilities)
    except Exception as e:
        conn.rollback()
        logger.error(f"Error saving vulnerabilities for scan {scan_id}: {e}")
        raise e
    finally:
        conn.close()


@activity.defn
async def save_vulnerabilities(scan_id: str, vulnerabilities: list) -> str:
    """
    Saves a list of vulnerabilities and their evidences to the PostgreSQL database.
    """
    if not vulnerabilities:
        logger.info(f"No vulnerabilities to save for scan {scan_id}")
        return f"No vulnerabilities to save for scan {scan_id}"

    logger.info(f"Activity save_vulnerabilities started for scan {scan_id}")
    saved_count = _execute_save_vulnerabilities(scan_id, vulnerabilities)
    return f"Successfully saved {saved_count} vulnerabilities for scan {scan_id}"


def _execute_generate_and_store_pdf_report(
    scan_id: str, vulnerabilities: list, crew_report_markdown: str = ""
):
    """Generates PDF bytes in memory and stores them in scans.report_pdf."""
    # Same dedupe_findings save_vulnerabilities already applies before the DB
    # insert -- a graph-driven scan re-runs whole-server tools (Nikto/nuclei)
    # once per attack path, producing genuine duplicate findings for
    # path-agnostic tools. Without this, the PDF's vulnerability count
    # diverges from what's actually stored and shown on the Dashboard.
    vulnerabilities = dedupe_findings(vulnerabilities)
    logger.info(
        f"Generating PDF report for scan {scan_id} with {len(vulnerabilities)} vulnerabilities..."
    )
    conn = get_db_connection()
    if not conn:
        raise Exception("Database connection failed")

    report_pdf = build_report(
        scan_id, vulnerabilities, crew_report_markdown=crew_report_markdown
    )

    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE scans SET report_pdf = %s WHERE id = %s", (report_pdf, scan_id)
        )

        if cur.rowcount == 0:
            raise Exception(f"Scan ID {scan_id} not found to store PDF report")

        _notify_scan_members(cur, scan_id, "report_ready", dedupe=True)

        conn.commit()
        cur.close()
        logger.info(f"Stored PDF report for scan {scan_id} ({len(report_pdf)} bytes)")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error storing PDF report for scan {scan_id}: {e}")
        raise e
    finally:
        conn.close()


@activity.defn
async def generate_and_store_pdf_report(
    scan_id: str, vulnerabilities: list, crew_report_markdown: str = ""
) -> str:
    """
    Generates a structured PDF report in memory and stores it in scans.report_pdf.
    """
    logger.info(f"Activity generate_and_store_pdf_report started for scan {scan_id}")
    _execute_generate_and_store_pdf_report(
        scan_id, vulnerabilities, crew_report_markdown
    )
    return f"Successfully generated and stored PDF report for scan {scan_id}"
