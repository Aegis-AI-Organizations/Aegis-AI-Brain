#!/usr/bin/env python3
"""One-time backfill: copy `companyId` -> `workspaceId` on existing Neo4j nodes.

Not imported by the application. Run manually after the Task 6 code deploy,
against each environment's Neo4j, using the same HTTP transaction API as
`Neo4jAttackTargetService._execute_query`.

Usage:
    NEO4J_URL=http://localhost:55501 NEO4J_USER=neo4j NEO4J_PASSWORD=... \
        python scripts/neo4j_backfill_workspace_id.py
"""

import base64
import json
import os
import sys
from urllib import error, request

NEO4J_URL = os.getenv("NEO4J_URL", "http://localhost:55501")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "neo4j_password")
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE", "neo4j")

LABELS = [
    "Host",
    "Container",
    "Process",
    "Network",
    "Route",
    "RouteEndpoint",
    "DatabaseSchema",
]

# Large-graph safety: batch the SET/REMOVE in bounded transactions instead of
# one MATCH ... SET over the whole label.
BATCH_SIZE = 5000


def _auth_header() -> str:
    raw = f"{NEO4J_USER}:{NEO4J_PASSWORD}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _execute(cypher: str, parameters: dict | None = None) -> list[list]:
    payload = {"statements": [{"statement": cypher, "parameters": parameters or {}}]}
    req = request.Request(
        f"{NEO4J_URL.rstrip('/')}/db/{NEO4J_DATABASE}/tx/commit",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": _auth_header(),
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=30) as response:
            body = json.loads(response.read().decode("utf-8"))
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Neo4j query failed with HTTP {exc.code}: {detail}"
        ) from exc

    if body.get("errors"):
        messages = [
            f"{item.get('code', 'unknown')}: {item.get('message', 'unknown error')}"
            for item in body["errors"]
        ]
        raise RuntimeError(f"Neo4j execution errors: {'; '.join(messages)}")

    results = body.get("results", [])
    if not results:
        return []
    return [row.get("row", []) for row in results[0].get("data", [])]


def _count_pending(label: str) -> int:
    # Matches the backfill's own WHERE clause exactly, so the pre-check total
    # always equals what will actually be updated.
    rows = _execute(
        f"""
        MATCH (n:{label})
        WHERE n.companyId IS NOT NULL AND n.workspaceId IS NULL
        RETURN count(n) AS c
        """
    )
    return int(rows[0][0]) if rows else 0


def _count_raw_company_id(label: str) -> int:
    # Unguarded count, for the final spot-check: any node still carrying
    # companyId at all, regardless of workspaceId.
    rows = _execute(
        f"MATCH (n:{label}) WHERE n.companyId IS NOT NULL RETURN count(n) AS c"
    )
    return int(rows[0][0]) if rows else 0


def _count_done(label: str) -> int:
    rows = _execute(
        f"MATCH (n:{label}) WHERE n.workspaceId IS NOT NULL RETURN count(n) AS c"
    )
    return int(rows[0][0]) if rows else 0


def _backfill_label(label: str) -> int:
    total_updated = 0
    while True:
        rows = _execute(
            f"""
            MATCH (n:{label})
            WHERE n.companyId IS NOT NULL AND n.workspaceId IS NULL
            WITH n LIMIT $batch_size
            SET n.workspaceId = n.companyId
            REMOVE n.companyId
            RETURN count(n) AS updated
            """,
            {"batch_size": BATCH_SIZE},
        )
        updated = int(rows[0][0]) if rows else 0
        total_updated += updated
        if updated < BATCH_SIZE:
            break
    return total_updated


def main() -> int:
    print(f"Pre-check: nodes with companyId set, per label (target: {NEO4J_URL})")
    pre_counts = {}
    for label in LABELS:
        count = _count_pending(label)
        pre_counts[label] = count
        print(f"  {label}: {count}")

    total_pre = sum(pre_counts.values())
    if total_pre == 0:
        print("Nothing to backfill.")
        return 0

    print("\nBackfilling (idempotent, safe to re-run)...")
    post_counts = {}
    for label in LABELS:
        updated = _backfill_label(label)
        post_counts[label] = updated
        print(f"  {label}: updated {updated}")

    total_updated = sum(post_counts.values())
    print(f"\nTotal updated: {total_updated} (pre-check total was {total_pre})")

    if total_updated != total_pre:
        print(
            "WARNING: updated count does not match pre-check count "
            "(concurrent writes during backfill?)",
            file=sys.stderr,
        )

    print("\nVerification:")
    remaining = sum(_count_raw_company_id(label) for label in LABELS)
    migrated = sum(_count_done(label) for label in LABELS)
    print(f"  remaining companyId nodes: {remaining} (expect 0)")
    print(f"  workspaceId nodes: {migrated}")

    return 1 if remaining != 0 else 0


if __name__ == "__main__":
    sys.exit(main())
