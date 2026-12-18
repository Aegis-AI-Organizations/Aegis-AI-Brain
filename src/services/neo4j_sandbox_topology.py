import base64
import json
import logging
import re
from typing import Any
from urllib import error, request

from config.config import NEO4J_DATABASE, NEO4J_PASSWORD, NEO4J_URL, NEO4J_USER

logger = logging.getLogger("aegis_brain.neo4j_sandbox_topology")


class Neo4jSandboxTopologyService:
    def __init__(
        self,
        url: str = NEO4J_URL,
        user: str = NEO4J_USER,
        password: str = NEO4J_PASSWORD,
        database: str = NEO4J_DATABASE,
    ):
        self.url = url.rstrip("/")
        self.user = user
        self.password = password
        self.database = database

    def build_sandbox_topology(
        self, workspace_id: str, target_ids: list[str] | None = None
    ) -> dict[str, Any]:
        workspace_id = workspace_id.strip()
        if not workspace_id:
            return {"containers": [], "databaseSchemas": [], "externalMocks": []}

        normalized_ids = sorted(
            {target_id.strip() for target_id in target_ids or [] if target_id.strip()}
        )
        parameters: dict[str, Any] = {"workspace_id": workspace_id}
        target_filter = ""
        if normalized_ids:
            parameters["target_ids"] = normalized_ids
            target_filter = """
              AND (
                c.id IN $target_ids
                OR c.rawId IN $target_ids
                OR c.name IN $target_ids
                OR EXISTS {
                  MATCH (r:Route)
                  WHERE r.workspaceId = $workspace_id
                    AND (
                      r.id IN $target_ids
                      OR r.rawId IN $target_ids
                      OR r.targetName IN $target_ids
                      OR r.sourceName IN $target_ids
                    )
                    AND (
                      r.targetName = c.name
                      OR r.sourceName = c.name
                      OR r.targetName = c.rawId
                      OR r.sourceName = c.rawId
                    )
                }
              )
            """

        cypher = """
        MATCH (c:Container)
        WHERE c.workspaceId = $workspace_id
          AND coalesce(c.image, "") <> ""
          {target_filter}
        RETURN
          c.id AS id,
          coalesce(c.name, c.rawId, c.id) AS name,
          c.image AS image,
          coalesce(c.env, []) AS env,
          coalesce(c.labels, []) AS labels,
          coalesce(c.networks, []) AS networks,
          coalesce(c.ports, []) AS ports,
          coalesce(c.exposedPorts, []) AS exposed_ports,
          coalesce(c.imageArchiveRef, "") AS image_archive_ref,
          coalesce(c.imageArchiveObject, "") AS image_archive_object,
          coalesce(c.rawId, "") AS raw_id,
          coalesce(c.name, "") AS raw_name
        ORDER BY name ASC
        LIMIT 30
        """.format(target_filter=target_filter)

        logger.info(
            "Building sandbox topology from Neo4j workspace_id=%s selected_targets=%d",
            workspace_id,
            len(normalized_ids),
        )
        rows = self._execute_query(cypher, parameters)
        containers = [self._row_to_container(row) for row in rows if len(row) >= 8]
        containers = [container for container in containers if container.get("image")]
        routes = self._load_routes(workspace_id, containers, normalized_ids)
        database_schemas = self._load_database_schemas(workspace_id, containers)

        logger.info(
            "Neo4j sandbox topology contains %d container workload(s), %d route(s), and %d database schema(s)",
            len(containers),
            len(routes),
            len(database_schemas),
        )
        return {
            "containers": [self._strip_container_metadata(item) for item in containers],
            "routes": routes,
            "databaseSchemas": database_schemas,
            "externalMocks": [],
        }

    def _load_routes(
        self,
        workspace_id: str,
        containers: list[dict[str, Any]],
        target_ids: list[str],
    ) -> list[dict[str, str]]:
        workload_names = sorted(
            {str(container.get("name") or "").strip() for container in containers}
        )
        raw_ids = sorted(
            {str(container.get("id") or "").strip() for container in containers}
        )
        if not workload_names and not raw_ids:
            return []

        parameters: dict[str, Any] = {
            "workspace_id": workspace_id,
            "workload_names": workload_names,
            "raw_ids": raw_ids,
            "target_ids": target_ids,
        }
        route_filter = ""
        if target_ids:
            route_filter = """
              AND (
                r.id IN $target_ids
                OR r.rawId IN $target_ids
                OR r.sourceName IN $target_ids
                OR r.targetName IN $target_ids
                OR r.sourceName IN $workload_names
                OR r.targetName IN $workload_names
                OR r.sourceName IN $raw_ids
                OR r.targetName IN $raw_ids
              )
            """

        cypher = """
        MATCH (r:Route)
        WHERE r.workspaceId = $workspace_id
          AND coalesce(r.sourceName, "") <> ""
          AND coalesce(r.targetName, "") <> ""
          {route_filter}
        RETURN
          coalesce(r.sourceName, "") AS source,
          coalesce(r.targetName, "") AS target,
          coalesce(r.kind, "") AS kind
        ORDER BY source ASC, target ASC
        LIMIT 100
        """.format(route_filter=route_filter)

        rows = self._execute_query(cypher, parameters)
        known = set(workload_names) | {
            self._sanitize_name(name) for name in workload_names
        }
        routes: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for row in rows:
            if len(row) < 2:
                continue
            source = self._sanitize_name(str(row[0] or ""))
            target = self._sanitize_name(str(row[1] or ""))
            if not source or not target or source == target:
                continue
            if source not in known or target not in known:
                continue
            key = (source, target)
            if key in seen:
                continue
            seen.add(key)
            routes.append({"source": source, "target": target})
        return routes

    def _load_database_schemas(
        self,
        workspace_id: str,
        containers: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        source_container_names = sorted(
            {
                str(name).strip()
                for container in containers
                for name in (container.get("name"), container.get("_raw_name"))
                if str(name or "").strip()
            }
        )
        source_container_ids = sorted(
            {
                str(identifier).strip()
                for container in containers
                for identifier in (container.get("id"), container.get("_raw_id"))
                if str(identifier or "").strip()
            }
        )
        if not source_container_names and not source_container_ids:
            return []

        parameters: dict[str, Any] = {
            "workspace_id": workspace_id,
            "source_container_names": source_container_names,
            "source_container_ids": source_container_ids,
        }

        cypher = """
        MATCH (d:DatabaseSchema)
        WHERE d.workspaceId = $workspace_id
          AND (
            d.sourceContainerId IN $source_container_ids
            OR d.sourceContainerName IN $source_container_names
          )
        RETURN
          coalesce(d.engine, "") AS engine,
          coalesce(d.host, "") AS host,
          d.port AS port,
          coalesce(d.databaseName, "") AS database_name,
          coalesce(d.username, "") AS username,
          coalesce(d.sourceContainerId, "") AS source_container_id,
          coalesce(d.sourceContainerName, "") AS source_container_name
        ORDER BY source_container_name ASC, database_name ASC, host ASC
        LIMIT 100
        """

        rows = self._execute_query(cypher, parameters)
        database_schemas: list[dict[str, Any]] = []
        seen: set[tuple[Any, ...]] = set()
        for row in rows:
            if len(row) < 7:
                continue
            port: int | None
            try:
                port = int(row[2])
            except (TypeError, ValueError):
                port = None

            schema = {
                "engine": str(row[0] or ""),
                "host": str(row[1] or ""),
                "port": port,
                "databaseName": str(row[3] or ""),
                "username": str(row[4] or ""),
                "sourceContainerId": str(row[5] or ""),
                "sourceContainerName": str(row[6] or ""),
            }
            if not schema["engine"] or not schema["host"]:
                continue
            key = tuple(schema.values())
            if key in seen:
                continue
            seen.add(key)
            database_schemas.append(schema)
        return database_schemas

    @staticmethod
    def _strip_container_metadata(container: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value for key, value in container.items() if not key.startswith("_")
        }

    def _auth_header(self) -> str:
        raw = f"{self.user}:{self.password}".encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def _execute_query(
        self, cypher: str, parameters: dict[str, Any]
    ) -> list[list[Any]]:
        payload = {"statements": [{"statement": cypher, "parameters": parameters}]}
        req = request.Request(
            f"{self.url}/db/{self.database}/tx/commit",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": self._auth_header(),
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        try:
            with request.urlopen(req, timeout=15) as response:
                body = json.loads(response.read().decode("utf-8"))
        except error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Neo4j topology query failed with HTTP {exc.code}: {detail}"
            ) from exc
        except Exception as exc:
            raise RuntimeError(f"Neo4j topology query failed: {exc}") from exc

        if body.get("errors"):
            messages = [
                f"{item.get('code', 'unknown')}: {item.get('message', 'unknown error')}"
                for item in body["errors"]
            ]
            raise RuntimeError(
                f"Neo4j topology execution errors: {'; '.join(messages)}"
            )

        results = body.get("results", [])
        if not results:
            return []
        return [row.get("row", []) for row in results[0].get("data", [])]

    def _row_to_container(self, row: list[Any]) -> dict[str, Any]:
        container_id, name, image, env, labels, networks, ports, exposed_ports = row[:8]
        image_archive_ref = str(row[8] or "") if len(row) > 8 else ""
        image_archive_object = str(row[9] or "") if len(row) > 9 else ""
        parsed_ports = self._parse_ports(exposed_ports) or self._parse_ports(ports)
        if not parsed_ports:
            parsed_ports = [{"number": 80, "protocol": "tcp"}]

        container = {
            "id": str(container_id or ""),
            "name": self._sanitize_name(str(name or "container")),
            "image": str(image or ""),
            "env": self._parse_env(env),
            "labels": self._parse_env(labels),
            "networks": self._parse_networks(networks),
            "ports": parsed_ports,
        }
        if image_archive_ref:
            container["image_archive_ref"] = image_archive_ref
        if image_archive_object:
            container["image_archive_object"] = image_archive_object
        if len(row) > 10 and row[10]:
            container["_raw_id"] = str(row[10])
        if len(row) > 11 and row[11]:
            container["_raw_name"] = str(row[11])
        return container

    @staticmethod
    def _sanitize_name(value: str) -> str:
        name = re.sub(r"[^a-z0-9-]+", "-", value.strip().lower())
        name = re.sub(r"-+", "-", name).strip("-")
        return name[:54] or "container"

    @staticmethod
    def _parse_env(value: Any) -> dict[str, str]:
        if isinstance(value, dict):
            return {str(key): str(item) for key, item in value.items() if str(key)}
        if not isinstance(value, list):
            return {}

        env: dict[str, str] = {}
        for item in value:
            if isinstance(item, str) and "=" in item:
                key, env_value = item.split("=", 1)
                key = key.strip()
                if key:
                    env[key] = env_value
        return env

    @staticmethod
    def _parse_ports(value: Any) -> list[dict[str, Any]]:
        if not isinstance(value, list):
            return []

        ports: list[dict[str, Any]] = []
        seen: set[int] = set()
        for item in value:
            port_number: int | None = None
            protocol = "tcp"

            if isinstance(item, dict):
                raw_number = (
                    item.get("number")
                    or item.get("container_port")
                    or item.get("containerPort")
                    or item.get("port")
                )
                protocol = str(item.get("protocol") or "tcp").lower()
                try:
                    port_number = int(raw_number)
                except (TypeError, ValueError):
                    port_number = None
            elif isinstance(item, str):
                parts = item.split(":")
                try:
                    port_number = int(parts[0])
                except (IndexError, ValueError):
                    port_number = None
                if len(parts) > 1 and parts[1]:
                    protocol = parts[1].lower()

            if not port_number or port_number in seen:
                continue
            seen.add(port_number)
            ports.append({"number": port_number, "protocol": protocol})
        return ports

    @staticmethod
    def _parse_networks(value: Any) -> list[str]:
        if not isinstance(value, list):
            return []
        networks = sorted({str(item).strip() for item in value if str(item).strip()})
        return networks


def build_sandbox_topology(
    workspace_id: str, target_ids: list[str] | None = None
) -> dict[str, Any]:
    return Neo4jSandboxTopologyService().build_sandbox_topology(
        workspace_id=workspace_id,
        target_ids=target_ids,
    )
