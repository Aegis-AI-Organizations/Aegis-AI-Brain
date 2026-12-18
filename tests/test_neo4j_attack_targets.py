from unittest.mock import patch

from services.neo4j_attack_targets import Neo4jAttackTargetService


def test_identify_attack_targets_orders_and_normalizes_paths():
    rows = [
        [
            "entry-2",
            "public-web-2",
            "",
            "target-2",
            "redis-cache",
            "cache-ns",
            "service",
            "metrics",
            1,
            90,
        ],
        [
            "entry-1",
            "public-web-1",
            "/",
            "target-1",
            "postgres-db",
            "db-ns",
            "service",
            "admin",
            2,
            100,
        ],
    ]

    with patch.object(
        Neo4jAttackTargetService, "_execute_query", return_value=rows
    ) as mock_query:
        service = Neo4jAttackTargetService(
            url="http://neo4j.local:7474", user="neo4j", password="secret"
        )
        targets = service.identify_attack_targets("company-1")

    assert mock_query.called
    assert len(targets) == 2
    assert targets[0]["target_name"] == "postgres-db"
    assert targets[0]["target_path"] == "/admin"
    assert targets[0]["path_length"] == 2
    assert targets[1]["target_name"] == "redis-cache"
    assert targets[1]["target_path"] == "/metrics"


def test_identify_attack_targets_includes_container_image_metadata():
    rows = [
        [
            "entry-1",
            "public-web",
            "/",
            "target-1",
            "nginx",
            "default",
            "container",
            "admin",
            "nginx:1.21.0-alpine",
            "nginx:1.21.0-alpine",
            "sha256:abc",
            1,
            80,
        ]
    ]

    with patch.object(Neo4jAttackTargetService, "_execute_query", return_value=rows):
        service = Neo4jAttackTargetService(
            url="http://neo4j.local:7474", user="neo4j", password="secret"
        )
        targets = service.identify_attack_targets("company-1")

    assert targets[0]["image"] == "nginx:1.21.0-alpine"
    assert targets[0]["image_version"] == "nginx:1.21.0-alpine"
    assert targets[0]["image_hash"] == "sha256:abc"


def test_identify_attack_targets_uses_valid_shortest_path_relationship_syntax():
    captured = {}

    def fake_execute_query(cypher, parameters):
        captured["cypher"] = cypher
        captured["parameters"] = parameters
        return []

    with patch.object(
        Neo4jAttackTargetService, "_execute_query", side_effect=fake_execute_query
    ):
        service = Neo4jAttackTargetService(
            url="http://neo4j.local:7474", user="neo4j", password="secret"
        )
        targets = service.identify_attack_targets("company-1", agent_id="agent-1")

    assert targets == []
    assert "[:ROUTE_FROM|ROUTE_TO*..8]" in captured["cypher"]
    assert "[:ROUTE_FROM|:ROUTE_TO*..8]" not in captured["cypher"]
    assert captured["parameters"]["workspace_id"] == "company-1"
    assert captured["parameters"]["agent_id"] == "agent-1"


def test_identify_attack_targets_omits_agent_id_when_missing():
    captured = {}

    def fake_execute_query(cypher, parameters):
        captured["cypher"] = cypher
        captured["parameters"] = parameters
        return []

    with patch.object(
        Neo4jAttackTargetService, "_execute_query", side_effect=fake_execute_query
    ):
        service = Neo4jAttackTargetService(
            url="http://neo4j.local:7474", user="neo4j", password="secret"
        )
        service.identify_attack_targets("company-1")

    assert "agent_id" not in captured["parameters"]
    assert "$agent_id" not in captured["cypher"]


def test_identify_attack_targets_passes_selected_target_filter():
    captured = {}

    def fake_execute_query(cypher, parameters):
        captured["cypher"] = cypher
        captured["parameters"] = parameters
        return []

    with patch.object(
        Neo4jAttackTargetService, "_execute_query", side_effect=fake_execute_query
    ):
        service = Neo4jAttackTargetService(
            url="http://neo4j.local:7474", user="neo4j", password="secret"
        )
        service.identify_attack_targets(
            "company-1",
            target_ids=["container-b", "container-a", "container-a"],
        )

    assert captured["parameters"]["target_ids"] == ["container-a", "container-b"]
    assert "target.id IN $target_ids" in captured["cypher"]
    assert "MATCH (c:Container)" in captured["cypher"]


def test_identify_attack_targets_falls_back_to_direct_selected_routes():
    calls = []

    def fake_execute_query(cypher, parameters):
        calls.append((cypher, parameters))
        if len(calls) == 1:
            return []
        return [
            [
                "route-1",
                "api",
                "/",
                "route-1",
                "api",
                "default",
                "container",
                "login",
                0,
                60,
            ]
        ]

    with patch.object(
        Neo4jAttackTargetService, "_execute_query", side_effect=fake_execute_query
    ):
        service = Neo4jAttackTargetService(
            url="http://neo4j.local:7474", user="neo4j", password="secret"
        )
        targets = service.identify_attack_targets(
            "company-1",
            target_ids=["container-api"],
        )

    assert len(calls) == 2
    assert "MATCH (target:Route)" in calls[1][0]
    assert "target_container.imageVersion" in calls[1][0]
    assert targets[0]["target_name"] == "api"
    assert targets[0]["target_path"] == "/login"
