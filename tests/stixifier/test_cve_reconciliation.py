from copy import deepcopy
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from txt2stix.cve import provisional_cve

from dogesec_commons.stixifier.cve_reconciliation import reconcile_report_cves
from dogesec_commons.stixifier import cve_reconciliation


CVE_ID = "CVE-2026-12345"


def test_repair_historical_cve_and_reconcile_both_relationship_endpoints():
    report = {
        "type": "report",
        "id": f"report--{uuid4()}",
        "created_by_ref": f"identity--{uuid4()}",
        "created": "2026-12-12T00:00:00Z",
        "object_marking_refs": [f"marking-definition--{uuid4()}"],
        "object_refs": [],
    }
    historical = {"extractions": {"pattern": [{"type": "pattern_cve_id", "value": CVE_ID}]}}
    graph, saved = reconcile_report_cves([report], report["id"], historical, {CVE_ID: None})
    temporary = provisional_cve(CVE_ID, report)["id"]
    assert graph[0]["object_refs"] == [temporary]
    assert saved["pending_cve_ids"] == [CVE_ID]
    assert reconcile_report_cves(graph, report["id"], saved, {}) == (graph, saved)
    assert reconcile_report_cves(graph, report["id"], saved, {CVE_ID: None}) == (graph, saved)

    identity = {"type": "identity", "id": report["created_by_ref"], "name": "Author"}
    second_cve = "CVE-2026-99999"
    saved["extractions"]["pattern"].append({"type": "pattern_cve_id", "value": second_cve})
    second_placeholder = provisional_cve(second_cve, report)
    second_temp = second_placeholder["id"]
    relationship = {
        "type": "relationship",
        "id": f"relationship--{uuid4()}",
        "source_ref": temporary,
        "target_ref": second_temp,
        "relationship_type": "related-to",
        "description": "Evidence from the report",
    }
    graph.extend([relationship, second_placeholder, identity])
    graph[0]["object_refs"].extend([relationship["id"], second_temp])
    before = deepcopy(graph)
    canonical = {
        "type": "vulnerability",
        "id": f"vulnerability--{uuid4()}",
        "name": CVE_ID,
        "description": "Canonical catalog object",
    }
    second = dict(canonical, id=f"vulnerability--{uuid4()}", name=second_cve)

    updated, saved = reconcile_report_cves(
        graph, report["id"], saved, {CVE_ID: canonical, second_cve: second}
    )
    by_type = {obj["type"]: obj for obj in updated}
    new_relationship = by_type["relationship"]
    assert new_relationship["source_ref"] == canonical["id"]
    assert new_relationship["target_ref"] == second["id"]
    assert new_relationship["description"] == relationship["description"]
    assert new_relationship["id"] != relationship["id"]
    assert set(by_type["report"]["object_refs"]) == {canonical["id"], second["id"], new_relationship["id"]}
    assert {temporary, second_temp, relationship["id"]}.isdisjoint(obj["id"] for obj in updated)
    assert "pending_cve_ids" not in saved
    assert by_type["identity"] == identity
    assert graph == before
    assert reconcile_report_cves(updated, report["id"], saved, {}) == (updated, saved)


def test_graph_replacement_resolves_existing_cross_report_endpoints(monkeypatch):
    report_id = f"report--{uuid4()}"
    cve_id = f"vulnerability--{uuid4()}"
    external_id = f"malware--{uuid4()}"
    relationship_id = f"relationship--{uuid4()}"
    objects = [
        {"type": "vulnerability", "id": cve_id},
        {"type": "relationship", "id": relationship_id, "source_ref": cve_id, "target_ref": external_id},
    ]
    file = SimpleNamespace(
        report_id=report_id, pk=uuid4(),
        profile=SimpleNamespace(
            ignore_embedded_relationships=False,
            ignore_embedded_relationships_smo=True,
            ignore_embedded_relationships_sro=True,
            include_embedded_relationships_attributes=[],
        ),
    )
    importer = Mock(
        core_collection_vertex="reports_vertex_collection",
        core_collection_edge="reports_edge_collection",
        arangodb_extra_data={}, object_key_mapping={},
    )
    external_key = "reports_vertex_collection/external"
    importer.resolve_embedded_relationships.return_value = (
        [], {external_id: external_key, cve_id: "reports_vertex_collection/old"},
    )
    service = Mock()
    service.execute_raw_query.side_effect = [
        [], [], [], [[relationship_id, cve_id, external_id, cve_id, external_id]],
    ]

    def run(bundle, *, before_upload, after_upload):
        before_upload(service)
        assert importer.object_key_mapping == {external_id: external_key}
        assert external_id not in {obj["id"] for obj in bundle["objects"]}
        after_upload(service)

    importer.run.side_effect = run
    monkeypatch.setattr(cve_reconciliation, "Stix2Arango", Mock(return_value=importer))
    monkeypatch.setattr(cve_reconciliation, "settings", SimpleNamespace(
        ARANGODB_DATABASE="test", ARANGODB_HOST_URL="http://localhost",
        ARANGODB_USERNAME="test", ARANGODB_PASSWORD="",
    ))
    finalize = Mock()
    cve_reconciliation.replace_report_graph(file, "reports", {}, objects, set(), finalize)
    finalize.assert_called_once_with(service)


@pytest.mark.parametrize(
    "external_type,old_endpoint_present,new_cve_present,should_publish",
    [
        ("domain-name", False, True, True),
        ("vulnerability", False, True, True),
        ("domain-name", False, False, False),
        ("domain-name", True, True, False),
    ],
)
def test_graph_replacement_preserves_only_a_preexisting_missing_counterpart(
    monkeypatch, external_type, old_endpoint_present, new_cve_present, should_publish,
):
    report_id = f"report--{uuid4()}"
    canonical_id, temporary_id = (f"vulnerability--{uuid4()}" for _ in range(2))
    external = f"{external_type}--{uuid4()}"
    kind = "related-to"
    new_edge_id = cve_reconciliation._relationship_id(kind, external, canonical_id)
    old_edge_id = f"relationship--{uuid4()}"
    temporary = {
        "type": "vulnerability", "id": temporary_id, "name": CVE_ID,
        cve_reconciliation.PENDING_FLAG: True, "_id": "vertices/temp", "_rev": "previous",
    }
    objects = [
        {"type": "vulnerability", "id": canonical_id, "name": CVE_ID},
        {"type": "relationship", "id": new_edge_id, "source_ref": external, "target_ref": canonical_id},
    ]
    file = SimpleNamespace(
        report_id=report_id, pk=uuid4(),
        profile=SimpleNamespace(
            ignore_embedded_relationships=False, ignore_embedded_relationships_smo=True,
            ignore_embedded_relationships_sro=True, include_embedded_relationships_attributes=[],
        ),
    )
    importer = Mock(
        core_collection_vertex="vertices", core_collection_edge="edges",
        arangodb_extra_data={}, object_key_mapping={},
    )
    importer.resolve_embedded_relationships.return_value = ([], {})
    old_endpoint = external if old_endpoint_present else None
    stored_cve = canonical_id if new_cve_present else None
    service = Mock()
    service.execute_raw_query.side_effect = [
        [temporary], [[old_edge_id, kind, external, temporary_id, old_endpoint, temporary_id]],
        [], [], [[new_edge_id, external, canonical_id, None, stored_cve]],
    ]

    def run(bundle, *, before_upload, after_upload):
        before_upload(service)
        after_upload(service)

    importer.run.side_effect = run
    monkeypatch.setattr(cve_reconciliation, "Stix2Arango", Mock(return_value=importer))
    monkeypatch.setattr(cve_reconciliation, "settings", SimpleNamespace(
        ARANGODB_DATABASE="test", ARANGODB_HOST_URL="http://localhost",
        ARANGODB_USERNAME="test", ARANGODB_PASSWORD="",
    ))
    arguments = (file, "reports", {}, objects, {("vertices/temp", "previous")})
    finalize = Mock()
    if should_publish:
        cve_reconciliation.replace_report_graph(*arguments, finalize)
        finalize.assert_called_once_with(service)
    else:
        with pytest.raises(RuntimeError, match="CVE relationship endpoints failed verification"):
            cve_reconciliation.replace_report_graph(*arguments, finalize)
        finalize.assert_not_called()


@pytest.mark.parametrize("heartbeat_error", [None, RuntimeError("transaction closed")])
def test_index_publication_keeps_graph_open_and_propagates_heartbeat_failure(monkeypatch, heartbeat_error):
    monkeypatch.setattr(cve_reconciliation, "INDEX_HEARTBEAT_INTERVAL", 0.001)
    ping = Event()
    service = Mock()

    def query(*args, **kwargs):
        ping.set()
        if heartbeat_error:
            raise heartbeat_error

    service.execute_raw_query.side_effect = query

    def finalize_index(db):
        assert db is service
        assert ping.wait(2)

    if heartbeat_error:
        with pytest.raises(RuntimeError, match="transaction heartbeat failed"):
            cve_reconciliation._publish_index_while_graph_is_open(service, finalize_index)
    else:
        cve_reconciliation._publish_index_while_graph_is_open(service, finalize_index)
    service.execute_raw_query.assert_any_call("RETURN 1", cache=False, max_runtime=5)
