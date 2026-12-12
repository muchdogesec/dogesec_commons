from copy import deepcopy
from uuid import uuid4

from txt2stix.cve import provisional_cve

from dogesec_commons.stixifier.cve_reconciliation import reconcile_report_cves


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
