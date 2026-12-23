from uuid import uuid4

import pytest

from rest_framework.request import Request
from rest_framework.test import APIRequestFactory

from dogesec_commons.objects.helpers import (
    ArangoDBHelper, ArangoQueryMemoryExceeded, HistoricalProvenanceUnavailable,
)


def test_opt_in_graph_provenance_preserves_unrelated_copies():
    tag = "provenance_" + uuid4().hex
    vertex_name = tag + "_vertex"
    edge_name = tag + "_edge"
    original = ArangoDBHelper(tag, None)
    db = original.db
    vertices = db.create_collection(vertex_name)
    edges = db.create_collection(edge_name, edge=True)
    db.create_arangosearch_view(tag, {
        "links": {name: {"includeAllFields": True} for name in (vertex_name, edge_name)},
    })
    withdrawn = f"report--{uuid4()}"
    unrelated = f"report--{uuid4()}"
    private_report = f"report--{uuid4()}"
    target_public = f"report--{uuid4()}"
    no_eligibility = ArangoDBHelper(tag, None, excluded_report_ids=[withdrawn])
    scoped = ArangoDBHelper(tag, None, excluded_report_ids=[withdrawn], eligible_report_ids=[unrelated, target_public])
    paired_ids = set()

    def insert_pair(collection, kind, **properties):
        object_id = f"{kind}--{uuid4()}"
        paired_ids.add(object_id)
        docs = []
        for suffix, report, latest in (("old", unrelated, False), ("new", withdrawn, True)):
            doc = {
                "_key": f"{kind}-{suffix}", "id": object_id, "type": kind,
                "name": suffix, "_stixify_report_id": report, "_is_latest": latest, **properties,
            }
            collection.insert(doc)
            docs.append(doc)
        collection.insert({
            **docs[0], "_key": f"{kind}-private", "name": "private",
            "_stixify_report_id": private_report, "modified": "2026-08-01T00:00:00Z",
        })
        return docs

    try:
        list_objects = {}
        for reader, kind in (("get_scos", "ipv4-addr"), ("get_sdos", "indicator"), ("get_smos", "marking-definition")):
            list_objects[reader] = (vertices, insert_pair(vertices, kind)[0])
        anchor, _ = insert_pair(vertices, "domain-name")
        target, withdrawn_target = insert_pair(vertices, "url")
        target["_stixify_report_id"] = target_public
        vertices.update(target)
        private_id = f"indicator--{uuid4()}"
        vertices.insert({
            "_key": "exclusive", "type": "indicator", "id": private_id,
            "_is_latest": True, "_stixify_report_id": withdrawn,
        })
        public_edge, _ = insert_pair(edges, "relationship", source_ref=anchor["id"], target_ref=target["id"],
                    _from=f'{vertex_name}/{anchor["_key"]}', _to=f'{vertex_name}/{withdrawn_target["_key"]}')
        independent_only_connected_by_private_edge = f"indicator--{uuid4()}"
        vertices.insert({
            "_key": "unrelated-but-not-in-bundle", "type": "indicator",
            "id": independent_only_connected_by_private_edge, "name": "old",
            "_is_latest": True, "_stixify_report_id": unrelated,
        })
        edges.insert({
            "_key": "private-edge", "type": "relationship", "id": f"relationship--{uuid4()}",
            "_is_latest": True, "_stixify_report_id": withdrawn,
            "source_ref": anchor["id"], "target_ref": independent_only_connected_by_private_edge,
            "_from": f'{vertex_name}/{anchor["_key"]}', "_to": f"{vertex_name}/unrelated-but-not-in-bundle",
        })
        hidden_adjacent = f"indicator--{uuid4()}"
        vertices.insert({
            "_key": "hidden-adjacent", "type": "indicator", "id": hidden_adjacent,
            "_is_latest": False, "_stixify_report_id": private_report,
        })
        vertices.insert({
            "_key": "withdrawn-adjacent", "type": "indicator", "id": hidden_adjacent,
            "_is_latest": True, "_stixify_report_id": withdrawn,
        })
        edges.insert({
            "_key": "unrelated-edge-to-private-history", "type": "relationship",
            "id": f"relationship--{uuid4()}", "name": "old", "_is_latest": True,
            "_stixify_report_id": unrelated, "source_ref": anchor["id"], "target_ref": hidden_adjacent,
            "_from": f'{vertex_name}/{anchor["_key"]}', "_to": f"{vertex_name}/withdrawn-adjacent",
        })
        edges.insert({
            "_key": "unrelated-edge-to-private-anchor", "type": "relationship",
            "id": f"relationship--{uuid4()}", "name": "old", "_is_latest": True,
            "_stixify_report_id": unrelated, "source_ref": private_id, "target_ref": target["id"],
            "_from": f"{vertex_name}/exclusive", "_to": f'{vertex_name}/{target["_key"]}',
        })
        list(db.aql.execute(f"FOR doc IN {tag} SEARCH true OPTIONS {{waitForSync: true}} LIMIT 1 RETURN 1"))
        for reader in ("get_scos", "get_sdos", "get_smos", "get_sros"):
            scoped_objects = getattr(scoped, reader)().data["objects"]
            assert scoped_objects, reader
            assert all(doc["name"] == "old" for doc in scoped_objects)
            default_objects = {doc["id"]: doc for doc in getattr(original, reader)().data["objects"]}
            assert all(
                default_objects[doc["id"]]["name"] == ("new" if doc["id"] in paired_ids else "old")
                for doc in scoped_objects
            ), reader
        discovered = []
        def authorize(candidates):
            discovered.append(set(candidates))
            return [unrelated, target_public]

        bounded = ArangoDBHelper(
            tag, None, excluded_report_ids=[withdrawn], historical_report_eligibility=authorize,
        )
        assert bounded.get_objects_by_id(anchor["id"]).data["name"] == "old"
        assert discovered[-1] == {unrelated, private_report}
        assert all(obj["name"] == "old" for obj in bounded.get_scos().data["objects"])
        assert bounded.discover_historical_report_ids(object_id=anchor["id"], limit=1) is None
        bounded_bundle = bounded.get_object_bundle(anchor["id"]).data["objects"]
        assert target_public in discovered[-1]
        assert [doc["name"] for doc in bounded_bundle if doc["id"] == target["id"]] == ["old"]
        assert bounded.discover_historical_report_ids(object_id=anchor["id"], bundle=True, limit=1) is None
        saturated = ArangoDBHelper(
            tag, None, excluded_report_ids=[withdrawn],
            historical_report_eligibility=lambda _: pytest.fail("Partial candidates reached SQL eligibility"),
        )
        saturated.discover_historical_report_ids = lambda **scope: bounded.discover_historical_report_ids(
            **scope, limit=1,
        )
        with pytest.raises(HistoricalProvenanceUnavailable) as unavailable:
            saturated.get_object_bundle(anchor["id"])
        assert unavailable.value.status_code == 503
        assert original.get_objects_by_id(anchor["id"]).data["name"] == "new"
        unscoped_bundle = original.get_object_bundle(anchor["id"]).data["objects"]
        assert any(doc["id"] == anchor["id"] and doc["name"] == "new" for doc in unscoped_bundle)
        assert any(doc["id"] == target["id"] and doc["name"] == "new" for doc in unscoped_bundle)
        assert scoped.get_objects_by_id(anchor["id"]).data["name"] == "old"
        result = scoped.get_object_bundle(anchor["id"]).data["objects"]
        assert len(result) == 4
        assert [doc["name"] for doc in result if doc["id"] == target["id"]] == ["old"]
        assert hidden_adjacent not in {doc["id"] for doc in result}
        assert no_eligibility.get_object_bundle(anchor["id"]).data["objects"] == []
        assert {doc["type"] for doc in result} == {"domain-name", "url", "relationship"}
        assert all(doc["name"] == "old" for doc in result)
        assert original.get_object_bundle(private_id).data["objects"]
        assert scoped.get_object_bundle(private_id).data["objects"] == []

        reader_id = f"identity--{uuid4()}"
        vertices.insert({
            **target, "_key": "target-visible-provenance-private-marking",
            "name": "private marking", "modified": "2026-11-01T00:00:00Z",
            "created_by_ref": f"identity--{uuid4()}",
            "object_marking_refs": [f"marking-definition--{uuid4()}"],
        })
        list(db.aql.execute(f"FOR doc IN {tag} SEARCH true OPTIONS {{waitForSync: true}} LIMIT 1 RETURN 1"))
        factory = APIRequestFactory()
        page_objects = []
        for page in range(1, 5):
            request = Request(factory.get("/", {"visible_to": reader_id, "page": page, "page_size": 1}))
            paged_scope = ArangoDBHelper(
                tag, request, excluded_report_ids=[withdrawn], historical_report_eligibility=authorize,
            )
            response = paged_scope.get_object_bundle(anchor["id"]).data
            assert response["total_results_count"] == 4
            page_objects.extend(response["objects"])
        assert len({doc["id"] for doc in page_objects}) == 4
        assert [doc["name"] for doc in page_objects if doc["id"] == target["id"]] == ["old"]
        vertices.insert({**target, "_key": "zz-public-target-tie", "name": "target tie winner"})
        edges.insert({**public_edge, "_key": "zz-public-edge-tie", "name": "edge tie winner"})
        list(db.aql.execute(f"FOR doc IN {tag} SEARCH true OPTIONS {{waitForSync: true}} LIMIT 1 RETURN 1"))
        request = Request(factory.get("/", {"visible_to": reader_id}))
        visible_scope = ArangoDBHelper(
            tag, request, excluded_report_ids=[withdrawn], historical_report_eligibility=authorize,
        )
        latest_bundle = {
            doc["id"]: doc for doc in visible_scope.get_object_bundle(anchor["id"]).data["objects"]
        }
        assert latest_bundle[target["id"]]["name"] == "target tie winner"
        assert latest_bundle[public_edge["id"]]["name"] == "edge tie winner"

        list_objects["get_sros"] = (edges, public_edge)
        for collection, historical in list_objects.values():
            kind = historical["type"]
            collection.insert({
                **historical, "_key": f"{kind}-historical-later-date",
                "name": "historical with later timestamp", "modified": "2026-12-01T00:00:00Z",
            })
            for suffix in ("a", "z"):
                collection.insert({
                    **historical, "_key": f"{kind}-allowed-latest-{suffix}",
                    "name": f"allowed latest {suffix}", "_is_latest": True,
                    "modified": "2026-06-01T00:00:00Z", "_record_modified": "2026-06-01T00:00:00Z",
                })
        list(db.aql.execute(f"FOR doc IN {tag} SEARCH true OPTIONS {{waitForSync: true}} LIMIT 1 RETURN 1"))
        for reader, (_, historical) in list_objects.items():
            direct = scoped.get_objects_by_id(historical["id"]).data
            assert direct["name"] == "allowed latest z", reader
            listed = {doc["id"]: doc for doc in getattr(scoped, reader)().data["objects"]}
            assert listed[historical["id"]]["name"] == direct["name"], reader

        # Ordinary latest neighbors must not consume the historical-candidate budget.
        edges.insert_many([
            {
                "_key": f"live-edge-{i}", "type": "relationship", "id": f"relationship--{uuid4()}",
                "_is_latest": True, "_stixify_report_id": unrelated,
                "source_ref": anchor["id"], "target_ref": target["id"],
                "_from": f'{vertex_name}/{anchor["_key"]}', "_to": f'{vertex_name}/{target["_key"]}',
            }
            for i in range(300)
        ])
        list(db.aql.execute(f"FOR doc IN {tag} SEARCH true OPTIONS {{waitForSync: true}} LIMIT 1 RETURN 1"))
        assert bounded.get_object_bundle(anchor["id"]).data["total_results_count"] == 304
        with pytest.raises(ArangoQueryMemoryExceeded) as exceeded:
            bounded.execute_query("FOR n IN 1..100000 SORT n DESC RETURN n", paginate=False, memory_limit=4096)
        assert exceeded.value.status_code == 503
    finally:
        db.delete_view(tag)
        db.delete_collection(edge_name)
        db.delete_collection(vertex_name)
