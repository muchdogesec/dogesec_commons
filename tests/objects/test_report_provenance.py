from uuid import uuid4

from dogesec_commons.objects.helpers import ArangoDBHelper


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
    scoped = ArangoDBHelper(tag, None, excluded_report_ids=[withdrawn])

    def insert_pair(collection, kind, **properties):
        object_id = f"{kind}--{uuid4()}"
        docs = []
        for suffix, report, latest in (("old", unrelated, False), ("new", withdrawn, True)):
            doc = {
                "_key": f"{kind}-{suffix}", "id": object_id, "type": kind,
                "name": suffix, "_stixify_report_id": report, "_is_latest": latest, **properties,
            }
            collection.insert(doc)
            docs.append(doc)
        return docs

    try:
        for kind in ("ipv4-addr", "indicator", "marking-definition"):
            insert_pair(vertices, kind)
        anchor, _ = insert_pair(vertices, "domain-name")
        target, _ = insert_pair(vertices, "url")
        private_id = f"indicator--{uuid4()}"
        vertices.insert({
            "_key": "exclusive", "type": "indicator", "id": private_id,
            "_is_latest": True, "_stixify_report_id": withdrawn,
        })
        insert_pair(edges, "relationship", source_ref=anchor["id"], target_ref=target["id"],
                    _from=f'{vertex_name}/{anchor["_key"]}', _to=f'{vertex_name}/{target["_key"]}')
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
        list(db.aql.execute(f"FOR doc IN {tag} SEARCH true OPTIONS {{waitForSync: true}} LIMIT 1 RETURN 1"))
        for reader in ("get_scos", "get_sdos", "get_smos", "get_sros"):
            assert getattr(scoped, reader)().data["objects"], reader
            assert all(doc["name"] == "old" for doc in getattr(scoped, reader)().data["objects"])
        assert original.get_objects_by_id(anchor["id"]).data["name"] == "new"
        assert scoped.get_objects_by_id(anchor["id"]).data["name"] == "old"
        result = scoped.get_object_bundle(anchor["id"]).data["objects"]
        assert len(result) == 3
        assert {doc["type"] for doc in result} == {"domain-name", "url", "relationship"}
        assert all(doc["name"] == "old" for doc in result)
    finally:
        db.delete_view(tag)
        db.delete_collection(edge_name)
        db.delete_collection(vertex_name)
