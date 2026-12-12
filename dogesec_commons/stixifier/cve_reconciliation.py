from copy import deepcopy
from functools import lru_cache
import logging
from threading import Event, Thread
from time import monotonic
from uuid import uuid5

from arango import ArangoClient
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from stix2.utils import format_datetime
from stix2arango.services import ArangoDBService
from stix2arango.stix2arango import Stix2Arango
from stix2arango.utils import get_vertex_and_edge_collection_names
from txt2stix.common import UUID_NAMESPACE, MinorException
from txt2stix.cve import CVE_MAPPING, lookup_cve, normalize_cve_id, provisional_cve


CVE_EXTRACTORS = {"ai_cve_id", "pattern_cve_id"}
PENDING_FLAG = "x_txt2stix_provisional"
LOOKUP_FAILED = object()
INDEX_HEARTBEAT_INTERVAL = 20
INDEX_HEARTBEAT_DEADLINE = 300
logger = logging.getLogger(__name__)


class ReportBusy(Exception):
    """The report changed or is being processed by another job."""


def extracted_cves(data):
    """Group valid saved CVE extractions by normalized external ID."""
    by_cve = {}
    for group in (data.get("extractions") or {}).values():
        for extraction in group:
            if extraction.get("type") not in CVE_EXTRACTORS and extraction.get("stix_mapping") != CVE_MAPPING:
                continue
            try:
                cve_id = normalize_cve_id(extraction.get("value"))
            except MinorException:
                continue
            by_cve.setdefault(cve_id, []).append(extraction)
    return by_cve


def _replace_refs(obj, replacements):
    """Rewrite STIX references, including those in nested custom properties."""
    for key, value in obj.items():
        if key.endswith("_ref") and isinstance(value, str):
            obj[key] = replacements.get(value, value)
        elif key.endswith("_refs") and isinstance(value, list) and all(isinstance(ref, str) for ref in value):
            obj[key] = list(dict.fromkeys(replacements.get(ref, ref) for ref in value))
        elif isinstance(value, dict):
            _replace_refs(value, replacements)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    _replace_refs(item, replacements)


def _relationship_id(kind, source, target):
    return f"relationship--{uuid5(UUID_NAMESPACE, f'{kind}+{source}+{target}')}"


def reconcile_report_cves(objects, report_id, data, resolved):
    """Return a new report graph and extraction data from successful lookup results.

    An absent lookup key means unresolved due to an error. A present key with
    value None means Vulmatch confirmed that the CVE is missing.
    """
    objects = deepcopy(objects)
    data = deepcopy(data)
    report = next(obj for obj in objects if obj["id"] == report_id)
    cves = extracted_cves(data)
    current = {}
    for obj in objects:
        if obj["type"] == "vulnerability":
            current.setdefault(obj["name"].upper(), []).append(obj)

    replacements = {}
    additions = {}
    for cve_id, extractions in cves.items():
        existing = current.get(cve_id, [])
        canonical = next((obj for obj in existing if not obj.get(PENDING_FLAG)), None)
        if canonical is None and cve_id in resolved:
            canonical = resolved[cve_id]
        selected = canonical or next(iter(existing), None)
        if selected is None and cve_id in resolved:
            selected = provisional_cve(cve_id, report)
        if selected is None:
            continue

        selected_id = selected["id"]
        if not any(obj["id"] == selected_id for obj in existing):
            additions[selected_id] = deepcopy(selected)
        if selected_id not in report["object_refs"]:
            report["object_refs"].append(selected_id)
        for obj in existing:
            if obj.get(PENDING_FLAG) and obj["id"] != selected_id:
                replacements[obj["id"]] = selected_id
        for extraction in extractions:
            extraction["cve_object_id"] = selected_id
            extraction["cve_provisional"] = bool(selected.get(PENDING_FLAG))
            extraction.pop("error", None)

    pending = [
        cve_id for cve_id, extractions in cves.items()
        if any(ex.get("cve_provisional") or not ex.get("cve_object_id") for ex in extractions)
    ]
    if pending:
        data["pending_cve_ids"] = sorted(pending)
    else:
        data.pop("pending_cve_ids", None)

    # Relationship IDs depend on their endpoints. Rewrite references to the
    # replaced relationships as well as references to the provisional objects.
    for obj in objects:
        if obj["type"] != "relationship":
            continue
        source = replacements.get(obj["source_ref"], obj["source_ref"])
        target = replacements.get(obj["target_ref"], obj["target_ref"])
        if (source, target) != (obj["source_ref"], obj["target_ref"]):
            replacements[obj["id"]] = _relationship_id(obj["relationship_type"], source, target)

    rebuilt = {}
    for obj in objects:
        old_id = obj["id"]
        if old_id in replacements:
            if obj["type"] != "relationship":
                continue
            obj["id"] = replacements[old_id]
        _replace_refs(obj, replacements)
        if old_id == obj["id"] or obj["id"] not in rebuilt:
            rebuilt[obj["id"]] = obj
    rebuilt.update(additions)
    return list(rebuilt.values()), data


GRAPH_QUERY = """
    FOR doc IN UNION(
        (FOR vertex IN @@vertex FILTER vertex._stixify_report_id == @report_id RETURN vertex),
        (FOR edge IN @@edge FILTER edge._stixify_report_id == @report_id RETURN edge)
    )
        SORT doc._record_modified DESC
        RETURN doc
"""


def _graph_bindings(collections, report_id):
    return {"@vertex": collections[0], "@edge": collections[1], "report_id": report_id}


def _graph_objects(db, collections, report_id):
    result = {}
    revisions = set()
    for obj in db.aql.execute(GRAPH_QUERY, bind_vars=_graph_bindings(collections, report_id)):
        revisions.add((obj["_id"], obj["_rev"]))
        if not obj.get("_is_ref"):
            result.setdefault(obj["id"], {key: value for key, value in obj.items() if not key.startswith("_")})
    return list(result.values()), revisions


def _legacy_missing_edge_endpoints(db, edge_collection, report_id, expected, unresolved, replacements):
    """Carry forward only unresolved external endpoints already absent on the same edge."""
    if not unresolved:
        return set()
    edges = db.execute_raw_query(
        """
        FOR edge IN @@edge
            FILTER edge._stixify_report_id == @report_id AND edge._is_ref != TRUE
            FILTER edge.source_ref IN @unresolved OR edge.target_ref IN @unresolved
            RETURN [
                edge.id, edge.relationship_type, edge.source_ref, edge.target_ref,
                DOCUMENT(edge._from).id, DOCUMENT(edge._to).id
            ]
        """,
        bind_vars={"@edge": edge_collection, "report_id": report_id, "unresolved": sorted(unresolved)},
    )
    legacy_missing = set()
    for edge_id, kind, old_source, old_target, stored_source, stored_target in edges:
        source = replacements.get(old_source, old_source)
        target = replacements.get(old_target, old_target)
        if (source, target) != (old_source, old_target):
            edge_id = _relationship_id(kind, source, target)
        if (edge_id, source, target) not in expected:
            continue
        if source in unresolved and stored_source is None:
            legacy_missing.add((edge_id, source, target, None, target))
        if target in unresolved and stored_target is None:
            legacy_missing.add((edge_id, source, target, source, None))
    return legacy_missing


def _publish_index_while_graph_is_open(db, finalize_index):
    """Keep the graph stream transaction open during the PostgreSQL-only index write."""
    done = Event()
    deadline = monotonic() + INDEX_HEARTBEAT_DEADLINE
    failures = []

    def heartbeat():
        while (remaining := deadline - monotonic()) > 0:
            if done.wait(min(INDEX_HEARTBEAT_INTERVAL, remaining)) or monotonic() >= deadline:
                return
            try:
                db.execute_raw_query("RETURN 1", cache=False, max_runtime=5)
            except Exception as error:
                failures.append(error)
                return

    worker = Thread(target=heartbeat, name="cve-graph-index-heartbeat", daemon=True)
    worker.start()
    try:
        finalize_index(db)
    finally:
        done.set()
        worker.join()
    if failures:
        raise RuntimeError("CVE graph transaction heartbeat failed during index publication") from failures[0]


def replace_report_graph(file, collection, metadata, objects, revisions, finalize_index):
    profile = file.profile
    relationships = [obj for obj in objects if obj["type"] == "relationship"]
    report_object_ids = {obj["id"] for obj in objects}
    external_endpoints = {
        endpoint for obj in relationships for endpoint in (obj["source_ref"], obj["target_ref"])
    } - report_object_ids
    cve_ids = {obj["id"] for obj in objects if obj["type"] == "vulnerability"}
    expected_edges = {
        (obj["id"], obj["source_ref"], obj["target_ref"]) for obj in relationships
        if cve_ids.intersection((obj["source_ref"], obj["target_ref"]))
    }
    expected_external_endpoints = {
        endpoint for _, source, target in expected_edges for endpoint in (source, target)
        if endpoint not in report_object_ids
    }
    canonical = {
        obj["name"].upper(): obj["id"] for obj in objects
        if obj["type"] == "vulnerability" and "name" in obj and not obj.get(PENDING_FLAG)
    }
    legacy_missing = set()
    importer = Stix2Arango(
        database=settings.ARANGODB_DATABASE,
        collection=collection,
        file=None,
        create_collection=False,
        create_db=False,
        bundle_id=file.report_id.replace("report--", "bundle--", 1),
        stix2arango_note=f"stixifier-report--{file.pk}",
        ignore_embedded_relationships=profile.ignore_embedded_relationships,
        ignore_embedded_relationships_smo=profile.ignore_embedded_relationships_smo,
        ignore_embedded_relationships_sro=profile.ignore_embedded_relationships_sro,
        include_embedded_relationships_attributes=profile.include_embedded_relationships_attributes,
        host_url=settings.ARANGODB_HOST_URL,
        username=settings.ARANGODB_USERNAME,
        password=settings.ARANGODB_PASSWORD,
    )
    importer.arangodb_extra_data.update(metadata, _stixify_report_id=file.report_id)

    def remove_previous_graph(db):
        names = (importer.core_collection_vertex, importer.core_collection_edge)
        documents = db.execute_raw_query(
            GRAPH_QUERY, bind_vars=_graph_bindings(names, file.report_id),
        )
        if revisions != {(obj["_id"], obj["_rev"]) for obj in documents}:
            raise ReportBusy("report graph changed during CVE reconciliation")
        if external_endpoints:
            # A report can reference objects owned by another report. Seed
            # their existing Arango keys without copying the other objects.
            _, existing_keys = importer.resolve_embedded_relationships(relationships)
            importer.object_key_mapping.update(
                {endpoint: existing_keys[endpoint] for endpoint in external_endpoints & existing_keys.keys()}
            )
            substitutions = {
                obj["id"]: canonical[obj["name"].upper()] for obj in documents
                if obj.get("type") == "vulnerability" and obj.get(PENDING_FLAG)
                and obj["name"].upper() in canonical
            }
            legacy_missing.update(_legacy_missing_edge_endpoints(
                db, names[1], file.report_id, expected_edges,
                expected_external_endpoints - existing_keys.keys() - {obj["id"] for obj in documents},
                substitutions,
            ))
        for name in (importer.core_collection_edge, importer.core_collection_vertex):
            ids = db.execute_raw_query(
                """
                FOR doc IN @@collection
                    FILTER doc._stixify_report_id == @report_id
                    REMOVE doc IN @@collection
                    RETURN OLD.id
                """,
                bind_vars={"@collection": name, "report_id": file.report_id},
            )
            db.update_is_latest_several_chunked(ids, name, importer.core_collection_edge)

    def verify_and_finalize(db):
        if expected_edges:
            edges = db.execute_raw_query(
                """
                FOR edge IN @@edge
                    FILTER edge._stixify_report_id == @report_id
                    FILTER edge._is_ref != TRUE AND edge.id IN @relationship_ids
                    RETURN [edge.id, edge.source_ref, edge.target_ref, DOCUMENT(edge._from).id, DOCUMENT(edge._to).id]
                """,
                bind_vars={
                    "@edge": importer.core_collection_edge,
                    "report_id": file.report_id,
                    "relationship_ids": [edge[0] for edge in expected_edges],
                },
            )
            logical_edges = {tuple(edge[:3]) for edge in edges}
            invalid = [
                edge for edge in edges
                if edge[1:3] != edge[3:] and tuple(edge) not in legacy_missing
            ]
            if expected_edges != logical_edges or invalid:
                raise RuntimeError("CVE relationship endpoints failed verification")
            inherited = {tuple(edge) for edge in edges} & legacy_missing
            if inherited:
                logger.info("Preserved %d existing unresolved relationship endpoints in report %s", len(inherited), file.pk)
        _publish_index_while_graph_is_open(db, finalize_index)

    importer.run(
        {"type": "bundle", "objects": objects},
        before_upload=remove_previous_graph,
        after_upload=verify_and_finalize,
    )


def reconcile_cve_reports(queryset, collection_for, publish, *, dry_run=False):
    """Process reports in bounded memory and serialize changes per report."""
    db = ArangoClient(hosts=settings.ARANGODB_HOST_URL).db(
        ArangoDBService.get_db_name(settings.ARANGODB_DATABASE),
        username=settings.ARANGODB_USERNAME,
        password=settings.ARANGODB_PASSWORD,
    )
    totals = dict(checked=0, changed=0, pending=0, lookup_failed=0, skipped=0, failed=0)

    @lru_cache(maxsize=10_000)
    def resolve(cve_id):
        try:
            return lookup_cve(cve_id)
        except Exception:
            logger.exception("CVE lookup failed for %s", cve_id)
            totals["lookup_failed"] += 1
            return LOOKUP_FAILED

    ids = queryset.order_by("pk").values_list("pk", flat=True).iterator(chunk_size=200)
    for file_id in ids:
        try:
            with transaction.atomic():
                file = queryset.select_for_update(skip_locked=True).filter(pk=file_id).first()
                if not file or not file.profile_id or not file.txt2stix_data:
                    totals["skipped"] += 1
                    continue
                cves = extracted_cves(file.txt2stix_data)
                if not cves:
                    continue
                totals["checked"] += 1
                collection = collection_for(file)
                collections = get_vertex_and_edge_collection_names(collection)
                original, revisions = _graph_objects(db, collections, file.report_id)
                if not any(obj["id"] == file.report_id for obj in original):
                    totals["skipped"] += 1
                    continue
                known = {
                    obj["name"].upper() for obj in original
                    if obj["type"] == "vulnerability" and not obj.get(PENDING_FLAG)
                }
                resolved = {
                    cve_id: result for cve_id in cves.keys() - known
                    if (result := resolve(cve_id)) is not LOOKUP_FAILED
                }
                objects, data = reconcile_report_cves(original, file.report_id, file.txt2stix_data, resolved)
                graph_changed = objects != original
                previously_pending = set(file.txt2stix_data.get("pending_cve_ids") or ())
                recovered = previously_pending - set(data.get("pending_cve_ids", ()))
                # If Arango committed but PostgreSQL rolled back, the pending
                # data remains in PostgreSQL. Republish its index on retry.
                repair_publication = bool(recovered)
                pending_changed = file.txt2stix_data.get("pending_cve_ids") != data.get("pending_cve_ids")
                if graph_changed or repair_publication or pending_changed:
                    if not dry_run:
                        if graph_changed or repair_publication:
                            report = next(obj for obj in objects if obj["id"] == file.report_id)
                            report["modified"] = format_datetime(timezone.now())
                            file.txt2stix_data = data
                            file.save(update_fields=["txt2stix_data"])
                            publish(file, collection, objects, revisions)
                        else:
                            queryset.model.objects.filter(pk=file.pk).update(txt2stix_data=data)
                    totals["changed"] += 1
                totals["pending"] += len(data.get("pending_cve_ids", []))
        except ReportBusy:
            totals["skipped"] += 1
            logger.info("Deferring CVE reconciliation for busy report %s", file_id)
        except Exception:
            totals["failed"] += 1
            logger.exception("CVE reconciliation failed for report %s", file_id)
    return totals
