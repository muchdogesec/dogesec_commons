import contextlib
import logging
import re
from arango import ArangoClient
from arango.exceptions import AQLQueryExecuteError
from django.conf import settings
from rest_framework.response import Response
from drf_spectacular.utils import OpenApiParameter
from ..utils.pagination import Pagination
from rest_framework.exceptions import APIException, ValidationError, NotFound
from stix2arango.services import ArangoDBService
from . import conf
from ..utils.helpers import positive_int

from dogesec_commons.utils.schemas import (
    DEFAULT_400_RESPONSE,
    DEFAULT_404_RESPONSE,
    HTTP400_EXAMPLE,
    make_response_schema_with_examples,
)
from dogesec_commons.utils.serializers import CommonErrorSerializer

from drf_spectacular.utils import (
    extend_schema_view,
    extend_schema,
    OpenApiParameter,
    OpenApiExample,
    OpenApiResponse,
)
from drf_spectacular.types import OpenApiTypes
from django.conf import settings

ATTACK_FORMS = {
    "Tactic": [dict(type="x-mitre-tactic")],
    "Analytic": [dict(type="x-mitre-analytic")],
    "Detection Strategy": [dict(type="x-mitre-detection-strategy")],
    "Technique": [
        dict(type="attack-pattern", x_mitre_is_subtechnique=False),
        dict(type="attack-pattern", x_mitre_is_subtechnique=None),
    ],
    "Sub-technique": [dict(type="attack-pattern", x_mitre_is_subtechnique=True)],
    "Mitigation": [dict(type="course-of-action")],
    "Group": [dict(type="intrusion-set")],
    "Software": [dict(type="malware"), dict(type="tool"), dict(type="software")],
    "Campaign": [dict(type="campaign")],
    "Data Source": [dict(type="x-mitre-data-source")],
    "Data Component": [dict(type="x-mitre-data-component")],
    "Asset": [dict(type="x-mitre-asset")],
}
ATTACK_FLOW_TYPES = ["attack-flow", "attack-action"]

SDO_TYPES = set(
    [
        "attack-pattern",
        "campaign",
        "course-of-action",
        "exploit",
        "grouping",
        "identity",
        "incident",
        "indicator",
        "infrastructure",
        "intrusion-set",
        "location",
        "malware",
        "malware-analysis",
        "note",
        "observed-data",
        "opinion",
        "procedure",
        "report",
        "sighting",
        "threat-actor",
        "tool",
        "vulnerability",
        "weakness",
        "x-mitre-asset",
        "x-mitre-data-component",
        "x-mitre-data-source",
        "x-mitre-tactic",
        "x-mitre-detection-strategy",
        "x-mitre-analytic",
    ]
    + ATTACK_FLOW_TYPES
)

SCO_TYPES = set(
    [
        "artifact",
        "autonomous-system",
        "bank-account",
        "payment-card",
        "cryptocurrency-transaction",
        "cryptocurrency-wallet",
        "directory",
        "domain-name",
        "email-addr",
        "email-message",
        "file",
        "data-source",
        "ipv4-addr",
        "ipv6-addr",
        "mac-addr",
        "mutex",
        "network-traffic",
        "phone-number",
        "process",
        "software",
        "url",
        "user-account",
        "user-agent",
        "windows-registry-key",
        "x509-certificate",
    ]
)
SDO_SORT_FIELDS = [
    "name_ascending",
    "name_descending",
    "created_ascending",
    "created_descending",
    "modified_ascending",
    "modified_descending",
    "type_ascending",
    "type_descending",
]
SRO_SORT_FIELDS = [
    "created_ascending",
    "created_descending",
    "modified_ascending",
    "modified_descending",
]

BUNDLE_SORT_FIELDS = [
    "modified_descending",
    "modified_ascending",
    "created_descending",
    "created_ascending",
]


SCO_SORT_FIELDS = ["type_ascending", "type_descending"]


SMO_SORT_FIELDS = [
    "created_ascending",
    "created_descending",
    "type_ascending",
    "type_descending",
]


SMO_TYPES = set(
    [
        "marking-definition",
        "extension-definition",
        "language-content",
    ]
)

OBJECT_TYPES = (
    SDO_TYPES.union(SCO_TYPES).union(["relationship"]).union(SMO_TYPES).union()
)

TLP_VISIBLE_TO_ALL = (
    # tlpv2
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    # tlpv1
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
)
VISIBLE_TO_SEARCH_FILTER = (
    "("
    "(doc.created_by_ref == @visible_to OR NOT EXISTS(doc.created_by_ref) OR NOT EXISTS(doc.object_marking_refs))"  # Object created by the user or has no creator or marking refs
    " OR (@marking_visible_to_all ANY IN doc.object_marking_refs)"  # Object has TLP marking visible to all
    " OR ['enterprise-attack', 'mobile-attack', 'ics-attack'] ANY IN doc.x_mitre_domains"  # Object is from MITRE ATT&CK domains
    ")"
)
VISIBLE_TO_REGULAR_FILTER = (
    "("
    "(doc.created_by_ref IN [@visible_to, NULL] OR doc.object_marking_refs == NULL)"  # Object created by the user or has no creator or no marking refs
    " OR (@marking_visible_to_all ANY IN doc.object_marking_refs)"  # Object has TLP marking visible to all
    " OR ['enterprise-attack', 'mobile-attack', 'ics-attack'] ANY IN doc.x_mitre_domains"  # Object is from MITRE ATT&CK domains
    ")"
)

TTP_STIX_TYPES = set(
    [
        "location",
        ###
        "weakness",
        "x-mitre-detection-strategy",
        "x-mitre-analytic",
        "attack-pattern",
        "x-mitre-collection",
        "x-mitre-matrix",
        "x-mitre-tactic",
        "campaign",
        "course-of-action",
        "intrusion-set",
        "malware",
        "tool",
        "x-mitre-data-component",
        "x-mitre-data-source",
        "x-mitre-asset",
        #
        "software",
        "vulnerability",
        "identity",
    ]
)

H400RESP_SCHEMA = make_response_schema_with_examples(
    "The server did not understand the request",
    [
        HTTP400_EXAMPLE,
        OpenApiExample(
            "page-too-high",
            {
                "code": 400,
                "details": {"error": "unable to serve page `999999991111111111`;"},
                "message": "Bad Request",
            },
            description="When limit parameter is  >=2**32 items, arangodb fails and this endpoint throws a 400",
        ),
    ],
)



class ArangoQueryTimedOut(APIException):
    status_code = 503
    default_detail = "The graph query exceeded its execution budget."
    default_code = "arango_query_timeout"
    wait = 5


class ArangoQueryMemoryExceeded(ArangoQueryTimedOut):
    default_detail = "The graph query exceeded its memory budget."
    default_code = "arango_query_memory_limit"


class HistoricalProvenanceUnavailable(ArangoQueryTimedOut):
    default_detail = "The graph historical provenance query exceeded its budget."
    default_code = "historical_provenance_unavailable"


class ArangoDBHelper:
    max_page_size = conf.MAXIMUM_PAGE_SIZE
    page_size = conf.DEFAULT_PAGE_SIZE
    SRO_OBJECTS_ONLY_LATEST = getattr(settings, "SRO_OBJECTS_ONLY_LATEST", True)
    PROVENANCE_QUERY_MAX_RUNTIME = 1
    PROVENANCE_QUERY_MEMORY_LIMIT = 16 * 1024 * 1024
    STIX_OBJECT_SCHEMA = {
        "type": "object",
        "properties": {
            "type": {
                "example": "domain-name",
            },
            "id": {
                "example": "domain-name--a86627d4-285b-5358-b332-4e33f3ec1075",
            },
        },
        "additionalProperties": True,
    }

    @staticmethod
    def get_like_literal(str: str):
        return str.replace("_", "\\_").replace("%", "\\%")

    @classmethod
    def like_string(cls, string: str):
        return "%" + cls.get_like_literal(string) + "%"

    def get_sort_stmt(self, sort_options: list[str], customs={}, doc_name="doc"):
        finder = re.compile(r"(.+)_((a|de)sc)ending")
        sort_field = self.query.get("sort", sort_options[0])
        if sort_field not in sort_options:
            return ""
        if m := finder.match(sort_field):
            field = m.group(1)
            direction = m.group(2).upper()
            if cfield := customs.get(field):
                return f"SORT {cfield} {direction}"
            return f"SORT {doc_name}.{field} {direction}"

    def query_as_array(self, key):
        query = self.query.get(key)
        if not query:
            return []
        return query.split(",")

    def query_as_bool(self, key, default=True):
        query_str = self.query.get(key)
        if not query_str:
            return default
        return query_str.lower() in ["true", "yes", "1", "y"]

    @classmethod
    def get_page_params(cls, kwargs):
        page_number = positive_int(kwargs.get("page"))
        page_limit = positive_int(
            kwargs.get("page_size"),
            cutoff=ArangoDBHelper.max_page_size,
            default=ArangoDBHelper.page_size,
        )
        return page_number, page_limit

    @classmethod
    def get_paginated_response(
        cls, data, page_number, page_size=page_size, full_count=0, result_key="objects"
    ):
        return Response(
            {
                "page_size": page_size or cls.page_size,
                "page_number": page_number,
                "page_results_count": len(data),
                "total_results_count": full_count,
                result_key: list(data),
            }
        )

    @classmethod
    def get_paginated_response_schema(cls, result_key="objects", schema=None):

        return {
            200: {
                "type": "object",
                "required": ["page_results_count", result_key],
                "properties": {
                    "page_size": {
                        "type": "integer",
                        "example": cls.max_page_size,
                    },
                    "page_number": {
                        "type": "integer",
                        "example": 3,
                    },
                    "page_results_count": {
                        "type": "integer",
                        "example": cls.page_size,
                    },
                    "total_results_count": {
                        "type": "integer",
                        "example": cls.page_size * cls.max_page_size,
                    },
                    result_key: {
                        "type": "array",
                        "items": schema or cls.STIX_OBJECT_SCHEMA,
                    },
                },
            },
            400: H400RESP_SCHEMA,
        }

    @classmethod
    def get_schema_operation_parameters(self):
        parameters = [
            OpenApiParameter(
                "page",
                type=int,
                description=Pagination.page_query_description,
            ),
            OpenApiParameter(
                "page_size",
                type=int,
                description=Pagination.page_size_query_description,
            ),
        ]
        return parameters

    client = ArangoClient(hosts=settings.ARANGODB_HOST_URL)
    DB_NAME = conf.DB_NAME

    def __init__(
        self, collection, request, result_key="objects", *, excluded_report_ids=(), eligible_report_ids=(),
        historical_report_eligibility=None,
    ) -> None:
        self.excluded_report_ids = tuple(excluded_report_ids)
        self.eligible_report_ids = tuple(eligible_report_ids)
        self.historical_report_eligibility = historical_report_eligibility
        self.collection = collection
        self.db = self.client.db(
            self.DB_NAME,
            username=settings.ARANGODB_USERNAME,
            password=settings.ARANGODB_PASSWORD,
        )
        self.result_key = result_key
        self.request = request
        self.query = request.query_params.dict() if request else dict()
        self.page, self.count = self.get_page_params(self.query)

    def execute_query(self, query, bind_vars=None, paginate=True, *, max_runtime=None, memory_limit=None):
        bind_vars = {} if bind_vars is None else bind_vars
        if paginate:
            bind_vars["offset"], bind_vars["count"] = self.get_offset_and_count(
                self.count, self.page
            )
        options = {}
        if max_runtime is not None:
            options["max_runtime"] = max_runtime
        if memory_limit is not None:
            options["memory_limit"] = memory_limit
        try:
            cursor = self.db.aql.execute(
                query, bind_vars=bind_vars, count=True, full_count=True, **options
            )
        except Exception as error:
            if memory_limit is not None and isinstance(error, AQLQueryExecuteError) and error.error_code == 32:
                raise ArangoQueryMemoryExceeded() from None
            if (
                max_runtime is not None
                and isinstance(error, AQLQueryExecuteError)
                and error.error_code == 1500
            ):
                raise ArangoQueryTimedOut() from None
            logging.exception(error)
            raise ValidationError("aql: cannot process request")
        if paginate:
            return self.get_paginated_response(
                cursor,
                self.page,
                self.count,
                cursor.statistics()["fullCount"],
                result_key=self.result_key,
            )
        return list(cursor)

    def get_offset_and_count(self, count, page) -> tuple[int, int]:
        page = page or 1
        if page >= 2**32:
            raise ValidationError(dict(error=f"unable to serve page `{page}`;"))
        offset = (page - 1) * count
        return offset, count

    def discover_historical_report_ids(
        self, *, object_id=None, object_types=(), bundle=False, limit=256,
    ):
        """Return the complete bounded set of historical report candidates, or None."""
        if not self.excluded_report_ids:
            return []
        if not 1 <= limit <= 256:
            raise ValueError("Historical provenance limit must be from 1 to 256")
        bind_vars = {
            "@view": self.collection,
            "excluded": self.excluded_report_ids,
            "ceiling": limit + 1,
        }
        kind_filter = ""
        bundle_scope = ""
        if bundle:
            if object_id is None:
                raise ValueError("Bundle provenance requires an anchor object ID")
            bind_vars["object_id"] = object_id
            bundle_scope = """
                LET adjacent = (
                    FOR edge IN @@view
                    SEARCH edge.source_ref == @object_id OR edge.target_ref == @object_id
                    FILTER edge._stixify_report_id NOT IN @excluded
                    RETURN [edge.id, edge.source_ref, edge.target_ref]
                )
                LET bundle_ids = UNION_DISTINCT([@object_id], FLATTEN(adjacent))
            """
            kind_filter = "AND current.id IN bundle_ids"
        elif object_id is not None:
            kind_filter = "AND current.id == @object_id"
            bind_vars["object_id"] = object_id
        elif object_types:
            kind_filter = "AND current.type IN @object_types"
            bind_vars["object_types"] = list(object_types)
        try:
            result = self.execute_query(
                f"""
                {bundle_scope}
                LET affected = (
                    FOR current IN @@view
                    SEARCH current._stixify_report_id IN @excluded AND current._is_latest == TRUE {kind_filter}
                    COLLECT id = current.id
                    LIMIT @ceiling
                    RETURN id
                )
                LET complete_scope = LENGTH(affected) < @ceiling
                LET candidates = complete_scope ? (
                    FOR historical IN @@view
                    SEARCH historical.id IN affected
                    FILTER historical._is_latest != TRUE
                    FILTER historical._stixify_report_id != null AND historical._stixify_report_id NOT IN @excluded
                    COLLECT report = historical._stixify_report_id
                    LIMIT @ceiling
                    RETURN report
                ) : []
                RETURN NOT complete_scope OR LENGTH(candidates) >= @ceiling ? null : candidates
                """,
                bind_vars=bind_vars, paginate=False, max_runtime=self.PROVENANCE_QUERY_MAX_RUNTIME,
                memory_limit=self.PROVENANCE_QUERY_MEMORY_LIMIT,
            )
        except ArangoQueryTimedOut:
            return None
        return result[0]

    def _eligible_historical_provenance(self, *, object_id=None, object_types=(), bundle=False):
        if self.historical_report_eligibility is None:
            return self.eligible_report_ids
        candidates = self.discover_historical_report_ids(
            object_id=object_id, object_types=object_types, bundle=bundle,
        )
        if candidates is None:
            raise HistoricalProvenanceUnavailable()
        if not candidates:
            return ()
        admitted = set(self.historical_report_eligibility(candidates))
        return tuple(report for report in candidates if report in admitted)

    def _report_provenance_scope(self, bind_vars, collection="@collection", *, eligible_report_ids=None):
        """Return query fragments for eligible report provenance and version fallback."""
        if not self.excluded_report_ids:
            return "", "doc._is_latest == TRUE", ""
        bind_vars["excluded_report_ids"] = self.excluded_report_ids
        restriction = "FILTER doc._stixify_report_id NOT IN @excluded_report_ids"
        if eligible_report_ids is None:
            eligible_report_ids = self.eligible_report_ids
        if not eligible_report_ids:
            return "", "doc._is_latest == TRUE", restriction
        bind_vars["eligible_report_ids"] = eligible_report_ids
        prelude = f"""
            LET excluded_latest_ids = (
                FOR prior IN @{collection}
                SEARCH prior._stixify_report_id IN @excluded_report_ids AND prior._is_latest == TRUE
                RETURN DISTINCT prior.id
            )
        """
        return (
            prelude,
            "true",
            f"{restriction} FILTER doc._is_latest == TRUE OR "
            "(doc.id IN excluded_latest_ids AND doc._stixify_report_id IN @eligible_report_ids)",
        )

    def _list_version_order(self):
        if self.excluded_report_ids:
            return "d._is_latest DESC, (d.modified || d.created) DESC, d._record_modified DESC, d._key DESC"
        return "d.modified OR d.created DESC, d._record_modified DESC"

    def get_scos(self, matcher={}):
        types = SCO_TYPES
        other_filters = []

        if new_types := self.query_as_array("types"):
            types = types.intersection(new_types)
        bind_vars = {
            "@collection": self.collection,
            "types": list(types),
        }
        search_exact = self.query_as_bool("value_exact", False)
        if value := self.query.get("value"):
            bind_vars["search_value"] = value.lower()

        if bind_vars.get("search_value"):
            search_value_filters = []
            for key in [
                    "value",           # ipv4-addr, ipv6-addr, mutex, url, domain-name, etc
                    "name",            # file, software
                    "number",          # autonomous-system
                    "path",            # directory
                    "body",            # email-message
                    "subject",         # x509-certificate
                    "key",             # windows-registry-key
                    "display_name",    # user-account
                    "string",          # user-agent
                    "payload_bin",     # artifact
                    "protocols",       # network-traffic
                    "command_line",    # process
                    "cpe",             # software
                    "iban",            # bank-account
                    "account_number",  # bank-account
                    "bic"              # bank-account
            ]:
                if search_exact:
                    search_value_filters.append(f"LOWER(doc.{key}) == @search_value")
                else:
                    search_value_filters.append(f"CONTAINS(LOWER(doc.{key}), @search_value)")
            other_filters.append(
                f"""
                (
                    {" OR ".join(search_value_filters)}
                )
                """.strip()
            )

        if matcher:
            bind_vars["matcher"] = matcher
            other_filters.insert(0, "MATCHES(doc, @matcher)")

        if other_filters:
            other_filters = "FILTER " + " AND ".join(other_filters)

        eligible = self._eligible_historical_provenance(object_types=types)
        prelude, latest, provenance = self._report_provenance_scope(bind_vars, eligible_report_ids=eligible)
        query = f"""
            {prelude}
            FOR doc in @@collection SEARCH doc.type IN @types AND {latest}
            {provenance}
            {other_filters or ""}

            COLLECT id = doc.id INTO docs
            LET doc = FIRST(FOR d in docs[*].doc SORT {self._list_version_order()} RETURN d)
            {self.get_sort_stmt(SCO_SORT_FIELDS)}
            
            LIMIT @offset, @count
            RETURN KEEP(doc, KEYS(doc, true))
        """
        return self.execute_query(query, bind_vars=bind_vars)

    def get_smos(self):
        types = SMO_TYPES
        if new_types := self.query_as_array("types"):
            types = types.intersection(new_types)
        bind_vars = {
            "@collection": self.collection,
            "types": list(types),
        }
        eligible = self._eligible_historical_provenance(object_types=types)
        prelude, latest, provenance = self._report_provenance_scope(bind_vars, eligible_report_ids=eligible)
        query = f"""
            {prelude}
            FOR doc in @@collection
            SEARCH doc.type IN @types AND {latest}
            {provenance}


            COLLECT id = doc.id INTO docs
            LET doc = FIRST(FOR d in docs[*].doc SORT {self._list_version_order()} RETURN d)
            {self.get_sort_stmt(SMO_SORT_FIELDS)}

            LIMIT @offset, @count
            RETURN  KEEP(doc, KEYS(doc, true))
        """
        return self.execute_query(query, bind_vars=bind_vars)

    def get_sdos(self, ttps=None):
        types = SDO_TYPES
        if ttps:
            types = TTP_STIX_TYPES

        if new_types := self.query_as_array("types"):
            types = types.intersection(new_types)

        bind_vars = {
            "@collection": self.collection,
            "types": list(types),
        }
        other_filters = []
        eligible = self._eligible_historical_provenance(object_types=types)
        prelude, latest, provenance = self._report_provenance_scope(bind_vars, eligible_report_ids=eligible)
        search_filters = [latest]
        if term := self.query.get("labels"):
            bind_vars["labels"] = term.lower()
            other_filters.append(
                "doc.labels[? ANY FILTER CONTAINS(LOWER(CURRENT), @labels)]"
            )

        if term := self.query.get("name"):
            bind_vars["name"] = "%" + self.get_like_literal(term).lower() + "%"
            other_filters.append("LOWER(doc.name) LIKE @name")

        ttp_filters = set()
        for ttp_type in self.query_as_array("ttp_type"):
            if ttp_type in ["cve", "location", "cwe"]:
                ttp_types_mapping = dict(
                    cve="vulnerability", cwe="weakness", location="location"
                )
                ttp_stix_types = bind_vars.setdefault("ttp_stix_types", [])
                ttp_filters.add("doc.type IN @ttp_stix_types")
                ttp_stix_types.append(ttp_types_mapping[ttp_type])
            elif ttp_type.endswith("-attack"):
                ttp_mitre_domains = bind_vars.setdefault("ttp_mitre_domains", [])
                ttp_mitre_domains.append(ttp_type)
                ttp_filters.add("doc.x_mitre_domains ANY IN @ttp_mitre_domains")
            else:
                ttp_source_name_mapping = dict(
                    capec="capec",
                    atlas="mitre-atlas",
                    disarm="DISARM",
                    sector="sector2stix",
                )
                ttp_source_names = bind_vars.setdefault("ttp_source_names", [])
                ttp_source_names.append(ttp_source_name_mapping.get(ttp_type))
                ttp_filters.add(
                    "doc.external_references[0].source_name IN @ttp_source_names"
                )
        if ttp_filters:
            other_filters.append("({})".format(" OR ".join(ttp_filters)))

        if ttp_object_type := self.query_as_array("ttp_object_type"):
            form_list = []
            for form in ttp_object_type:
                form_list.extend(ATTACK_FORMS.get(form, []))

            if form_list:
                other_filters.append(
                    "@attack_form_list[? ANY FILTER MATCHES(doc, CURRENT)]"
                )
                bind_vars["attack_form_list"] = form_list

        if ttp_id := self.query.get("ttp_id"):
            bind_vars["ttp_id"] = ttp_id
            other_filters.append("doc.external_references[0].external_id == @ttp_id")

        if q := self.query.get("visible_to"):
            bind_vars["visible_to"] = q
            bind_vars["marking_visible_to_all"] = TLP_VISIBLE_TO_ALL
            search_filters.append(VISIBLE_TO_SEARCH_FILTER)

        if other_filters:
            other_filters = "FILTER " + " AND ".join(other_filters)

        query = f"""
            {prelude}
            FOR doc in @@collection
            SEARCH doc.type IN @types AND {' AND '.join(search_filters)}
            {provenance}
            {other_filters or ""}

            
            COLLECT id = doc.id INTO docs
            LET doc = FIRST(FOR d in docs[*].doc SORT {self._list_version_order()} RETURN d)
            {self.get_sort_stmt(SDO_SORT_FIELDS)}

            LIMIT @offset, @count
            RETURN  KEEP(doc, KEYS(doc, true))
        """
        # return HttpResponse(f"{query}\n\n// {__import__('json').dumps(bind_vars)}")
        return self.execute_query(query, bind_vars=bind_vars)

    def get_objects_by_id(self, id):
        bind_vars = {
            "@view": self.collection,
            "id": id,
        }
        visible_to_filter = ""
        if visible_to := self.query.get("visible_to"):
            visible_to_filter = "AND " + VISIBLE_TO_SEARCH_FILTER
            bind_vars.update(
                visible_to=visible_to, marking_visible_to_all=TLP_VISIBLE_TO_ALL
            )

        eligible = self._eligible_historical_provenance(object_id=id)
        prelude, latest, provenance = self._report_provenance_scope(bind_vars, "@view", eligible_report_ids=eligible)
        order = "SORT doc._is_latest DESC, (doc.modified || doc.created) DESC, doc._record_modified DESC, doc._key DESC" if provenance else ""
        query = f"""
            {prelude}
            FOR doc in @@view
            SEARCH doc.id == @id AND {latest}
            {visible_to_filter}
            {provenance}
            {order}
            LIMIT 1
            RETURN KEEP(doc, KEYS(doc, true))
        """
        objs = self.execute_query(query, bind_vars=bind_vars, paginate=False)
        if not objs:
            raise NotFound(dict(error=f"No object with id `{id}`"))
        return Response(objs[0])

    def get_object_bundle(self, stix_id):
        bind_vars = {
            "@view": self.collection,
            "id": stix_id,
        }
        rel_search_filters = []
        late_filters = []
        if not self.query_as_bool("include_embedded_refs", True):
            rel_search_filters.append("doc._is_ref != TRUE")

        if types := self.query_as_array("types"):
            rel_search_filters.append(
                "(doc._target_type IN @types OR doc._source_type IN @types)"
            )
            late_filters.append("FILTER doc.type IN @types")
            bind_vars["types"] = types

        if not self.query_as_bool("include_embedded_sros", False):
            late_filters.append("FILTER doc._is_ref != TRUE")

        visible_to_filter = ""

        if created_by_refs := self.query_as_array("created_by_refs"):
            late_filters.append(
                "FILTER doc.created_by_ref IN @created_by_refs OR doc.id == @id"
            )
            bind_vars["created_by_refs"] = created_by_refs

        if q := self.query.get("visible_to"):
            bind_vars["visible_to"] = q
            bind_vars["marking_visible_to_all"] = TLP_VISIBLE_TO_ALL
            visible_to_filter = "FILTER " + VISIBLE_TO_REGULAR_FILTER

        query = """
            LET bundle_ids = FLATTEN(FOR doc in @@view SEARCH (doc.source_ref == @id or doc.target_ref == @id) AND doc._is_latest == TRUE /* rel_search_extras */ RETURN [doc._id, doc._from, doc._to])
            FOR doc IN @@view
            SEARCH (doc._id IN bundle_ids OR (doc.id == @id AND doc._is_latest == TRUE))
            // extra_search
            // visible_to_filter
            LET sort_doc = KEEP(doc, 'modified', 'created')
            // sort_stmt
            LIMIT @offset, @count
            RETURN KEEP(doc, KEYS(doc, TRUE))
        """
        if self.excluded_report_ids:
            eligible = self._eligible_historical_provenance(object_id=stix_id, bundle=True)
            prelude, latest, provenance = self._report_provenance_scope(bind_vars, "@view", eligible_report_ids=eligible)
            edge_filters = " AND " + " AND ".join(rel_search_filters) if rel_search_filters else ""
            version_order = (
                "{doc}._is_latest DESC, ({doc}.modified || {doc}.created) DESC, "
                "{doc}._record_modified DESC, {doc}._key DESC"
            )
            # MAX compares the version tuple lexicographically. The unique key
            # breaks ties before any trailing fields carried into the result.
            query = f"""
                {prelude}
                LET anchor = FIRST(
                    FOR doc IN @@view
                    SEARCH doc.id == @id AND {latest}
                    {provenance}
                    {visible_to_filter}
                    SORT {version_order.format(doc="doc")}
                    LIMIT 1
                    RETURN doc._id
                )
                LET selected_edges = (
                    FOR doc IN @@view
                    SEARCH (doc.source_ref == @id OR doc.target_ref == @id) AND {latest}{edge_filters}
                    {provenance}
                    {visible_to_filter}
                    COLLECT id = doc.id AGGREGATE selected = MAX([
                        doc._is_latest, doc.modified || doc.created,
                        doc._record_modified, doc._key, doc._id, doc.source_ref, doc.target_ref
                    ])
                    RETURN {{ "_id": selected[4], id, "source_ref": selected[5], "target_ref": selected[6] }}
                )
                LET endpoint_ids = MINUS(
                    UNION_DISTINCT(selected_edges[*].source_ref, selected_edges[*].target_ref),
                    APPEND(selected_edges[*].id, [@id])
                )
                LET endpoint_keys = (
                    FOR doc IN @@view
                    SEARCH doc.id IN endpoint_ids AND {latest}
                    {provenance}
                    {visible_to_filter}
                    FILTER IS_STRING(doc.id)
                    COLLECT id = doc.id AGGREGATE selected = MAX([
                        doc._is_latest, doc.modified || doc.created,
                        doc._record_modified, doc._key, doc._id
                    ])
                    RETURN selected[4]
                )
                LET bundle_ids = APPEND(selected_edges[*]._id, endpoint_keys)
                FOR doc IN @@view
                SEARCH doc._id IN bundle_ids OR doc._id == anchor
                FILTER anchor != null AND doc._stixify_report_id NOT IN @excluded_report_ids
                // extra_search
                // visible_to_filter
                LET sort_doc = KEEP(doc, 'modified', 'created')
                // sort_stmt
                LIMIT @offset, @count
                RETURN KEEP(doc, KEYS(doc, TRUE))
            """
        if rel_search_filters:
            query = query.replace(
                "/* rel_search_extras */", " AND " + " AND ".join(rel_search_filters)
            )
        if late_filters:
            query = query.replace("// extra_search", "\n".join(late_filters))

        if visible_to_filter:
            query = query.replace("// visible_to_filter", visible_to_filter)

        sort = self.get_sort_stmt(BUNDLE_SORT_FIELDS, doc_name="sort_doc")
        # Timestamp ties can span page boundaries. Arango document IDs are
        # unique even when a bundle contains multiple records for a STIX ID.
        query = query.replace(
            "// sort_stmt", f"{sort}, doc._id ASC" if sort else "SORT doc._id ASC"
        )
        budget = {}
        if self.excluded_report_ids and self.historical_report_eligibility is not None:
            budget = {
                "max_runtime": self.PROVENANCE_QUERY_MAX_RUNTIME,
                "memory_limit": self.PROVENANCE_QUERY_MEMORY_LIMIT,
            }
        return self.execute_query(query, bind_vars=bind_vars, **budget)

    def get_sros(self):
        bind_vars = {
            "@collection": self.collection,
        }

        eligible = self._eligible_historical_provenance(object_types=("relationship",))
        prelude, latest, provenance = self._report_provenance_scope(bind_vars, eligible_report_ids=eligible)
        search_filters = [latest]

        if terms := self.query_as_array("source_ref_type"):
            bind_vars["source_ref_type"] = terms
            search_filters.append("doc._source_type IN @source_ref_type")

        if terms := self.query_as_array("target_ref_type"):
            bind_vars["target_ref_type"] = terms
            search_filters.append("doc._target_type IN @target_ref_type")

        if term := self.query.get("relationship_type"):
            bind_vars["relationship_type"] = (
                "%" + self.get_like_literal(term).lower() + "%"
            )
            search_filters.append("doc.relationship_type LIKE @relationship_type")

        if not self.query_as_bool("include_embedded_refs", True):
            search_filters.append("doc._is_ref != TRUE")

        if term := self.query.get("target_ref"):
            bind_vars["target_ref"] = term
            search_filters.append("doc.target_ref == @target_ref")

        if term := self.query.get("source_ref"):
            bind_vars["source_ref"] = term
            search_filters.append("doc.source_ref == @source_ref")

        if not self.SRO_OBJECTS_ONLY_LATEST:
            search_filters[0] = (
                "(doc._is_latest == TRUE OR doc._target_type IN @sco_types OR doc._source_type IN @sco_types)"
            )
            bind_vars["sco_types"] = list(SCO_TYPES)
            if self.excluded_report_ids:
                search_filters[0] = latest
                bind_vars.pop("sco_types")

        if q := self.query.get("visible_to"):
            bind_vars["visible_to"] = q
            bind_vars["marking_visible_to_all"] = TLP_VISIBLE_TO_ALL
            search_filters.append(VISIBLE_TO_SEARCH_FILTER)

        query = f"""
            {prelude}
            FOR doc in @@collection
            SEARCH doc.type == 'relationship' AND { ' AND '.join(search_filters) }
            {provenance}

            COLLECT id = doc.id INTO docs
            LET doc = FIRST(FOR d in docs[*].doc SORT {self._list_version_order()} RETURN d)
            {self.get_sort_stmt(SRO_SORT_FIELDS)}

            LIMIT @offset, @count
            RETURN KEEP(doc, KEYS(doc, true))

        """
        # return HttpResponse(content=f"{query}\n\n// {__import__('json').dumps(bind_vars)}")
        return self.execute_query(query, bind_vars=bind_vars)

    def delete_report_objects(self, report_id, object_ids):
        db_service = ArangoDBService(
            self.DB_NAME,
            [],
            [],
            create=False,
            create_db=False,
            create_collection=False,
            username=settings.ARANGODB_USERNAME,
            password=settings.ARANGODB_PASSWORD,
            host_url=settings.ARANGODB_HOST_URL,
        )
        query = """
            FOR doc IN @@view
            SEARCH (doc.id IN @object_ids OR (doc.source_ref IN @object_ids AND doc.relationship_type == "detected-using") OR doc.id == @report_id) AND doc._stixify_report_id == @report_id
            RETURN [doc._id, doc._to]
        """
        objects_to_delete: list[tuple[str, str]] = self.execute_query(
            query,
            paginate=False,
            bind_vars={
                "@view": self.collection,
                "object_ids": object_ids,
                "report_id": report_id,
            },
        )
        object_keys = []
        report_ref_ids = []
        report_id = None
        collection_name = None
        for r2 in objects_to_delete:
            for r in r2:
                if not r:
                    continue

                collection_, _, _key = r.partition("/")
                stix_id, _, _ = _key.partition("+")
                if "report" in r:
                    report_id = r
                    collection_name = collection_
                else:
                    object_keys.append(dict(_key=_key))
                    report_ref_ids.append(stix_id)

        if report_ref_ids and collection_name:
            db_service.db.collection(collection_name).delete_many(
                object_keys, refill_index_caches=True, sync=True
            )
            db_service.db.collection(
                collection_name.removesuffix("_vertex_collection") + "_edge_collection"
            ).delete_many(object_keys, refill_index_caches=True, sync=True)
            resp = self.execute_query(
                """
                FOR doc in @@collection FILTER doc._id == @report_idkey
                    UPDATE {_key: doc._key} WITH {object_refs: REMOVE_VALUES(doc.object_refs, @stix_ids)} IN @@collection
                    RETURN {new_length: LENGTH(NEW.object_refs), old_length: LENGTH(doc.object_refs)}
                    """,
                bind_vars={
                    "report_idkey": report_id,
                    "stix_ids": report_ref_ids,
                    "@collection": collection_name,
                },
                paginate=False,
            )
            db_service.update_is_latest_several(report_ref_ids, collection_name)
        return Response(dict(removed_objects=report_ref_ids))
