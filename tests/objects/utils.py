from django.conf import settings
from django.http import HttpRequest
import rest_framework.request
from dogesec_commons.objects import conf
from dogesec_commons.objects.db_view_creator import startup_func
from dogesec_commons.objects.helpers import ArangoDBHelper
from stix2arango.stix2arango import Stix2Arango
import contextlib
from arango.client import ArangoClient


def make_s2a_uploads(collection, objects):
    helper = ArangoDBHelper()
    helper.db.collection(collection).insert_many(objects)
    return helper


def as_arango2stix_db(db_name):
    if db_name.endswith("_database"):
        return "_".join(db_name.split("_")[:-1])
    return db_name


def as_arango2stix_collection(k: str):
        return k.removesuffix('_vertex_collection')

@contextlib.contextmanager
def make_s2a_uploads(
    uploads: list[tuple[str, list[dict]]],
    truncate_collection=False,
    database=settings.ARANGODB_DATABASE,
    **kwargs,
):
    database = as_arango2stix_db(database)

    for collection, objects in uploads:
        s2a = Stix2Arango(
            database=database,
            collection=as_arango2stix_collection(collection),
            file="",
            host_url=settings.ARANGODB_HOST_URL,
            **kwargs,
        )
        s2a.run(data=dict(type="bundle", id="", objects=objects))

    def synchronize_view():
        list(s2a.arango.db.aql.execute(
            "FOR doc IN @@view SEARCH true OPTIONS { waitForSync: true } LIMIT 1 RETURN 1",
            bind_vars={"@view": conf.ARANGODB_DATABASE_VIEW},
            max_runtime=5,
        ))

    try:
        startup_func()
        synchronize_view()
        yield s2a
    finally:
        if truncate_collection:
            for collection, _ in uploads:
                name = as_arango2stix_collection(collection)
                s2a.arango.db.collection(name + "_vertex_collection").truncate()
                s2a.arango.db.collection(name + "_edge_collection").truncate()
            synchronize_view()


@contextlib.contextmanager
def make_uploads(collection_name):
    client = ArangoClient(hosts=settings.ARANGODB_HOST_URL)
    db = client.db(
        settings.ARANGODB_DATABASE,
        username=settings.ARANGODB_USERNAME,
        password=settings.ARANGODB_PASSWORD,
    )
    transaction_db = db.begin_transaction(write=collection_name, allow_implicit=True)
    try:
        if not transaction_db.has_collection(collection_name):
            transaction_db.create_collection(collection_name)
        yield transaction_db
    except:
        raise
    finally:
        transaction_db.abort_transaction()


def request_from_queries(**queries):
    r = rest_framework.request.Request(HttpRequest())
    r.query_params.update(queries)
    return r
