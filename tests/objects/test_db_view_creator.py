from unittest.mock import MagicMock

from dogesec_commons.objects.db_view_creator import link_all_collections, link_collections


def test_skips_update_when_feed_collections_are_linked():
    db = MagicMock()
    link = {"includeAllFields": True, "storeValues": "id", "analyzers": ["identity"]}
    db.view.return_value = {"links": {"edges": link, "vertices": link}}

    link_collections(db, "reports", ("edges", "vertices"))

    db.view.assert_called_once_with("reports")
    db.update_arangosearch_view.assert_not_called()


def test_patches_missing_and_mismatched_links_together():
    db = MagicMock()
    db.view.return_value = {
        "links": {
            "other_feed": {"includeAllFields": True, "storeValues": "id"},
            "vertices": {"includeAllFields": False, "analyzers": ["identity"]},
        }
    }

    link_collections(db, "reports", ("edges", "vertices"))

    db.update_arangosearch_view.assert_called_once_with(
        "reports",
        {
            "links": {
                "edges": {"includeAllFields": True, "storeValues": "id"},
                "vertices": {
                    "includeAllFields": True,
                    "storeValues": "id",
                    "analyzers": ["identity"],
                },
            }
        },
    )


def test_startup_skips_an_update_when_existing_links_match():
    db = MagicMock()
    db.collections.return_value = [
        {"name": "edges", "system": False},
        {"name": "vertices", "system": False},
        {"name": "_system", "system": True},
    ]
    link = {"includeAllFields": True, "storeValues": "id", "analyzers": ["identity"]}

    link_all_collections(db, {"name": "reports", "links": {"edges": link, "vertices": link}})

    db.view.assert_not_called()
    db.update_arangosearch_view.assert_not_called()


def test_startup_links_only_missing_non_system_collections():
    db = MagicMock()
    db.collections.return_value = [
        {"name": "edges", "system": False},
        {"name": "vertices", "system": False},
        {"name": "_system", "system": True},
    ]
    link = {"includeAllFields": True, "storeValues": "id"}

    link_all_collections(db, {"name": "reports", "links": {"edges": link}})

    db.update_arangosearch_view.assert_called_once_with("reports", {"links": {"vertices": link}})
