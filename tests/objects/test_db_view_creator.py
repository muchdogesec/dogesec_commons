from unittest.mock import MagicMock

from dogesec_commons.objects.db_view_creator import link_collections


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
