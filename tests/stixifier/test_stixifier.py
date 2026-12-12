from django.conf import settings
import io
import logging
import uuid
import pytest
import json
from pathlib import Path
from PIL import Image
from tempfile import NamedTemporaryFile
from unittest.mock import patch, MagicMock
from dogesec_commons.stixifier.models import Profile, RelationshipMode

from txt2stix import txt2stixBundler

from dogesec_commons.stixifier.stixifier import (
    StixifyProcessor,
    ReportProperties,
)


@pytest.fixture
def fake_file():
    tmp_file = NamedTemporaryFile(delete=False, suffix=".html")
    tmp_file.write(b"<html>Example content</html>")
    tmp_file.seek(0)
    tmp_file.name = "example.html"
    return tmp_file


@pytest.fixture
def fake_profile(db):
    return Profile.objects.create(
        name="test-profile",
        extract_text_from_image=False,
        defang=False,
        ignore_image_refs=False,
        ignore_link_refs=False,
        extractions=[],
        ai_content_check_provider=None,
        ai_create_attack_flow=False,
        ai_settings_extractions=[],
        ai_settings_relationships=None,
        relationship_mode=RelationshipMode.STANDARD,
        ignore_extraction_boundary=False,
        ignore_embedded_relationships=False,
        ignore_embedded_relationships_smo=False,
        ignore_embedded_relationships_sro=False,
        include_embedded_relationships_attributes=["object_refs", "created_by_ref"],
    )


def test_init(fake_file, fake_profile):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4())
    assert processor.filename.exists()
    assert processor.tmpdir.exists()
    assert processor.profile == fake_profile


@pytest.mark.parametrize(
    "mode, color, expected_mode",
    [(None, None, None), ("CMYK", (0, 255, 255, 0), "RGB"),
     ("RGB", (255, 0, 0), "RGB"), ("RGBA", (255, 0, 0, 128), "RGBA")],
)
def test_file2txt(fake_file, fake_profile, mode, color, expected_mode):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4())

    with patch(
        "dogesec_commons.stixifier.stixifier.get_parser_class"
    ) as mock_get_parser:
        mock_converter = MagicMock()
        mock_converter.convert.return_value = "converted text"
        source_image = Image.new(mode, (2, 2), color) if mode else None
        if mode == "CMYK":
            source_image.info["icc_profile"] = b"source CMYK profile"
        mock_converter.images = {"embedded.png": source_image} if source_image else {}
        mock_get_parser.return_value.return_value = mock_converter

        processor.file2txt()
        assert processor.output_md == "converted text"
        assert processor.md_file.exists()
        if source_image is None:
            assert processor.md_images == []
            return
        (image_file,) = processor.md_images
        assert image_file.name == "embedded.png"
        with Image.open(image_file) as serialized:
            assert serialized.format == "PNG"
            assert serialized.mode == expected_mode
            assert serialized.getpixel((0, 0)) == (
                (255, 0, 0) if mode == "CMYK" else color
            )
            assert "icc_profile" not in serialized.info
        assert source_image.mode == mode
        if mode == "CMYK":
            assert source_image.info["icc_profile"] == b"source CMYK profile"


def test_setup(fake_file, fake_profile):
    original_extra = dict(extra_1=1)
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4())
    processor.extra_data = original_extra
    setup_extra = dict(setup_extra=2)
    report_prop = ReportProperties(name="Test Report")
    processor.setup(report_prop, setup_extra)
    assert report_prop == processor.report_prop
    assert processor.extra_data == {
        **original_extra,
        **setup_extra,
    }, "setup should update extra_data"


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("with_callback", [False, True])
def test_txt2stix(fake_file, fake_profile, settings, strict, with_callback):
    fake_profile.extractions = ["test-extractor"]
    fake_profile.ai_settings_extractions = ["some-ai-model"]
    fake_profile.ai_content_check_provider = None
    fake_profile.ai_create_attack_flow = True
    fake_profile.ignore_image_refs = True
    fake_profile.ignore_link_refs = True
    fake_profile.ignore_extraction_boundary = True
    fake_profile.ai_settings_relationships = "relationship-model"
    fake_profile.relationship_mode = "full"
    fake_profile.ai_extract_if_no_incidence = False
    fake_profile.save()

    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4())
    processor.output_md = "This is a markdown"
    processor.report_id = "fake-id"

    report_props = ReportProperties(
        name="Test Report",
        identity={"type": "identity", "name": "Org"},
        tlp_level="green",
        confidence=85,
        labels=["test"],
        created="2024-01-01T00:00:00Z",
    )
    processor.setup(report_props)

    with (
        patch(
            "dogesec_commons.stixifier.stixifier.all_extractors", return_value={}
        ) as mock_extractors,
        patch(
            "dogesec_commons.stixifier.stixifier.txt2stixBundler"
        ) as mock_bundler_cls,
        patch(
            "dogesec_commons.stixifier.stixifier.txt2stix.txt2stix.run_txt2stix"
        ) as mock_run,
        patch(
            "dogesec_commons.stixifier.stixifier.txt2stix.utils.remove_links",
            return_value="cleaned text",
        ),
        patch(
            "dogesec_commons.stixifier.stixifier.txt2stix.txt2stix.parse_model",
            side_effect=lambda x: f"parsed({x})",
        ) as mock_parse_model,
    ):
        mock_bundler = MagicMock()
        mock_bundler.report = {"id": "report--abc"}
        mock_bundler_cls.return_value = mock_bundler
        mock_run.return_value.content_check = MagicMock()

        callback = MagicMock() if with_callback else None
        result = processor.txt2stix(strict=strict, on_extracted=callback)

        assert result == mock_bundler

        # Validate bundler was instantiated with expected arguments
        mock_bundler_cls.assert_called_once_with(
            "Test Report",
            identity={"type": "identity", "name": "Org"},
            tlp_level="green",
            confidence=85,
            labels=["test"],
            description="This is a markdown",
            extractors={},
            report_id="fake-id",
            created="2024-01-01T00:00:00Z",
        )

        # Validate remove_links was called with correct arguments
        txt = processor.output_md
        assert txt == "This is a markdown"
        mock_parse_model.assert_any_call("some-ai-model")
        mock_parse_model.assert_any_call("relationship-model")

        # Validate run_txt2stix was called correctly
        mock_run.assert_called_once_with(
            mock_bundler,
            "cleaned text",
            {},
            ai_content_check_provider=None,
            ai_create_attack_flow=True,
            ai_create_attack_navigator_layer=False,
            input_token_limit=settings.INPUT_TOKEN_LIMIT,
            ai_settings_extractions=["parsed(some-ai-model)"],
            ai_settings_relationships="parsed(relationship-model)",
            relationship_mode="full",
            ignore_extraction_boundary=True,
            ai_extract_if_no_incidence=False,
            txt2stix_data=None,
            strict=strict,
            **({"on_extracted": callback} if with_callback else {}),
        )

        assert processor.txt2stix_data == mock_run.return_value
        assert processor.incident == mock_run.return_value.content_check
        assert processor.summary == mock_run.return_value.content_check.summary


def test_write_bundle(fake_file, fake_profile):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4(), report_id="abc")
    mock_bundler = MagicMock()
    mock_bundler.to_json.return_value = json.dumps({"type": "bundle", "id": "example"})
    processor.write_bundle(mock_bundler)
    assert processor.bundle_file.exists()


@pytest.mark.parametrize("use_before_callback", [False, True])
@pytest.mark.parametrize("use_after_callback", [False, True])
@pytest.mark.parametrize("require_resolved", [False, True])
def test_upload_to_arango(fake_file, fake_profile, use_before_callback, use_after_callback, require_resolved):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4(), report_id="abc")
    processor.bundle_file = Path(processor.tmpdir / "bundle_abc.json")
    processor.bundle_file.write_text("{}")

    with (
        patch("dogesec_commons.stixifier.stixifier.Stix2Arango") as mock_s2a,
        patch(
            "dogesec_commons.stixifier.stixifier.db_view_creator.link_collections"
        ) as mock_link,
    ):
        mock_instance = mock_s2a.return_value
        before_upload = MagicMock() if use_before_callback else None
        after_upload = MagicMock() if use_after_callback else None
        processor.upload_to_arango(
            before_upload=before_upload, after_upload=after_upload,
            require_resolved_embedded_references=require_resolved,
        )
        if use_after_callback:
            mock_instance.run.assert_called_once_with(before_upload=before_upload, after_upload=after_upload)
        elif use_before_callback:
            mock_instance.run.assert_called_once_with(before_upload=before_upload)
        else:
            mock_instance.run.assert_called_once_with()
        mock_link.assert_called_once_with(
            mock_instance.arango.db,
            settings.ARANGODB_DATABASE_VIEW,
            ("stixify_edge_collection", "stixify_vertex_collection"),
        )
        mock_s2a.assert_called_once_with(
            file=str(processor.bundle_file),
            database="test_dogesec_commons",
            collection="stixify",
            stix2arango_note="stixifier-report--abc",
            ignore_embedded_relationships=False,
            ignore_embedded_relationships_smo=False,
            ignore_embedded_relationships_sro=False,
            include_embedded_relationships_attributes=["object_refs", "created_by_ref"],
            host_url=mock_s2a.call_args[1]["host_url"],
            username=mock_s2a.call_args[1]["username"],
            password=mock_s2a.call_args[1]["password"],
            require_resolved_embedded_references=require_resolved,
        )


def test_process(fake_file, fake_profile, caplog):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4(), report_id="abc")
    with (
        caplog.at_level(logging.INFO),
        patch.object(StixifyProcessor, "file2txt") as mock_f2t,
        patch.object(StixifyProcessor, "txt2stix") as mock_t2s,
        patch.object(StixifyProcessor, "write_bundle"),
        patch.object(StixifyProcessor, "upload_to_arango") as mock_upload_to_arango,
    ):
        assert processor.process() == mock_t2s.return_value.report["id"]
        mock_f2t.assert_called_once()
        mock_t2s.assert_called_once()
        mock_upload_to_arango.assert_called_once()

    events = [record.args for record in caplog.records if record.msg.startswith("stixifier_stage")]
    assert [event[:2] for event in events] == [
        ("conversion", "completed"),
        ("extraction", "completed"),
        ("bundle_write", "completed"),
        ("graph_upload", "completed"),
    ]
    assert all(event[2] >= 0 and event[3:] == (processor.job_id, "abc") for event in events)


def test_process_records_failed_stage(fake_file, fake_profile, caplog):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4(), report_id="abc")
    with (
        caplog.at_level(logging.INFO),
        patch.object(StixifyProcessor, "file2txt", side_effect=ValueError("invalid HTML")),
        patch.object(StixifyProcessor, "txt2stix") as extract,
        pytest.raises(ValueError, match="invalid HTML"),
    ):
        processor.process()
    extract.assert_not_called()
    assert "stage=conversion outcome=failed" in caplog.text


def test_write_bundle(fake_file, fake_profile):
    processor = StixifyProcessor(fake_file, fake_profile, uuid.uuid4(), report_id="abc")
    bundler = MagicMock()
    bundle_dict = {"some-data": [], "other-data": "2"}
    bundler.to_json.return_value = json.dumps(bundle_dict)
    processor.write_bundle(bundler)
    assert processor.bundle_file.exists()
    assert json.loads(processor.bundle_file.read_text()) == bundle_dict
