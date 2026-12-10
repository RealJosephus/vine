"""Platform layer, profile, and CLI smoke tests (portable, no CDM required)."""
import pytest

from vine import cli, platform as plat, profile as prof


def test_spans_cover_single_and_adjacent():
    spans = [(0x1000, 0x3000), (0x3000, 0x5000), (0x8000, 0x9000)]
    assert plat._spans_cover(spans, 0x1000, 0x2000) is True
    assert plat._spans_cover(spans, 0x2000, 0x2000) is True
    assert plat._spans_cover(spans, 0x1000, 0x4000) is True
    assert plat._spans_cover(spans, 0x1000, 0x4001) is False
    assert plat._spans_cover(spans, 0x5000, 0x1000) is False
    assert plat._spans_cover(spans, 0x0500, 0x1000) is False
    assert plat._spans_cover(spans, 0x8000, 0x1000) is True
    assert plat._spans_cover([], 0x1000, 0x10) is False


def test_readable_rejects_null_low_and_nonpositive():
    assert plat.readable(0, 16) is False
    assert plat.readable(0x1000, 16) is False
    assert plat.readable(0x100000, 0) is False
    assert plat.readable(0x100000, -4) is False


def test_host_note_non_empty():
    note = plat.host_note()
    assert isinstance(note, str) and len(note) > 0


def test_default_profile_loads():
    p = prof.load()
    assert p["module"] == "widevinecdm.dll"
    assert set(p["cores"]) == {"cbc_a", "ctr_a", "ctr_b", "cbc_b"}


def test_cli_aes_self_test():
    assert cli.main(["aes"]) == 0


@pytest.mark.cdm
def test_cli_info_succeeds_when_usable(dll_path):
    ok, why = plat.available()
    if not ok:
        pytest.skip(why)
    assert cli.main(["info", "--dll", dll_path]) == 0
