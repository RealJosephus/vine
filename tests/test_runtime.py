"""One real session against the CDM: the run must return the published key.

These tests need the DLL (in vendor/) and a reachable licence server, so they
are marked `cdm`; the platform job runs them where a Windows x64 process is
available.  A failure here is a real failure, not a skip: if the host can load
the CDM, the key is the only acceptable outcome.
"""
import pytest

from vine import platform as plat, runtime, vector

EXPECTED = "15b2aaf906ebec6309d40f91289127b8"


@pytest.mark.cdm
def test_run_returns_the_published_key(dll_path, vector_path, tmp_path):
    ok, why = plat.available()
    if not ok:
        pytest.skip(why)
    report = runtime.run(dll_path, vector.load(vector_path), str(tmp_path),
                         pairs=2000, log=lambda m: None)
    assert report["kidHex"] == "302f80dd411e4886bca5bb1f8018a024"
    assert report["keyHex"] == EXPECTED
    assert report["match"] is True
    assert report["verify"]["bad"] == 0
    # the licence came from the vector's real server, not from a local file
    assert report["license"]["url"].startswith("https://")
    assert report["license"]["bytes"] > 0


@pytest.mark.cdm
def test_run_rejects_a_key_that_is_not_expected(dll_path, vector_path, tmp_path):
    ok, why = plat.available()
    if not ok:
        pytest.skip(why)
    target = tmp_path / "wrong"
    with pytest.raises(RuntimeError, match="does not match"):
        runtime.run(dll_path, vector.load(vector_path), str(target),
                    expect="00" * 16, pairs=2000, log=lambda m: None)
