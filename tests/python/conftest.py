import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BINDING_SRC = os.path.join(ROOT, "bindings", "python", "src")
if BINDING_SRC not in sys.path:
    sys.path.insert(0, BINDING_SRC)

DLL = os.path.join(ROOT, "vendor", "widevinecdm.dll")
VECTOR = os.path.join(ROOT, "tests", "vectors", "axinom-cmaf-h264-singlekey")


def pytest_configure(config):
    config.addinivalue_line("markers", "cdm: needs widevinecdm.dll and reachable licence server")


@pytest.fixture(scope="session")
def dll_path():
    if not os.path.exists(DLL):
        pytest.skip("vendor/widevinecdm.dll not present")
    return DLL


@pytest.fixture(scope="session")
def vector_path():
    if not os.path.exists(os.path.join(VECTOR, "vector.json")):
        pytest.skip("vector not present")
    return VECTOR
