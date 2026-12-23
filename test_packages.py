"""Send every hand-built package to the scanner and compare the verdict with expected.json."""
import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from main import app

ROOT = Path(__file__).parent
EXPECTED = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))
client = TestClient(app)


def scan(name, data):
    return client.post("/tileset-scanner/", files={"file": (name, data)})


def verdict(response):
    """valid = returned with an empty report, sanitized = something was removed, rejected = HTTP 400."""
    if response.status_code == 400:
        return "rejected", None
    assert response.status_code == 200, response.text
    with zipfile.ZipFile(io.BytesIO(response.content)) as package:
        report = json.loads(package.read("report.json"))
    changed = report["removed_uris"] or report["sanitized_glbs"]
    return ("sanitized" if changed else "valid"), report


def test_every_package_has_an_expected_verdict():
    packages = {
        path.relative_to(ROOT).as_posix()
        for folder in ("valid", "sanitized", "rejected")
        for path in (ROOT / folder).iterdir()
    }
    assert packages == set(EXPECTED)


@pytest.mark.parametrize("package", sorted(EXPECTED))
def test_verdict(package):
    path = ROOT / package
    result, _ = verdict(scan(path.name, path.read_bytes()))
    assert result == EXPECTED[package]["expected"], EXPECTED[package]["what_it_tests"]


@pytest.mark.parametrize("package", sorted(p for p, e in EXPECTED.items() if e["expected"] == "sanitized"))
def test_cleaned_package_scans_clean(package):
    """What the scanner returns must pass the scanner again with nothing left to remove."""
    path = ROOT / package
    first = scan(path.name, path.read_bytes())
    with zipfile.ZipFile(io.BytesIO(first.content)) as cleaned:
        assert cleaned.testzip() is None
    result, _ = verdict(scan(path.name, first.content))
    assert result == "valid"
