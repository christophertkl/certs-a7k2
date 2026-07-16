from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import build
from fixtures import NAMES, PHONES, make_fixture, write_roster

ROOT = Path(__file__).resolve().parents[1]
TMP = ROOT / "test" / "tmp"


@pytest.fixture(autouse=True)
def clean_tmp():
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    yield
    shutil.rmtree(TMP, ignore_errors=True)


def run_build(paths, *extra):
    return subprocess.run(
        [sys.executable, "build.py", "--roster", str(paths["roster"]), "--certs", str(paths["certs"]), "--out", str(paths["out"]), *extra],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )


def test_normalize_messy_formats_and_short_value_rejected():
    assert build.normalize("+65 0000 0001") == "00000001"
    assert build.normalize("9876500000001") == "00000001"
    with pytest.raises(ValueError, match="at least 8"):
        build.normalize("000 001")


def test_duplicate_normalized_numbers_halt_build():
    paths = make_fixture(TMP / "duplicate")
    write_roster(paths["roster"], [(NAMES[0], PHONES[0]), (NAMES[1], "+65 0000 0001")])
    result = run_build(paths)
    assert result.returncode != 0
    assert "duplicate normalized" in result.stderr
    assert "2" in result.stderr and "3" in result.stderr
    assert not paths["out"].exists()


def test_unmatched_rows_and_extra_pdf_halt_with_identifiers():
    paths = make_fixture(TMP / "unmatched")
    (paths["certs"] / f"AMLS 2026 Cert - {NAMES[1]}.pdf").unlink()
    (paths["certs"] / "unexpected-fixture.pdf").write_bytes(b"%PDF")
    result = run_build(paths)
    assert result.returncode != 0
    assert "unmatched roster rows: 3" in result.stderr
    assert "unexpected-fixture.pdf" in result.stderr
    assert not paths["out"].exists()


def test_roster_punctuation_matches_filename_without_it():
    # Real-world case: roster "S/O" appears as "SO" in cert filenames.
    paths = make_fixture(TMP / "slash")
    slash_name = NAMES[0].replace(" ", "/", 1)
    write_roster(paths["roster"], [(slash_name, PHONES[0]), (NAMES[1], PHONES[1])])
    result = run_build(paths, "--decoys", "0")
    assert result.returncode == 0, result.stderr
    assert len(list((paths["out"] / "blobs").glob("*.bin"))) == 2


def test_happy_path_has_decoys_and_no_fixture_pii_in_output():
    paths = make_fixture(TMP / "happy")
    result = run_build(paths, "--decoys", "3")
    assert result.returncode == 0, result.stderr
    blobs = list((paths["out"] / "blobs").glob("*.bin"))
    assert len(blobs) == 5
    config = json.loads((paths["out"] / "config.json").read_text())
    assert set(config) == {"salt", "iterations"}
    assert len(config["salt"]) == 32 and config["iterations"] == 600000
    output = b"".join(path.read_bytes() for path in paths["out"].rglob("*") if path.is_file())
    for value in (*NAMES, *PHONES):
        assert value.encode() not in output, "AE2: fixture identifier leaked into output"
