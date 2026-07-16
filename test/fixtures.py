"""Synthetic, deliberately non-personal fixtures for certificate tests."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from openpyxl import Workbook

NAMES = ("Alice Example One", "Bob Example Two")
PHONES = ("00000001", "00000002")


def pdf_bytes(index: int) -> bytes:
    return b"%PDF-1.4\n% synthetic fixture " + bytes([65 + index]) + b"\n%%EOF\n"


def write_roster(path: Path, rows: list[tuple[str, str]] | None = None) -> None:
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Consolidated"
    sheet.append(["Name (as per NRIC/Passport)", "Contact Number"])
    for row in rows or list(zip(NAMES, PHONES)):
        sheet.append(row)
    workbook.save(path)


def make_fixture(base: Path) -> dict[str, Path]:
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    roster, certs, out = base / "roster.xlsx", base / "certs", base / "site"
    certs.mkdir()
    write_roster(roster)
    for index, name in enumerate(NAMES):
        (certs / f"AMLS 2026 Cert - {name}.pdf").write_bytes(pdf_bytes(index))
    return {"roster": roster, "certs": certs, "out": out}


if __name__ == "__main__":
    make_fixture(Path(sys.argv[1]))
