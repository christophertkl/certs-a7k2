#!/usr/bin/env python3
"""Create a static, encrypted certificate collection site from local inputs."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sys
from pathlib import Path

from openpyxl import load_workbook

ITERATIONS = 600000


class BuildError(Exception):
    """An input validation failure that prevents partial site output."""


def normalize(phone: object) -> str:
    digits = re.sub(r"\D", "", str(phone if phone is not None else ""))
    digits = digits[-8:] if len(digits) > 8 else digits
    if len(digits) != 8:
        raise ValueError("mobile number must contain at least 8 digits")
    return digits


def hkdf_expand(ikm: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256 with its required empty salt."""
    prk = hmac.new(b"\0" * 32, ikm, hashlib.sha256).digest()
    result, previous = b"", b""
    for counter in range(1, (length + 31) // 32 + 1):
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        result += previous
    return result[:length]


# AES-256 encryption and GCM authentication below are self-contained so the build
# needs only the standard library. The browser's WebCrypto decrypt test cross-checks it.
SBOX = (
    99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,
    183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,
    9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,
    208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,
    205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,
    224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,
    186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,
    225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22,
)
RCON = (0, 1, 2, 4, 8, 16, 32, 64, 128, 27, 54)


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _xtime(value: int) -> int:
    return ((value << 1) ^ (0x11B if value & 128 else 0)) & 255


def _expand_key(key: bytes) -> list[list[int]]:
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte key")
    words = [list(key[offset:offset + 4]) for offset in range(0, 32, 4)]
    for index in range(8, 60):
        temp = words[-1][:]
        if index % 8 == 0:
            temp = [SBOX[x] for x in temp[1:] + temp[:1]]
            temp[0] ^= RCON[index // 8]
        elif index % 8 == 4:
            temp = [SBOX[x] for x in temp]
        words.append([a ^ b for a, b in zip(words[index - 8], temp)])
    return [sum(words[offset:offset + 4], []) for offset in range(0, 60, 4)]


def _encrypt_block(block: bytes, keys: list[list[int]]) -> bytes:
    state = [value ^ key for value, key in zip(block, keys[0])]
    for round_number in range(1, 15):
        state = [SBOX[value] for value in state]
        # State is column-major; shift each row by its row index.
        state = [state[4 * ((column + row) % 4) + row] for column in range(4) for row in range(4)]
        if round_number != 14:
            mixed = []
            for column in range(4):
                a, b, c, d = state[4 * column:4 * column + 4]
                mixed.extend((_xtime(a) ^ (_xtime(b) ^ b) ^ c ^ d,
                              a ^ _xtime(b) ^ (_xtime(c) ^ c) ^ d,
                              a ^ b ^ _xtime(c) ^ (_xtime(d) ^ d),
                              (_xtime(a) ^ a) ^ b ^ c ^ _xtime(d)))
            state = mixed
        state = [value ^ key for value, key in zip(state, keys[round_number])]
    return bytes(state)


def _gf_mul(left: int, right: int) -> int:
    result = 0
    for _ in range(128):
        if right & (1 << 127):
            result ^= left
        left = (left >> 1) ^ (0xE1000000000000000000000000000000 if left & 1 else 0)
        right = (right << 1) & ((1 << 128) - 1)
    return result


def _ghash(h: bytes, ciphertext: bytes) -> bytes:
    h_value, value = int.from_bytes(h, "big"), 0
    padded = ciphertext + b"\0" * ((-len(ciphertext)) % 16)
    for offset in range(0, len(padded), 16):
        value = _gf_mul(value ^ int.from_bytes(padded[offset:offset + 16], "big"), h_value)
    lengths = (0).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    return _gf_mul(value ^ int.from_bytes(lengths, "big"), h_value).to_bytes(16, "big")


def aes_gcm_encrypt(key: bytes, plaintext: bytes, iv: bytes) -> bytes:
    """AES-256-GCM encrypt-only, emitting ciphertext followed by its 16-byte tag."""
    if len(iv) != 12:
        raise ValueError("GCM IV must have 12 bytes")
    keys = _expand_key(key)
    h = _encrypt_block(b"\0" * 16, keys)
    j0 = iv + b"\0\0\0\1"
    ciphertext = bytearray()
    counter = int.from_bytes(j0, "big")
    for offset in range(0, len(plaintext), 16):
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
        stream = _encrypt_block(counter.to_bytes(16, "big"), keys)
        chunk = plaintext[offset:offset + 16]
        ciphertext.extend(_xor(chunk, stream[:len(chunk)]))
    ciphertext_bytes = bytes(ciphertext)
    tag = _xor(_encrypt_block(j0, keys), _ghash(h, ciphertext_bytes))
    return ciphertext_bytes + tag


def derive_material(phone: object, salt: bytes) -> tuple[bytes, str]:
    normalized = normalize(phone).encode("utf-8")
    master = hashlib.pbkdf2_hmac("sha256", normalized, salt, ITERATIONS, 32)
    return hkdf_expand(master, b"cert-key", 32), hkdf_expand(master, b"cert-id", 16).hex()


def _match_name(value: str) -> str:
    # Punctuation-insensitive: roster names like "S/O" appear as "SO" in filenames.
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _load_rows(roster: Path, sheet: str, name_col: str, contact_col: str) -> list[tuple[int, str, str]]:
    try:
        workbook = load_workbook(roster, read_only=True, data_only=True)
        worksheet = workbook[sheet]
    except Exception as error:
        raise BuildError("could not load roster sheet") from error
    headers = {str(cell.value).strip(): index for index, cell in enumerate(next(worksheet.iter_rows()), 1) if cell.value is not None}
    if name_col not in headers or contact_col not in headers:
        raise BuildError("roster is missing a required column")
    rows = []
    for row_index, values in enumerate(worksheet.iter_rows(min_row=2, values_only=True), 2):
        name, phone = values[headers[name_col] - 1], values[headers[contact_col] - 1]
        if name is None and phone is None:
            continue
        try:
            normalized = normalize(phone)
        except ValueError as error:
            raise BuildError(f"invalid mobile number at row {row_index}") from error
        rows.append((row_index, str(name or "").strip(), normalized))
    return rows


def _pair_pdfs(rows: list[tuple[int, str, str]], certs: Path, pattern: str) -> list[tuple[tuple[int, str, str], Path]]:
    if "{name}" not in pattern:
        raise BuildError("certificate pattern must contain {name}")
    prefix, suffix = pattern.split("{name}");
    expected: dict[str, tuple[int, str, str]] = {}
    for row in rows:
        key = _match_name(prefix + row[1] + suffix)
        if key in expected:
            raise BuildError(f"ambiguous certificate name at row {row[0]}")
        expected[key] = row
    available: dict[str, Path] = {}
    duplicate_files: list[str] = []
    for path in certs.iterdir():
        if not path.is_file() or path.suffix.casefold() != ".pdf":
            continue
        key = _match_name(path.name)
        if key in available:
            duplicate_files.extend((available[key].name, path.name))
        else:
            available[key] = path
    paired = [(row, available[key]) for key, row in expected.items() if key in available]
    unmatched_rows = [row_index for key, (row_index, _, _) in expected.items() if key not in available]
    extra_files = [path.name for key, path in available.items() if key not in expected]
    if unmatched_rows or extra_files or duplicate_files:
        details = []
        if unmatched_rows:
            details.append("unmatched roster rows: " + ", ".join(map(str, unmatched_rows)))
        if extra_files:
            details.append("unmatched PDFs: " + ", ".join(sorted(extra_files)))
        if duplicate_files:
            details.append("duplicate matching PDFs: " + ", ".join(sorted(set(duplicate_files))))
        raise BuildError("; ".join(details))
    return paired


def _salt_for_output(out: Path) -> bytes:
    config_path = out / "config.json"
    if config_path.exists():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            salt = bytes.fromhex(config["salt"])
            if len(salt) == 16 and config.get("iterations") == ITERATIONS:
                return salt
        except (OSError, ValueError, KeyError, TypeError):
            pass
        raise BuildError("existing config.json has an invalid salt")
    return secrets.token_bytes(16)


def build(args: argparse.Namespace) -> tuple[int, int]:
    roster, certs, out = Path(args.roster), Path(args.certs), Path(args.out)
    rows = _load_rows(roster, args.sheet, args.name_col, args.contact_col)
    seen: dict[str, int] = {}
    for row_index, _, phone in rows:
        if phone in seen:
            raise BuildError(f"duplicate normalized mobile numbers at rows {seen[phone]} and {row_index}")
        seen[phone] = row_index
    if not certs.is_dir():
        raise BuildError("certificate directory is unavailable")
    paired = _pair_pdfs(rows, certs, args.cert_pattern)
    out.mkdir(parents=True, exist_ok=True)
    salt = _salt_for_output(out)
    blob_dir = out / "blobs"
    if blob_dir.exists():
        shutil.rmtree(blob_dir)
    blob_dir.mkdir()
    real_sizes = []
    for (_, _, phone), pdf_path in paired:
        key, blob_id = derive_material(phone, salt)
        payload = pdf_path.read_bytes()
        iv = secrets.token_bytes(12)
        encrypted = iv + aes_gcm_encrypt(key, payload, iv)
        (blob_dir / f"{blob_id}.bin").write_bytes(encrypted)
        real_sizes.append(len(encrypted))
    for _ in range(args.decoys):
        size = secrets.choice(real_sizes) if real_sizes else 28
        (blob_dir / f"{secrets.token_hex(16)}.bin").write_bytes(secrets.token_bytes(size))
    for filename in ("index.html", "app.js", "styles.css"):
        shutil.copy2(Path(__file__).resolve().parent / filename, out / filename)
    (out / "config.json").write_text(json.dumps({"salt": salt.hex(), "iterations": ITERATIONS}), encoding="utf-8")
    return len(rows), len(rows) + args.decoys


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build encrypted certificate collection site")
    parser.add_argument("--roster", required=True)
    parser.add_argument("--certs", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--name-col", default="Name (as per NRIC/Passport)")
    parser.add_argument("--contact-col", default="Contact Number")
    parser.add_argument("--sheet", default="Consolidated")
    parser.add_argument("--cert-pattern", default="AMLS 2026 Cert - {name}.pdf")
    parser.add_argument("--decoys", type=int, default=9)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        if args.decoys < 0:
            raise BuildError("decoys must be non-negative")
        count, total = build(args)
        print(f"Built {count} certificates, {total} blobs.")
        return 0
    except BuildError as error:
        print(f"Build error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
