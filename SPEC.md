# SPEC — Certificate Self-Service Delivery (static, client-side crypto)

## Objective

A single static page (GitHub Pages-ready) where a course participant enters their
mobile number and receives their own certificate PDF — decrypted in the browser.
Each certificate is an individually-encrypted blob; the host stores only ciphertext.
Plus the local build script that produces the site from a roster + folder of PDFs,
and a test harness that proves the whole round trip on SYNTHETIC fixtures.

Requirements doc (context, not needed to build): R1–R13 in
`~/docs/brainstorms/2026-07-17-cert-self-service-delivery-requirements.md`.

## HARD CONSTRAINTS (read first)

- **Work ONLY inside this repo.** Never read, glob, or reference files outside it —
  especially `../Registrations/` and `../Certificates/` (real personal data; it must
  never enter your context or any output). All development/testing uses synthetic
  fixtures you generate yourself.
- **Zero PII anywhere in this repo's output**: no names, phone numbers, emails, or
  participant count assumptions in code, comments, fixtures, or filenames. Synthetic
  fixture names must be obviously fake (e.g., "Alice Example One").
- No frameworks, no CDN, no external requests of any kind from the page except
  fetching its own `config.json` and `blobs/*.bin`. Vanilla HTML/CSS/JS only.
- Python: stdlib + `openpyxl` only (no `cryptography` package — use `hashlib`/`hmac`
  stdlib primitives; AES-GCM per the pure-python note below). Node for tests: ≥ v20
  built-ins only (`node:test`, `node:crypto` WebCrypto).

## Repo layout (create exactly this)

```
build.py              # local build script (run by the operator, never in CI/Pages)
app.js                # ALL page crypto/lookup logic (shared by index.html and node tests)
index.html            # the page; loads app.js; no inline crypto logic
styles.css            # page styles
site-template note:   # index.html/app.js/styles.css ARE the site; build.py adds config.json + blobs/
test/
  fixtures.py         # generates synthetic roster .xlsx + dummy PDF bytes into test/tmp/
  test_build.py       # python: build-script unit + integration tests (run via pytest)
  roundtrip.test.mjs  # node: decrypt round trip against a build.py output on fixtures
.gitignore            # test/tmp/, __pycache__, .DS_Store
```

## Crypto contract (identical in build.py and app.js — this is the core)

- `normalize(phone)`: strip all non-digits; if more than 8 digits keep the LAST 8;
  reject (<8 digits) with a clear error. Result is an 8-digit string.
- Site salt: 16 random bytes, hex-encoded, generated once by build.py (persisted in
  the output `config.json`; reused if config.json already exists in --out).
- Master derivation: `master = PBKDF2-HMAC-SHA256(password=normalized_phone_utf8,
  salt=salt_bytes, iterations=600000, dkLen=32)`.
- Split via HKDF-SHA256 (RFC 5869), salt = empty, IKM = master:
  - `aes_key = HKDF-Expand(info="cert-key", 32 bytes)` → AES-256-GCM key
  - `blob_id = HKDF-Expand(info="cert-id", 16 bytes)` → lowercase hex → filename
    `blobs/<hex>.bin`
- Blob format: `IV (12 random bytes) || AES-256-GCM ciphertext+tag` of the PDF bytes.
- `config.json`: `{ "salt": "<hex>", "iterations": 600000 }` — nothing else.
- Rationale you must preserve: blob_id must cost the same slow KDF as the key
  (membership testing = brute-force cost); one slow PBKDF2 then cheap HKDF split.

Pure-python AES-GCM: implement encrypt-only AES-256-GCM in build.py using stdlib
(AES via a small self-contained implementation is acceptable) OR, simpler and
preferred: shell out to `openssl enc` is NOT acceptable (GCM unsupported in enc);
so vendor a minimal, well-commented pure-python AES-GCM (encrypt path only) inside
`build.py` or a `aesgcm.py` module. Correctness is proven by the node round-trip
test decrypting with WebCrypto — that cross-check is the point.

## build.py behavior

```
python3 build.py --roster <xlsx> --certs <dir> --out <dir> \
    [--name-col "Name (as per NRIC/Passport)"] [--contact-col "Contact Number"] \
    [--sheet Consolidated] [--cert-pattern "AMLS 2026 Cert - {name}.pdf"] [--decoys 9]
```

1. Load roster sheet; read name + contact columns; skip empty rows.
2. Normalize every phone; **HALT with a named error** (nonzero exit) on: any phone
   failing to normalize, or two rows normalizing to the same 8 digits.
3. Pair every roster row to exactly one PDF in --certs via the cert-pattern with
   case/whitespace-insensitive name match; **HALT listing every unmatched roster row
   and every unmatched PDF** if the pairing is not a perfect 1:1 (this is the build
   gate — never emit a partial site).
4. Encrypt each PDF per the contract; write `blobs/<id>.bin` into --out.
5. Write `--decoys` additional blobs (default 9): random bytes, random hex names,
   sizes drawn from the real blobs' size range (hides the true count).
6. Copy `index.html`, `app.js`, `styles.css` into --out; write `config.json`.
7. Print a summary: N certs, N+decoys blobs, out dir. NEVER print names or numbers;
   summary refers to rows by row index only.

## Page behavior (index.html + app.js)

- Clean, phone-first layout (participants will open this on their phones). Title:
  "Certificate Collection". Neutral course-agnostic wording; one short instruction:
  "Enter the mobile number you registered with."
- Single tel input + button. On submit: normalize → show a brief "Unlocking…" state
  (KDF takes ~0.5s) → derive id+key → fetch `blobs/<id>.bin` → decrypt → offer the
  PDF (open in new tab via blob URL AND a download link named `certificate.pdf`).
- Any failure (fetch 404, decrypt failure, malformed input) → the SAME generic
  message: "No certificate found for that number. Check the number you registered
  with, or contact the course coordinator." Reveal nothing else. No console logging
  of secrets or derived values.
- Must work when served over plain HTTP on localhost and over HTTPS on Pages
  (WebCrypto requires a secure context — localhost counts; note this in a comment).
- Light + dark readable (simple `prefers-color-scheme` support). No horizontal
  overflow at 390px. ≥16px body text.

## Tests (all must pass; these are the acceptance)

- `python3 -m pytest test/ -q` green. Cover at least:
  - normalize: spaces/`+65`/13-digit input → same 8 digits; <8 digits rejected (AE1)
  - duplicate normalized phones → build halts
  - unmatched roster row or extra/missing PDF → build halts, names the row index /
    filename (AE4)
  - happy path on synthetic fixtures: correct blob count incl. decoys; config.json
    shape; no fixture name or phone appears anywhere in the --out tree (grep bytes)
    — that last assertion is the AE2 no-PII gate, make it explicit
- `node --test test/roundtrip.test.mjs` green. Using a real build.py output on
  synthetic fixtures:
  - correct phone (in a messy format) decrypts to the exact original PDF bytes (AE1)
  - participant A's phone cannot locate or decrypt participant B's blob (AE3)
  - unregistered phone derives an id that matches no blob file (AE2/R4)
  - imports the SAME `app.js` the page uses (no reimplementation of the contract)
- Acceptance summary:
  - Validator:    `python3 -m pytest test/ -q` exit 0 AND `node --test test/roundtrip.test.mjs` exit 0
  - Invariant:    blobs emitted == roster rows + decoys; 1:1 pairing enforced by halt
  - Preservation: decrypted bytes byte-identical to source PDF fixture
  - No-PII:       byte-grep of the --out tree contains no fixture name/phone
  - Don't touch:  nothing outside this repo; no network; no new dependencies
