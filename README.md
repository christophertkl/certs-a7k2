# Certificate Self-Service Delivery

One shared link; each participant enters the mobile number they registered with and
gets their own certificate. Every certificate is an individually AES-256-GCM-encrypted
blob; the key is derived in the browser from the phone number (PBKDF2-SHA256, 600k
iterations → HKDF split into key + blob filename). The host stores only ciphertext —
no names, numbers, or readable files anywhere in the published site.

## Build (local, never in CI)

```bash
python3 build.py \
  --roster "../Registrations/SJS_Jul2026_AMLS Registration_CONSOLIDATED.xlsx" \
  --certs "../Certificates" \
  --out docs
```

Halts (no partial output) on: any roster↔PDF name mismatch, duplicate normalized
phone numbers, or an unparseable number. Re-running reuses the salt already in
`docs/config.json`, so existing distributed behavior is stable across rebuilds.

## Tests

```bash
python3 -m pytest test/ -q          # build-script gates (synthetic fixtures only)
node --test test/roundtrip.test.mjs # WebCrypto decrypt round trip vs build output
```

## Publish (GitHub Pages)

1. Create a repo under your GitHub account (public is fine — the tree is ciphertext;
   consider a non-guessable repo name since the URL is the only thing kept unlisted).
2. Push this repo; in Settings → Pages, deploy from branch, folder `/docs`.
3. Open the published URL and retrieve one certificate with a real number before
   sharing the link.
4. Share the URL with the cohort yourself.

## Take-down

Delete the repo (or just `docs/blobs/`) — there is no other copy in the wild; links
stop working immediately.

## Privacy properties & accepted limits

- Downloading the whole site reveals nothing: blobs are AES-GCM ciphertext, decoy
  blobs (default 9) hide the true participant count, filenames are KDF-derived.
- Wrong entries get one generic message — no membership disclosure.
- Anyone who KNOWS a participant's registered number can retrieve that one
  certificate (accepted trade-off, 2026-07-17).
- Offline brute force of the 8-digit space is slowed by the 600k-iteration KDF,
  not prevented — acceptable for this asset class.
