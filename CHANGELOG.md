# Changelog

## [Unreleased]

### Offline, installable, and readable
- **The demo site works offline.** A service worker caches the page and the
  demo's files on the first visit; with the network off, the whole demo still
  runs. The build stamps it with a hash of every file, so each deploy replaces
  the cache. A manifest and generated icons make the site installable.
- **Every text colour meets WCAG AA (4.5:1)** in light and dark themes, in the
  site and the vault; `tests/test_contrast.py` checks each text colour on the
  backgrounds it is drawn on. The faint caption grey and the site's brass were
  darkened slightly, and two lab styles stopped using a button fill as text.
- **The published lab report is the same on every build**: no timestamp, no
  machine-dependent speeds, a link back to the demo, and sentence-case headers.

### A public demo site, the cloak in the browser, and a calmer vault
- **The public site is a working demo.** Encrypt a photo to a real version 4
  `.ies` file in the page, hide it in a PNG, and open either again; files made
  there open with `ies decrypt` / `ies uncloak`, and vault exports open there.
  "Break a cipher" recovers a photo from logistic-map XOR and the Arnold cat map
  with one chosen picture and shows AES-GCM holding; the key-commitment section
  shows the lab's two-key forgery; the scorecard comes from a seeded lab report.
  The page's CSP only allows its own origin. Built by `scripts/build_site.py`.
- **Pages publishes from `main` only.** It used to deploy `web/` on a push to
  any branch, so an unmerged branch could publish over the live site.
- **`ies-cloak.js`**: the cloak in the browser, bit-for-bit with `cloak.py`
  (same pixels for the same cover, payload and bits; tested both ways).
- **Guilloche seals.** The vault's security-printing redesign (an earlier
  uncommitted session's work, adopted here) now inks every image's seal with
  banknote line work drawn from its id, in the browser, with dark twins for
  every ink.
- **Calmer image tiles**: seal, name, lock and one decrypt action; sharing,
  links, exports and re-keying wait behind "Share, export and manage".
- **Fixes**: `uncloak` extracts in chunks in uint8 (it peaked at 704 MiB on a
  full-size file; now under 300 MiB, tested); the cloak page no longer reads a
  whole ciphertext to print its size; clearer local-entropy and 5%-test wording.
- `scripts/seed_demo.py` fills a scratch vault through the real routes.
- **Inside the file.** The site draws the visitor's own `.ies` file: its parts,
  its first and last bytes, and every metadata field with what it does; buttons
  flip a ciphertext bit (refused by the SHA-256 check) or rename the image in
  the metadata (refused by the key commitment).
- **What the cloak does not hide.** The cloaked picture, the change amplified
  120 times, and the blocks whose lowest detail bits flipped, with a plain
  statement that steganalysis can tell (`ies-cloak.js` gains `detailLowBits`).
- **Server-side decrypts open in the vault's viewer**, which says whether the
  image was decrypted in the browser or on the server (which saw it for that
  request and stored neither); only allow-listed image types are shown, and
  without JavaScript the form still opens a new tab.
- **The Cipher Lab and Cloak pages have their panels back**: `lab.css` used
  token names the redesign had renamed, so those variables were empty. A test
  now fails on any undefined token. The Cloak page shows the image's seal.
- **A readable audit log**: actions in words, image names instead of numbers;
  the CSV keeps the codes.

### Key-committing envelopes, cloaked exports, and the Cipher Lab
- **Envelope version 4: AES-GCM that commits to its key.** AES-GCM alone lets
  one ciphertext authenticate under two keys (the "invisible salamander"
  attack), so an owner could give two share recipients two keys that open one
  stored image as two different pictures. Version 4 derives the GCM key and a
  32-byte commitment over the nonce and the sealed context from the data key
  with HKDF-SHA256, and refuses every other key before AES-GCM runs. The
  server, the CLI and the browser write version 4; versions 1 and 3 still open
  and still restore. New browser uploads and re-keys must be version 4 (a page
  loaded before this release is told to reload), so re-keying upgrades an older
  image. `ies inspect` reports whether an envelope is key-committing.
  `tests/test_key_commitment.py` builds the two-key forgery for real: a version
  3 envelope opens for both recipients as two images, version 4 for one.
- **Cloaked exports.** A Cloak link on every owned image downloads it hidden in
  an ordinary PNG: a generated landscape or the owner's own picture, with the
  `.ies` bytes in the low 1-3 bits of its integer-wavelet detail coefficients
  (45.6 dB PSNR at 2 bits, full capacity). It needs only ciphertext, so
  end-to-end images work without a key. `ies cloak` / `ies uncloak`, and every
  CLI command that reads an `.ies` also reads a cloaked PNG. Recompression or
  editing is reported as a clean error, never a wrong file. Throttled per
  account.
- **Cipher Lab** (`/lab`, `ies lab`). Eleven lossless image ciphers (Arnold cat
  map, logistic-map XOR, hyperchaotic Chen, integer-wavelet scrambling,
  Walsh-Hadamard mask, Fourier double random phase encoding, a keyed integer
  neural network, AES-ECB, AES-CTR with a reused IV, and the vault's AES-GCM as
  versions 3 and 4) scored with entropy, local entropy, chi-square, correlation,
  NPCR/UACI and key sensitivity, and attacked with a chosen-plaintext structure
  attack, an impulse attack on linear ciphers, a codebook (pattern) test,
  determinism, a one-bit tamper, and the two-key forgery. Verdicts come from the
  attacks. Uploads are processed in memory and never stored; runs are throttled.
- **Statistics checked, not copied.** NPCR/UACI critical values reproduce Wu,
  Noonan & Agaian's published table; chi-square 293.2478 is checked against the
  incomplete gamma function. The local-entropy interval commonly quoted for 30
  blocks equals mean +/- z*sd/30 and passes truly random data only ~28% of the
  time; the lab uses mean +/- z*sd/sqrt(blocks) with constants from two million
  simulated blocks (95% pass rate).
- numpy is now a dependency. The style test checks every stylesheet and no
  template may carry an inline `style` attribute.

### Re-keying, batch uploads, and dark mode
- **Revocation that holds against a recipient who kept the key.** Revoking a
  share only deletes its wrap; the data key still opened the stored ciphertext.
  **Re-key** (end-to-end images) re-encrypts the image in the browser under a
  fresh key, re-wraps it for the recipients the owner keeps, invalidates every
  other share and every link, and proves the new envelope opens before sending
  it. `POST /images/<id>/rekey` requires the same sealed context and a new
  digest, nonce, and wrap, accepts kept shares only for current unexpired
  recipients, and swaps the ciphertext and database rows all-or-nothing: the old
  file is kept until the commit and restored if anything fails, the live file
  is replaced atomically, and staging is unique per call, so two overlapping
  re-keys of one image cannot pair one envelope with the other's ciphertext.
- `GET /images/<id>/envelope`: sharing, linking, and rotating no longer download
  the whole ciphertext just to read the wrap.
- **Batch and drag-and-drop uploads** in end-to-end mode: several images at once,
  each stripped and sealed in the browser, with one summary instead of a flash
  per file. Server mode still takes one file per request.
- **Dark mode** following the system setting. Every colour in the stylesheet is
  now a token, so the dark palette is one block.
- Checkboxes and radios no longer inherit the 44px text-field box, which made
  the Favorites filter a large empty square.

### Fixed (inline review of the end-to-end code)
Each has a regression test that failed before the fix
(`tests/test_hostile_requests.py`, `test_rekey.py`, `test_backup.py`,
`test_private_key_wrap.py`, and two browser tests).
- **False success after the session ended (medium).** End-to-end `fetch()` calls
  followed the sign-in redirect, got HTML with status 200, and treated it as
  success: a batch upload after the idle timeout reported "Encrypted 3 of 3" and
  stored nothing. `login_required` now answers JSON-accepting requests with a
  `401`, and the page refuses any redirected or non-JSON answer.
- **HTTP 500 on deeply nested JSON (low).** `"[" * 50000` exhausted Python's
  recursive JSON decoder on `/api/token` (no account needed), sealed uploads,
  re-keys' kept shares, the sealed share/link/rewrap routes, backup restores,
  and `.ies` headers in the CLI. All now get a clean error.
- **HTTP 500 on a JSON body that is not an object (low).** `/api/token` (no
  account needed), `/api/images/<id>/share` and `/api/images/<id>/link` called
  `.get()` on whatever arrived, so `[1]` crashed them.
- **A truncated link key spent a capped download (low).** The link page fetched
  the ciphertext (using up a download) before discovering the key could not
  work; it now checks the key's shape first.
- **Restore accepted ciphertext that did not match its digest (low)**, storing
  an image that could never be opened. The whole backup is now refused.
- **A re-key of an image deleted meanwhile gave HTTP 500 (low)**; it is now a
  clean 404 and leaves nothing behind.
- **Concurrent sign-ins could clobber each other's key upgrade (low).** Both
  used the same temporary file name, so one could delete the other's
  half-written key; temporary names are now unique per write.

### End-to-end mode (phase 3)
The threat model listed "the server sees plaintext" as its main non-goal and
promised a client-side mode. It now exists, and it is the default.
- **Images are encrypted, decrypted, shared, linked, and re-wrapped in the
  browser.** `static/js/ies-crypto.js` mirrors `crypto.py` byte for byte
  (WebCrypto AES-256-GCM and RSA-OAEP; Scrypt in pure JavaScript on a Web
  Worker, ~270 ms at `2^16`). Envelopes are ordinary version 3 envelopes with
  `source: "browser"`, so they move freely between the browser, the server, the
  CLI, and backups.
- **Metadata is stripped in the browser** (`ies-image.js`): container-level
  allow-lists for PNG, JPEG, WebP, and GIF drop EXIF/GPS, XMP, IPTC, MPF, text
  and C2PA chunks, JFIF thumbnails, comments, and data appended after the image,
  keeping every pixel. Rotated JPEGs are drawn upright first.
- **New routes** receive only ciphertext and wraps: `POST /images/sealed`,
  `GET /images/<id>/sealed`, `POST /account/private-key`,
  `GET /users/<name>/public-key`, `POST /images/<id>/shares/sealed`,
  `POST /images/<id>/links/sealed`, `POST /images/<id>/rewrap`. Uploads are
  checked for everything checkable without the key: closed envelope, complete
  context sealed to the uploader, displayable allow-listed type, pixel ceiling,
  wrap structure at no less than today's Scrypt cost, and digest.
- **Server-side unwrap is refused for end-to-end images**, even with the right
  secret, on every HTML and API route that would otherwise ask for one.
- **End-to-end links** put their key in the URL fragment; the server stores a
  token hash and counts downloads but cannot open what it serves.
- **Key fingerprints** on the share result and the Account page, for comparing
  keys out of band.
- Without JavaScript the end-to-end option stays disabled, and the server
  refuses a plain upload that claims to come from end-to-end mode, so plaintext
  is never stored when the user asked for it to stay local.
- `fetch()` calls carry the CSRF token in an `X-CSRF-Token` header.

### Security
- **Account private keys were the cheapest secret on disk to brute-force.**
  `BestAvailableEncryption` writes PKCS#8 PBES2 with PBKDF2-HMAC-SHA256 at
  OpenSSL's default 2,048 iterations, about a thousand times cheaper per guess
  than the Scrypt the vault uses everywhere else, and the files were written
  `0644`. Keys are now sealed with Scrypt (`2^16`) and AES-256-GCM, bound to their
  account in the AAD, closed against unknown fields, and written atomically with
  mode `0600`. Legacy PEM keys still open and are resealed at the next sign-in
  (web or API). `ies keygen` writes the new format; `--pem` keeps OpenSSL's.
- **The store could overwrite ciphertext on an asset-id collision.**
  `save_asset` wrote the vault file before inserting the row, so an id that
  collided with an existing image replaced that image's ciphertext before the
  UNIQUE constraint failed. Backup restore checked for a collision first, which
  left only a check-then-write race; end-to-end uploads, where the uploader
  also chooses the id, would have been a second such path. The file is now
  created exclusively, and removed again if the insert fails.

### Tests
- `tests/js/` (`node --test`): RFC 7914 Scrypt vectors, strict base64,
  canonical JSON, envelope round trips and tamper checks.
- `tests/test_browser_crypto.py` runs the browser modules under Node against
  `crypto.py`, `hashlib.scrypt`, the CLI, and Pillow (skipped without Node 20+).
- `tests/test_zero_knowledge.py`: every new route, every refusal, and the
  asset-id overwrite.
- `tests/test_private_key_wrap.py`: the key format, migration at sign-in,
  password change, owner binding, file mode, and the CLI.
- `tests/e2e/test_zero_knowledge_flow.py` drives the whole flow in Chromium and
  records every request, proving no plaintext, passphrase, account password, or
  link key reaches the server. Playwright fixtures moved to `tests/e2e/conftest.py`.
- CI installs Node 22 for the JavaScript and cross-language tests.


### Fixed
- **Every storage operation leaked its SQLite connection.** `VaultStore` used
  `with self._connect() as db:`, and a sqlite3 connection's context manager only
  commits or rolls back — it never closes. Each call held a file descriptor (and
  could delay releasing SQLite locks) until garbage collection; the test suite
  raised thousands of `ResourceWarning: unclosed database`. `_connect()` is now
  a context manager that commits on success, rolls back on error, and always
  closes, and `_transaction()` closes in `finally`. A test tracks every
  connection the store opens across all of its operations and asserts each one
  is closed. Measured on two test modules: 680 warnings before, 0 after.

### Hardening carried over from the parallel v3.0 line (#6, #10)
- **Registration was unthrottled**, and each one generates an RSA-3072 key
  pair, so anyone could burn server CPU without an account. Registration is now
  limited per address; decrypt attempts per account (keyed on the account, not
  the asset, so one user cannot throttle another's shared image); and
  capability-link requests per address. Counters reuse the `login_guard` table,
  so they survive restarts.
- **Scrypt cost raised from `2^14` to `2^16`** for new passphrase wrappings
  (~300 ms, 64 MiB). The validator compared against the *current* default, which
  made the default un-raisable — raising it would have rejected every existing
  file — so the accepted floor is now a separate `MIN_SCRYPT_N`. A wrap that omits
  `n` falls back to `LEGACY_SCRYPT_N` rather than the new default, which would
  derive the wrong key. `2^17` was measured and rejected: ~600 ms and 128 MiB on
  every passphrase decrypt.
- The passphrase wrap derived its key through import-time default arguments
  while writing the cost into the metadata separately; both now come from one
  value resolved at call time.
- **Password policy** (length, at least five distinct characters, not the
  username, not a top-of-list choice) enforced in storage, so registration,
  rotation, and the CLI all clear it — enforcing it only in a view would leave
  rotation as a bypass. A register-page meter mirrors the same rules.
- **API tokens carry and require `aud`.** The README promised audience
  validation; tokens had no `aud` and none was checked.
- Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy,
  and HSTS on HTTPS requests.
- `GET /healthz`, a multi-stage non-root Dockerfile with a `HEALTHCHECK`, and a
  `compose.yaml` with a memory limit sized against Scrypt.

### Test fixes
- `test_cli_round_trips_arbitrary_bytes` was flaky: a passphrase starting with
  `-` cannot follow `-p` as its own argument, so argparse exited. Hypothesis
  found `"-:"`; the test now uses `--passphrase=VALUE` and pins that example.
- Two legacy-fixture tests compared decrypted bytes with a freshly encoded
  `sample_png()`, and PNG encoding differs across Pillow releases (12.3 changes
  the bytes), so they failed with no code change. They now compare against the
  recorded plaintext `tests/fixtures/legacy-v1-web.png`, recovered by
  authenticated decryption and checked to decode to the expected image.
- The suite runs at the cheapest accepted Scrypt cost via an autouse fixture;
  tests marked `production_kdf` pin the real default. The cost changes no code
  path, only work, and the property tests wrap hundreds of keys.

### Tests and CI (phase 2)
- Hypothesis property tests (`tests/test_properties.py`):
  - flipping any byte of a CLI or web `.ies` file fails to decrypt;
  - the CLI and the web app round-trip arbitrary inputs, and a web download
    opens in the CLI;
  - out-of-bounds Scrypt parameters are rejected in under a second;
  - the KDF validator accepts exactly the documented region.
- Playwright end-to-end test (`tests/e2e/`): register two users, upload, view,
  share, revoke, and check the recipient is locked out, with CSRF and CSP
  enforced and no console errors.
- CI: 85% coverage gate (up from 80%), `HYPOTHESIS_PROFILE=ci` (200 examples
  per property), and a separate `e2e` job with Playwright Chromium.

### Security (found by the phase 2 property tests)
- **Unauthenticated header bytes in `.ies` files (low).** Flipping a byte
  inside `ciphertext_sha256` or `original_filename`, renaming a Scrypt key
  so a default applied, or altering a base64 string's padding bits still
  decrypted. The integrity check was never verified. Version 3 envelopes are
  now closed:
  - exact key sets for the envelope and each wrap type;
  - canonical base64 only;
  - integer-only KDF parameters;
  - `ciphertext_sha256` verified on decrypt.

  The CLI no longer writes the redundant top-level `original_filename`; the
  name is already sealed in `context.filename`. Version 1 files are unaffected.

### Security (phase 1 adversarial review)
Each item has a regression test in `tests/test_security_review.py` that failed
before the fix.

- **Stored XSS through backup restore (high).** Restore accepted any
  `mime_type`, and decrypt served plaintext inline with that type, so a
  crafted backup could plant HTML that ran on this origin when a share
  recipient opened it. Restore now accepts only allow-listed image types. The
  served `Content-Type` comes from the allow-list, the bytes must parse as that
  format, and responses are sandboxed with a CSP.
- **Published default secrets were live (high).** With `SECRET_KEY`/`JWT_SECRET`
  unset, the app signed sessions and JWTs with the default string in
  `config.py`, so anyone could forge an API token. Unset or placeholder secrets
  are now replaced with a generated key persisted under the instance
  directory, and the JWT key is derived separately.
- **AAD did not bind file identity, algorithm, format, or dimensions
  (medium).** Ciphertext and metadata could be swapped between records, and a
  row's type or size edited, without detection. New **envelope version 3**
  seals owner, asset id, algorithm, wrap type, MIME type, format, and
  dimensions, and the web app checks the row against that sealed context
  before unwrapping. Version 1 files still decrypt (fixtures in
  `tests/fixtures/`).
- **Capability-link download cap raced (medium).** Check-then-increment let
  concurrent requests exceed `max_downloads`. The download is now reserved
  with one atomic `UPDATE` before decryption, and handed back if decryption
  fails.
- **Location metadata survived stripping (medium).** GPS in XMP (JPEG, PNG),
  PNG text chunks, and JPEG/GIF comments all passed through. Stripping now
  covers every metadata container, re-encodes TIFF and GIF always, keeps
  animation frames, and applies EXIF orientation.
- **Backup restore amplification (medium).** One blob could be referenced many
  times, turning a 64 MiB zip into unbounded disk writes. Each blob may now be
  referenced once, a restore is capped at 1000 assets, and every entry is
  validated before anything is written.
- **The documented HMAC audit chain did not exist (medium).** The README and
  security model promised it, but the code wrote plain rows. Events are now
  HMAC-chained per account, verified on `/audit` and `/api/audit`, and legacy
  rows are sealed once on upgrade.
- **Logout did not end the session (low).** Sessions lived only in the signed
  cookie, so a copied cookie kept working after logout. Sessions are now bound
  to a server-side row that logout and password changes delete, with a 7-day
  absolute lifetime.
- **Hostile image headers caused HTTP 500 (low).** Pillow's
  `DecompressionBombError` and truncated-file errors escaped the upload
  handler. They are now clean rejections, and only allow-listed decoders run.
- **Login timing revealed whether a username exists (low).** Unknown users now
  get a dummy hash check.
- **Malformed envelope fields crashed the CLI (low).** A non-string nonce or a
  non-dict wrap raised `AttributeError`. `validate_envelope()` now checks every
  field (strict base64, bounded sizes) first.
- **JWTs without a `ver` claim were accepted (low, hardening).** `ver`
  defaulted to 1. `exp`, `iat`, `iss`, `sub`, and an integer `ver` are now
  required.

### Changed
- Every HTML page sends a strict CSP (no inline script), `X-Frame-Options:
  DENY`, and `Referrer-Policy: no-referrer`. Session cookies are `SameSite=Lax`,
  plus `Secure` with `IES_SECURE_COOKIES=1`. The dashboard script moved to
  `static/js/`.
- Restoring the same backup twice no longer duplicates images. Version 3
  images can only be restored into the account that exported them.
- `ies inspect` prints the sealed context.
- `JWT_SECRET` now defaults to a key derived from `SECRET_KEY` rather than the
  same value, so JWTs issued before upgrading (2-hour lifetime) stop working
  once.
- Existing browser sessions sign in again once after upgrading (they have no
  server-side session row).
- `docs/SECURITY_MODEL.md` was rewritten to match the code claim for claim.

### Fixed
- **`ies decrypt` could not open a `.ies` file downloaded from the web vault.**
  The CLI only rebuilt the AAD for files it had written itself and used empty
  AAD for everything else, so every web download and capability-link blob failed
  authentication. AAD reconstruction now lives in `crypto.aad_from_metadata()`
  and is shared by the CLI and the web app.
- Passing a non-RSA PEM to `ies encrypt --public-key` (or storing one as a
  user key) crashed with `AttributeError`; it is now a clean `CryptoError`.
- Removed `static/js/auth.js` and `static/js/dashboard.js`, orphaned by the
  merge: no template loaded them and they targeted elements that do not exist.
- README listed features from the discarded v1.0 lineage (tags, time-locks, an
  HMAC audit chain, JWT audience checks) that this codebase does not have; the
  feature list now matches the code. `SECURITY.md` claimed new assets use a
  "version 2" envelope; they use version 1.
- **Repaired a broken merge that left the package non-functional.** Commit
  `4149200` spliced two independently-developed lineages (both branched from the
  initial commit) whose modules were incompatible. The textual merge succeeded
  while the result did not: 30 undefined names across `crypto.py`, `storage.py`,
  and `web.py`, so `encrypt_image_bytes()` and `decrypt_image_bytes()` both
  raised `NameError` on every call and the whole test suite failed to collect.
  Restored the coherent module set and re-applied the hardening on top.
- `pyproject.toml` declared `[project.scripts]` twice, which made the project
  metadata unparseable and broke `pip install -e .` and `pytest` alike.
- Removed `uploads.py`, an unreferenced 56-statement module left behind by the
  same merge.

### Security
- **Bounded attacker-controlled Scrypt parameters.** `_unwrap_key_with_passphrase()`
  read `n`, `r`, and `p` straight from key-wrap metadata and passed them to the
  KDF unchecked. Because that metadata ships inside every `.ies` file and backup,
  a crafted blob naming `n = 2**30` forced roughly a terabyte of allocation on
  `ies decrypt`/`inspect`/`verify` and `POST /restore`. Parameters are now
  validated against explicit CPU and memory ceilings, and may not be weakened
  below the vault's own baseline. Salt, nonce, and wrapped-key lengths are
  checked before use.
- **Added decompression-bomb protection to uploads.** `MAX_CONTENT_LENGTH` only
  bounds the compressed bytes, and EXIF stripping calls `Image.load()`, which
  fully decodes. Uploads are now identified and bounded from their header
  *before* any decode, capped by a configurable `MAX_IMAGE_PIXELS` (64 MP).
- **Cross-checked the decoded image format** against `ALLOWED_IMAGE_FORMATS`
  rather than trusting the filename extension, so a renamed file cannot reach an
  unexpected Pillow decoder.

### Added
- `tests/test_crypto_hardening.py` (15 tests) covering oversized, downgraded,
  non-power-of-two, and out-of-range KDF parameters plus truncated wrap fields.
- `tests/test_upload_hardening.py` (7 tests) covering the pixel ceiling, the
  format allow-list, and the check-before-decode ordering.
- `SECURITY.md`, and a security model section documenting both trust boundaries.

### Changed
- mypy now runs in CI and is clean; fixing it surfaced the RSA key-type bug
  above. `hypothesis` and `mypy` join the `dev` extra.
- The `pip-audit` CI job could never pass: with `--strict` it tried to audit
  this package itself, which is not on PyPI. It now audits `requirements.txt`.
- Added a Claude Code SessionStart hook (`.claude/settings.json`,
  `scripts/session-start.sh`) that builds a project venv with Pillow and the
  dev tools in cloud sessions, and a `CLAUDE.md` describing the layout,
  commands, and envelope format.
- CI now runs a 3.10-3.13 matrix, `ruff check`, `ruff format --check`, coverage
  gated at 80%, and a `pip-audit` dependency scan.

## 2.3.0 - 2026-08-18

### Added

- Capability link shares: `POST /images/<id>/link` and `POST /api/images/<id>/link`
  wrap the AES data key with a random token. Anyone with `/l/<token>` can decrypt
  without an account. Optional `expires_hours` and `max_downloads`. The token is
  stored only as SHA-256; revoke with `POST /link/<id>/revoke`.
- Rename, notes, and favorites on vault items (`POST /images/<id>/meta`).
  Dashboard search matches notes; `?favorites=1` filters starred images.
- Ciphertext SHA-256 recorded at save time and checked before decrypt. Tampered
  blobs fail closed. CLI `ies hash` prints the digest.
- Session idle timeout (`IES_SESSION_IDLE_SECONDS`, default 30 minutes).
- Audit CSV export at `GET /audit.csv`. RSA public key download at
  `GET /account/public-key`.
- CLI `ies rewrap` rotates the passphrase wrap on a portable `.ies` file without
  rewriting ciphertext.
- Expired user shares and capability links are swept on dashboard load.

### Changed

- Package version is 2.3.0.

## 2.2.0 - 2026-08-18

### Added

- Session and JWT versioning via `users.token_version` (default 1). A password
  change increments the version. The session cookie stores the version and JWT
  tokens carry a `ver` claim; mismatches are treated as signed-out / invalid.
- Optional share expiry: `POST /images/<id>/share` and the JSON share API accept
  `expires_hours` or `expires_days`. Expired shares cannot be decrypted by the
  recipient (same as revoked). The dashboard shows the expiry.
- `POST /account/delete` with password confirmation and CSRF. Deletes vault
  blobs, shares, RSA keys, audit rows, and the user.
- EXIF is stripped on upload: images with EXIF are re-saved with Pillow without
  EXIF before encryption so camera/GPS tags never enter ciphertext.
- CLI: `ies inspect file.ies` prints algorithm and version (no secrets).
  `ies verify file.ies --passphrase` unwraps the data key only and exits 0/1.

### Changed

- Package version is 2.2.0.

## 2.1.0 - 2026-08-18

### Added

- Revoke a share with `POST /share/<id>/revoke`. The shares row is deleted so
  the recipient can no longer unwrap the data key. The dashboard shows a Revoke
  button per recipient.
- Change the account password at `GET/POST /account/password`. The new hash is
  stored and the RSA private key PEM is re-encrypted with
  `BestAvailableEncryption` using the new password.
- CSRF tokens on every HTML POST form (session `csrf_token`). POSTs without a
  valid token return 400. JSON `/api/*` routes stay token-based.
- Persistent login guard in the `login_guard` SQLite table. Rate limit
  (5 / 10 minutes) and lockout (8 failures) survive process restart.
- Rotate the passphrase wrap on an AES-GCM asset: unwrap the data key with the
  old passphrase, re-wrap it, and update metadata. Ciphertext is unchanged.

### Changed

- Package version is 2.1.0.

## 2.0.0 - 2026-08-18

### Added

- Share an encrypted image with another username by unwrapping the AES data key
  and re-wrapping it with the recipient's RSA-OAEP public key. Recipients decrypt
  with their own account password. The original ciphertext is never rewritten.
- `shares` table stores per-recipient key wraps (`asset_id`, `recipient_user_id`,
  `key_wrap` JSON, `created_at`).
- Audit log (`audit_events`) for login, upload, decrypt, share, delete, and
  backup, with an owner-only `/audit` page and `GET /api/audit`.
- `ies` CLI: `encrypt`, `decrypt`, and `keygen` using the same AES-256-GCM and
  RSA-OAEP primitives, without starting Flask.
- Encrypted backup and restore: `GET /backup` exports ciphertext plus metadata
  JSON (no private keys); `POST /restore` imports that zip.
- Download a single file's ciphertext as a portable `.ies` vault blob.
- Dashboard search/filter by filename and algorithm, a Shared with me inbox, and
  a share modal.
- Login rate limit (5 attempts / 10 minutes per IP+username) and lockout after
  8 failed passwords.
- GitHub Actions CI on Python 3.11 and 3.12.

### Changed

- Default maximum upload size is 8 MB (`IES_MAX_UPLOAD_BYTES`).
- Package version is 2.0.0.
- Decryption selects the unwrap path from key-wrap metadata so a shared RSA wrap
  works even when the original asset used a passphrase wrap.
