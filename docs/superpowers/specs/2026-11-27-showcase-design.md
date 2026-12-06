# Showcase round: a public demo site, a browser cloak, and a calmer vault

Date: 2026-11-27. Builds on `feat/cipher-lab-cloak-v4` (PR #15: v4 envelopes,
cloaked exports, Cipher Lab).

## Intent

"Improve on this massively, and make the frontend fantastic." The owner left
the direction to the builder. The calls below are the builder's.

The repository is public and its homepage is the GitHub Pages site, so most
people meet the project there and in the README, never in the Flask vault,
which only runs on someone's own machine. This round therefore puts most of
its weight on the public site, and makes it do real work rather than describe
it. The vault gets the same visual language and a calmer layout.

## Goals

1. **A live demo on the public site, with nothing uploaded.** Drop a photo,
   encrypt it to a real version 4 `.ies` file in the page, hide that file in a
   PNG, and open either one again. Files made on the site open with
   `ies decrypt` / `ies uncloak`, and vault exports open on the site.
2. **The cloak in the browser**, byte-compatible with `cloak.py`, tested
   against it in both directions under Node.
3. **"Break it yourself."** On the visitor's own photo: a chaos (logistic-map
   XOR) cipher and an Arnold cat-map scramble each fall to one chosen image;
   the same attack on AES-GCM recovers noise. Plus the two-key forgery story
   for key commitment, and the full seeded Cipher Lab report.
4. **A distinctive look shared by site and vault**: security printing. The
   signature element is a guilloche rosette (banknote line work) drawn from
   each image's id, replacing the flat grid seal.
5. **A calmer vault**: each image is a tile (seal, name, lock, one primary
   action); everything else moves into a per-image detail panel.

## Non-goals and anti-goals

- No new cryptography and no byte-format change: the site uses
  `ies-crypto.js` unchanged and the cloak format stays version 1.
- No server for the site and no analytics, fonts or scripts from third
  parties. A demo that uploads anything would contradict the project.
- The site must never publish from a feature branch (it did: `pages.yml`
  deployed `web/` on a push to any branch). It now deploys from `main` only.
- The demo ciphers are teaching code, labelled as such, never offered as
  protection.

## Constraints

- The vault's CSP (no inline script or style) and the colour-token rule
  (`tests/test_styles.py`) still hold; new colours get dark twins.
- The site runs from static files on GitHub Pages and works offline after
  load. It respects `prefers-reduced-motion` and `prefers-color-scheme`.
- Browser decoding must not alter pixels: images are decoded with
  `colorSpaceConversion: "none"` and `premultiplyAlpha: "none"`, and PNGs are
  written from opaque canvases, so the cloak survives the canvas round trip.

## Approaches considered

- **Showcase on the public site (chosen).** Highest reach; reuses the browser
  crypto the vault already ships; forces the browser cloak port, which also
  proves the format is fully specified.
- **Polish only the vault's screens.** Seen by almost nobody, since the vault
  is not hosted.
- **Host the Flask vault publicly as a demo.** Needs a server, accounts and
  abuse handling, and a public instance of an image vault invites real
  uploads. Rejected.

For the vault frontend, the uncommitted "security printing" redesign left in
the main checkout was adopted rather than restarted: it already passes the
suite and sets the right direction; this round finishes it.

## Design

- `scripts/build_site.py` assembles `_site/` from `web/`, the vault's
  `ies-crypto.js`, `scrypt-worker.js` and `ies-cloak.js`, generated cover
  PNGs (one per palette), and a seeded `ies lab run --html` report, so the
  site always ships the same crypto code the vault does.
- `static/js/ies-cloak.js`: pure functions over RGB pixel arrays
  (`cloakPixels`, `uncloakPixels`, `capacity`) plus ChaCha20 for whitening;
  canvas decoding and PNG encoding live in the page code.
- `web/js/weak-ciphers.js`: logistic-map XOR, Arnold cat map, and their
  chosen-plaintext attacks, small and readable.
- Guilloche seals are drawn server-side (Python, deterministic from the
  asset id) for the vault, and client-side for the site's hero.

## Left to the builder

Copy, layout details, the exact rosette parameters, and which lab images
illustrate the key-commitment section.
