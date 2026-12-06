"""Build the public site into a folder: python scripts/build_site.py --out _site

The site is web/ plus what it borrows from the vault, so the demo always runs
the vault's own code:

- js/vault/: the vault's browser crypto (ies-crypto.js, scrypt-worker.js,
  ies-image.js), cloak (ies-cloak.js) and seals (guilloche.js), copied unchanged;
- assets/covers/: one generated landscape per palette to hide files in, and
  assets/sample.jpg, a picture to try the demo with;
- lab/: a Cipher Lab report run with a fixed key and fixed GCM nonces, so the
  published report is the same on every build, plus lab/summary.json for the
  scorecard on the front page and the two-key forgery images.

GitHub Pages runs this on main (.github/workflows/pages.yml).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from PIL import Image  # noqa: E402

from image_encryption_system.covers import PALETTES, generate_cover  # noqa: E402
from image_encryption_system.lab import aes as lab_aes  # noqa: E402
from image_encryption_system.lab import run_lab, sample  # noqa: E402
from image_encryption_system.lab.report import render_standalone_html  # noqa: E402

WEB = ROOT / "web"
STATIC_JS = ROOT / "src" / "image_encryption_system" / "static" / "js"
SHARED_JS = ("ies-crypto.js", "scrypt-worker.js", "ies-image.js", "ies-cloak.js", "guilloche.js")
COVER_SIZE = (960, 640)
LAB_SEED = b"image-encryption-system: the published Cipher Lab report"
LAB_SIZE = 256


def _save(image: Image.Image, path: Path, **options) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path, **options)


def _covers(out: Path) -> list[dict[str, object]]:
    covers = []
    for palette in PALETTES:
        rgb = generate_cover(*COVER_SIZE, seed=f"site cover {palette}".encode(), palette=palette)
        picture = Image.fromarray(rgb)
        _save(picture, out / "assets" / "covers" / f"{palette}.png", optimize=True)
        thumb = picture.resize((240, 160), Image.Resampling.LANCZOS)
        _save(thumb, out / "assets" / "covers" / f"{palette}-thumb.jpg", quality=85)
        covers.append({"palette": palette, "width": COVER_SIZE[0], "height": COVER_SIZE[1]})
    return covers


def _sample(out: Path) -> None:
    rgb = generate_cover(720, 480, seed=b"site sample photo", palette="alpine")
    _save(Image.fromarray(rgb), out / "assets" / "sample.jpg", quality=88)


class _FixedNonces:
    """GCM nonces from a counter, so the published report never changes."""

    def __init__(self) -> None:
        self.count = 0

    def __call__(self) -> bytes:
        self.count += 1
        return hashlib.sha256(LAB_SEED + self.count.to_bytes(8, "big")).digest()[:12]


def _lab(out: Path) -> dict[str, object]:
    original = lab_aes._new_nonce
    lab_aes._new_nonce = _FixedNonces()
    try:
        report = run_lab(
            sample("landscape", LAB_SIZE), key=hashlib.sha256(LAB_SEED).digest(), source="landscape"
        )
    finally:
        lab_aes._new_nonce = original
    lab = out / "lab"
    lab.mkdir(parents=True, exist_ok=True)
    (lab / "index.html").write_text(render_standalone_html(report), encoding="utf-8")
    data = report.to_dict()
    forged = {}
    for row in data["results"]:
        for name in ("salamander-1", "salamander-2"):
            uri = row["images"].get(name)
            if uri:
                header, payload = uri.split(",", 1)
                suffix = "jpg" if "jpeg" in header else "png"
                target = out / "assets" / "lab" / f"{name}.{suffix}"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(base64.b64decode(payload))
                forged[name] = f"assets/lab/{name}.{suffix}"
    summary = {
        "size": data["size"],
        "source": "landscape",
        "results": [
            {
                key: row[key]
                for key in ("name", "title", "family", "verdict", "verdict_slug", "headline")
            }
            | {"statistics": row["statistics"]}
            for row in data["results"]
        ],
        "forged": forged,
    }
    (lab / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def build(out: Path) -> dict[str, object]:
    """Assemble the site in ``out`` (replacing it) and return what was built."""
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(WEB, out)
    vendor = out / "js" / "vault"
    vendor.mkdir(parents=True, exist_ok=True)
    for name in SHARED_JS:
        shutil.copy2(STATIC_JS / name, vendor / name)
    covers = _covers(out)
    _sample(out)
    summary = _lab(out)
    manifest = {"covers": covers, "lab": summary["results"], "forged": summary["forged"]}
    (out / "assets" / "covers" / "index.json").write_text(json.dumps(covers), encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "_site", help="Output folder")
    args = parser.parse_args(argv)
    manifest = build(args.out)
    covers, ciphers = len(manifest["covers"]), len(manifest["lab"])
    print(f"Built {args.out}: {covers} covers, {ciphers} lab ciphers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
