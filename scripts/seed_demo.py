"""Fill a scratch vault with demo users, images, shares and links.

Run it against an empty instance directory, then start the app on the same
directory to see a populated vault:

    IES_INSTANCE_DIR=/tmp/ies-demo python scripts/seed_demo.py
    IES_INSTANCE_DIR=/tmp/ies-demo python run.py

It signs in as ``ada`` (password below) and uploads generated landscapes
through the real routes: server-mode images under a passphrase and under her
account key, two end-to-end images sealed the way the browser seals them, a
share with ``grace``, and a capability link. Never point it at a real vault.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from hashlib import sha256
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from PIL import Image  # noqa: E402

from image_encryption_system.covers import generate_cover  # noqa: E402
from image_encryption_system.crypto import (  # noqa: E402
    AES_GCM_PASSPHRASE,
    RSA_HYBRID,
    encrypt_image_bytes,
)
from image_encryption_system.web import create_app  # noqa: E402

PASSWORD = "demo vault password"
IMAGE_PASSPHRASE = "demo image passphrase"
BROWSER_PASSPHRASE = "demo browser passphrase"

PICTURES = [
    ("harbour-at-dusk.png", "dusk", 640, 420, AES_GCM_PASSPHRASE, True, "Shared with Grace"),
    ("alpine-pass.jpg", "alpine", 600, 400, AES_GCM_PASSPHRASE, False, ""),
    ("desert-road.png", "desert", 720, 405, RSA_HYBRID, False, "Opens with my account key"),
    ("ocean-swell.webp", "ocean", 560, 560, AES_GCM_PASSPHRASE, False, ""),
    ("ridge-line.png", "alpine", 400, 600, RSA_HYBRID, True, ""),
]
BROWSER_PICTURES = [
    ("night-ferry.png", "ocean", 640, 360),
    ("salt-flats.png", "desert", 480, 480),
]


def _encode(name: str, rgb) -> bytes:
    fmt = {"png": "PNG", "jpg": "JPEG", "webp": "WEBP"}[name.rsplit(".", 1)[1]]
    out = BytesIO()
    Image.fromarray(rgb).save(out, format=fmt)
    return out.getvalue()


def _csrf(client) -> str:
    with client.session_transaction() as session:
        token = session.get("csrf_token") or secrets.token_urlsafe(32)
        session["csrf_token"] = token
        return token


def _post(client, url: str, data: dict, **kwargs):
    response = client.post(url, data={**data, "csrf_token": _csrf(client)}, **kwargs)
    if response.status_code >= 400:
        raise SystemExit(f"{url} answered {response.status_code}: {response.data[:300]!r}")
    return response


def main() -> None:
    if "IES_INSTANCE_DIR" not in os.environ:
        raise SystemExit("Set IES_INSTANCE_DIR to an empty scratch directory first.")
    app = create_app()
    store = app.extensions["vault_store"]
    if store.get_user_by_username("ada") is not None:
        raise SystemExit("This instance already has demo users; use an empty directory.")

    grace = app.test_client()
    _post(grace, "/register", {"username": "grace", "password": PASSWORD})
    ada = app.test_client()
    _post(ada, "/register", {"username": "ada", "password": PASSWORD})
    owner = store.get_user_by_username("ada").id

    for index, (name, palette, width, height, algorithm, favorite, note) in enumerate(PICTURES):
        picture = _encode(name, generate_cover(width, height, seed=name.encode(), palette=palette))
        fields = {"algorithm": algorithm, "image": (BytesIO(picture), name)}
        if algorithm == AES_GCM_PASSPHRASE:
            fields["passphrase"] = IMAGE_PASSPHRASE
        _post(ada, "/images", fields, content_type="multipart/form-data")
        asset = next(a for a in store.list_assets(owner) if a.original_filename == name)
        if favorite or note:
            meta = {"filename": name, "notes": note}
            if favorite:
                meta["favorite"] = "1"
            _post(ada, f"/images/{asset.id}/meta", meta)
        if index == 0:
            share = {"username": "grace", "passphrase": IMAGE_PASSPHRASE}
            _post(ada, f"/images/{asset.id}/share", share)
            _post(
                ada,
                f"/images/{asset.id}/link",
                {"passphrase": IMAGE_PASSPHRASE, "expires_hours": "48", "label": "For the family"},
            )

    for name, palette, width, height in BROWSER_PICTURES:
        picture = _encode(name, generate_cover(width, height, seed=name.encode(), palette=palette))
        context = {
            "owner": owner,
            "filename": name,
            "mime": "image/png",
            "format": "PNG",
            "width": width,
            "height": height,
            "source": "browser",
        }
        sealed = encrypt_image_bytes(
            picture, AES_GCM_PASSPHRASE, passphrase=BROWSER_PASSPHRASE, context=context
        )
        envelope = {**sealed.metadata, "ciphertext_sha256": sha256(sealed.ciphertext).hexdigest()}
        _post(
            ada,
            "/images/sealed",
            {"envelope": json.dumps(envelope), "ciphertext": (BytesIO(sealed.ciphertext), "blob")},
            content_type="multipart/form-data",
        )

    count = len(store.list_assets(owner))
    where = os.environ["IES_INSTANCE_DIR"]
    print(f"Seeded {count} images for ada and a share for grace in {where}.")
    print(f"Sign in as ada / {PASSWORD!r}; image passphrase {IMAGE_PASSPHRASE!r}.")


if __name__ == "__main__":
    main()
