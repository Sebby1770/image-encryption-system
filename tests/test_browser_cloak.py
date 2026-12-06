"""The browser cloak (ies-cloak.js) against cloak.py, under Node.

The two must agree bit for bit: the same cover, payload and bits give the same
cloaked pixels, each side opens what the other cloaks, and both refuse damaged
or ordinary pictures with the same message. PNG is only the transport, so the
harness works on raw RGB (or RGBA, as a canvas hands it over).
"""

from __future__ import annotations

import base64
from io import BytesIO

import numpy as np
import pytest
from PIL import Image
from test_browser_crypto import _node_major, b64, run_js

from image_encryption_system.cloak import (
    NOT_CLOAKED_MESSAGE,
    capacity,
    cloak,
    uncloak,
)

pytestmark = pytest.mark.skipif(_node_major() < 20, reason="needs Node.js 20+ (WebCrypto)")


def _cover(seed: int, width: int, height: int) -> np.ndarray:
    return np.random.default_rng(seed).integers(0, 256, size=(height, width, 3), dtype=np.uint8)


def _decode(png: bytes) -> np.ndarray:
    with Image.open(BytesIO(png)) as image:
        return np.asarray(image.convert("RGB"))


def _png(rgb: np.ndarray) -> bytes:
    out = BytesIO()
    Image.fromarray(rgb).save(out, format="PNG")
    return out.getvalue()


def _js_cloak(payload: bytes, cover: np.ndarray, bits=None, *, rgba=False):
    height, width = cover.shape[:2]
    pixels = np.dstack([cover, np.full((height, width), 255, np.uint8)]) if rgba else cover
    result = run_js(
        "cloak",
        {
            "payload": b64(payload),
            "pixels": b64(np.ascontiguousarray(pixels).tobytes()),
            "width": width,
            "height": height,
            "channels": 4 if rgba else 3,
            "bits": bits,
        },
    )
    channels = 4 if rgba else 3
    stego = np.frombuffer(base64.b64decode(result["pixels"]), np.uint8)
    stego = stego.reshape(result["height"], result["width"], channels)
    if rgba:
        assert (stego[..., 3] == 255).all()
    return stego[..., :3], result


def _js_uncloak(rgb: np.ndarray, *, rgba=False) -> bytes:
    height, width = rgb.shape[:2]
    pixels = np.dstack([rgb, np.full((height, width), 255, np.uint8)]) if rgba else rgb
    result = run_js(
        "uncloak",
        {
            "pixels": b64(np.ascontiguousarray(pixels).tobytes()),
            "width": width,
            "height": height,
            "channels": 4 if rgba else 3,
        },
    )
    return base64.b64decode(result["payload"])


@pytest.mark.parametrize("bits", [1, 2, 3])
def test_js_and_python_cloak_the_same_pixels(bits) -> None:
    cover = _cover(bits, 96, 64)
    payload = np.random.default_rng(10 + bits).bytes(capacity(96, 64, bits) - 5)
    png, report = cloak(payload, cover=cover, bits=bits)
    stego, result = _js_cloak(payload, cover, bits)
    assert result["bits"] == report.bits == bits
    assert np.array_equal(stego, _decode(png))


@pytest.mark.parametrize("rgba", [False, True])
def test_each_side_opens_what_the_other_cloaked(rgba) -> None:
    cover = _cover(7, 120, 80)
    payload = np.random.default_rng(8).bytes(4000)
    png, _report = cloak(payload, cover=cover)
    assert _js_uncloak(_decode(png), rgba=rgba) == payload

    stego, _result = _js_cloak(payload, cover, rgba=rgba)
    assert uncloak(_png(stego)) == payload


def test_automatic_bits_and_odd_edges_match_python() -> None:
    cover = _cover(9, 101, 67)  # odd edges are cropped
    for length in (100, capacity(100, 66, 1) + 10, capacity(100, 66, 2) + 10):
        payload = bytes(length)
        _png_bytes, report = cloak(payload, cover=cover)
        stego, result = _js_cloak(payload, cover)
        assert (result["width"], result["height"]) == (100, 66)
        assert stego.shape == (66, 100, 3)
        assert result["bits"] == report.bits


def test_capacity_and_size_to_fit_match_python() -> None:
    from image_encryption_system.cloak import _size_to_fit

    sizes = [(960, 640), (961, 641), (4, 4), (1200, 800), (17, 3001)]
    js = run_js(
        "capacity", [{"width": w, "height": h, "bits": k} for w, h in sizes for k in (1, 2, 3)]
    )
    assert js == [capacity(w, h, k) for w, h in sizes for k in (1, 2, 3)]
    fits = [(640, 480, 500_000, 2), (16, 16, 300, 2), (300, 200, 1_000_000, 3)]
    js_fit = run_js(
        "size_to_fit", [{"width": w, "height": h, "length": n, "bits": k} for w, h, n, k in fits]
    )
    assert [tuple(pair) for pair in js_fit] == [_size_to_fit(w, h, n, k) for w, h, n, k in fits]


def test_a_payload_that_does_not_fit_is_refused() -> None:
    cover = _cover(11, 32, 32)
    with pytest.raises(RuntimeError, match="does not fit"):
        _js_cloak(bytes(capacity(32, 32, 3) + 1), cover)


def test_damaged_and_ordinary_pictures_are_refused_with_the_python_message() -> None:
    cover = _cover(12, 96, 64)
    payload = np.random.default_rng(13).bytes(1500)
    stego = _decode(cloak(payload, cover=cover, bits=2)[0]).copy()
    stego[10:30, 20:60] = (200, 30, 30)
    for picture in (stego, cover, np.zeros((64, 96, 3), np.uint8), _cover(14, 8, 8)):
        with pytest.raises(RuntimeError) as caught:
            _js_uncloak(picture)
        assert NOT_CLOAKED_MESSAGE in str(caught.value)


def test_chacha20_matches_cryptography() -> None:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    rng = np.random.default_rng(15)
    cases = [(rng.bytes(32), rng.bytes(16), n) for n in (1, 63, 64, 65, 1000)]
    # A high starting counter checks its little-endian layout; zero is the cloak's.
    cases.append((rng.bytes(32), b"\xfd\xff\xff\xff" + rng.bytes(12), 128))
    cases.append((bytes(32), bytes(16), 130))
    js = run_js("chacha20", [{"key": b64(k), "nonce": b64(n), "length": m} for k, n, m in cases])
    for (key, nonce, length), got in zip(cases, js, strict=True):
        want = Cipher(algorithms.ChaCha20(key, nonce), mode=None).encryptor().update(bytes(length))
        assert base64.b64decode(got) == want
