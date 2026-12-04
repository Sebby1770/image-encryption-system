// Unit tests for the browser cloak: `node --test tests/js/`.
// tests/test_browser_cloak.py checks it against cloak.py; these cover what a
// page relies on directly.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CloakError,
  HEADER_SLOTS,
  NOT_CLOAKED,
  capacity,
  chooseBits,
  cloakPixels,
  psnr,
  sizeToFit,
  slotOrder,
  uncloakPixels,
} from "../../src/image_encryption_system/static/js/ies-cloak.js";

function noise(width, height, channels, seed = 1) {
  const data = new Uint8Array(width * height * channels);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < data.length; i += 1) {
    x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0;
    data[i] = channels === 4 && i % 4 === 3 ? 255 : x & 255;
  }
  return { data, width, height, channels };
}

test("slot order is a permutation", () => {
  for (const total of [HEADER_SLOTS, 2304, 9 * 48 * 32, 100_003]) {
    const order = slotOrder(total);
    const seen = new Uint8Array(total);
    for (const index of order) seen[index] += 1;
    assert.ok(seen.every((count) => count === 1), `total ${total}`);
    const mid = total >> 1;
    assert.deepEqual(Array.from(slotOrder(total, mid, mid + 20)), Array.from(order.subarray(mid, mid + 20)));
  }
});

test("a round trip gives back the payload at every bit depth, RGB and RGBA", async () => {
  for (const channels of [3, 4]) {
    for (const bits of [1, 2, 3]) {
      const cover = noise(64, 48, channels, bits * 7 + channels);
      const payload = noise(capacity(64, 48, bits) - 3, 1, 1, bits).data;
      const stego = await cloakPixels(payload, cover, { bits });
      assert.equal(stego.bits, bits);
      assert.deepEqual(await uncloakPixels(stego), payload);
      assert.ok(psnr(cover, stego) > { 1: 45, 2: 38, 3: 30 }[bits]);
    }
  }
});

test("automatic bits choose the gentlest embedding that fits", async () => {
  const cover = noise(80, 60, 4);
  assert.equal(chooseBits(80, 60, 10), 1);
  assert.equal(chooseBits(80, 60, capacity(80, 60, 1) + 1), 2);
  assert.equal(chooseBits(80, 60, capacity(80, 60, 3) + 1), null);
  const stego = await cloakPixels(new Uint8Array(capacity(80, 60, 2)), cover);
  assert.equal(stego.bits, 2);
  await assert.rejects(cloakPixels(new Uint8Array(capacity(80, 60, 3) + 1), cover), /does not fit/);
});

test("a cover enlarged with sizeToFit holds the payload", () => {
  const [w, h] = sizeToFit(16, 16, 5000, 2);
  assert.ok(capacity(w, h, 2) >= 5000);
  assert.equal(w % 2, 0);
  assert.equal(h % 2, 0);
});

test("odd edges are cropped and alpha comes back opaque", async () => {
  const cover = noise(33, 21, 4);
  const stego = await cloakPixels(new Uint8Array(20), cover);
  assert.equal(stego.width, 32);
  assert.equal(stego.height, 20);
  assert.ok(stego.data.every((value, i) => i % 4 !== 3 || value === 255));
});

test("damaged, ordinary and malformed pictures are refused cleanly", async () => {
  const cover = noise(64, 48, 3);
  const stego = await cloakPixels(new Uint8Array(500).fill(7), cover, { bits: 2 });
  const damaged = { ...stego, data: stego.data.slice() };
  damaged.data.fill(128, 0, 600);
  for (const picture of [damaged, cover, noise(8, 8, 3), { data: new Uint8Array(5), width: 2, height: 2, channels: 3 }]) {
    await assert.rejects(uncloakPixels(picture), (error) => error instanceof CloakError && error.message === NOT_CLOAKED);
  }
  await assert.rejects(cloakPixels("text", cover), CloakError);
  await assert.rejects(cloakPixels(new Uint8Array(1), cover, { bits: 4 }), CloakError);
});

test("detail low bits are half size, and a cloak changes them", async () => {
  const { detailLowBits } = await import("../../src/image_encryption_system/static/js/ies-cloak.js");
  const flat = { data: new Uint8Array(64 * 48 * 3).fill(120), width: 64, height: 48, channels: 3 };
  const before = detailLowBits(flat);
  assert.equal(before.width, 32);
  assert.equal(before.height, 24);
  assert.ok(before.data.every((value) => value === 0), "a flat cover has no detail");
  const stego = await cloakPixels(new Uint8Array(400).fill(0x5a), flat, { bits: 1 });
  const after = detailLowBits(stego);
  assert.ok(after.data.some((value) => value === 255), "the cloak shows up in the low bits");
});
