// The site's teaching ciphers and their attacks: `node --test tests/js/`.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  arnoldEncrypt,
  arnoldKey,
  attackGcm,
  breakArnold,
  breakLogistic,
  gcmEncrypt,
  gcmKey,
  logisticEncrypt,
  logisticKey,
  pixelMatch,
} from "../../web/js/weak-ciphers.js";

const SIZE = 64;

function picture(seed = 3) {
  const out = new Uint8Array(SIZE * SIZE * 3);
  for (let i = 0; i < out.length; i += 1) out[i] = (i * 31 + seed * 17 + ((i / 3) | 0) % 7) & 255;
  return out;
}

test("the logistic cipher hides the picture and falls to one chosen picture", () => {
  const key = logisticKey(() => 0.42);
  const plain = picture();
  const cipher = logisticEncrypt(key, plain);
  assert.ok(pixelMatch(plain, cipher) < 0.01);
  const { recovered } = breakLogistic((p) => logisticEncrypt(key, p), cipher);
  assert.equal(pixelMatch(plain, recovered), 1);
});

test("the Arnold scramble moves every pixel and falls to one chosen picture", () => {
  const key = arnoldKey(() => 0.5);
  const plain = picture(9);
  const cipher = arnoldEncrypt(key, plain, SIZE);
  assert.ok(pixelMatch(plain, cipher) < 0.2);
  assert.deepEqual([...cipher].sort((a, b) => a - b), [...plain].sort((a, b) => a - b));
  const { recovered } = breakArnold((p) => arnoldEncrypt(key, p, SIZE), cipher, SIZE);
  assert.equal(pixelMatch(plain, recovered), 1);
});

test("the same attack recovers nothing from AES-GCM", async () => {
  const key = await gcmKey();
  const plain = picture(5);
  const cipher = await gcmEncrypt(key, plain);
  assert.equal(cipher.length, plain.length);
  const { recovered } = await attackGcm((p) => gcmEncrypt(key, p), cipher);
  assert.ok(pixelMatch(plain, recovered) < 0.01);
});
