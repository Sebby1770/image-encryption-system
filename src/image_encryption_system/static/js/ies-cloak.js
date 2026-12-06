// The browser twin of cloak.py: hide a vault file in a picture's integer
// wavelet detail bits, and read it back. It must stay bit-for-bit compatible
// with cloak.py (tests/test_browser_cloak.py checks them against each other):
// the same cover, payload and bits give the same pixels.
//
// Everything here works on raw pixels ({ data, width, height, channels }, with
// channels 3 for RGB or 4 for a canvas's RGBA), so it runs under Node too.
// Decoding and encoding PNGs is the page's job: decode with
// createImageBitmap(blob, { colorSpaceConversion: "none", premultiplyAlpha:
// "none" }) and write opaque pixels, or the canvas alters them.
//
// Layout (see cloak.py for the full description; all of it is public):
//   - pixels clamped to [m, 255 - m], m = 2, 5, 10 for k = 1, 2, 3 bits;
//   - slots are every LH, HL, HH coefficient of every channel, and stream
//     slot s is coefficient (a*s + b) mod M;
//   - a 44-byte header at 1 bit per slot ("IESK", version, k, reserved,
//     length, SHA-256), then the payload at k bits per slot;
//   - header and payload XORed with ChaCha20 under SHA-256("IES-CLOAK-V1").

export const CLOAK_VERSION = 1;
export const BITS = [1, 2, 3];
export const MARGINS = { 1: 2, 2: 5, 3: 10 };
export const HEADER_BYTES = 44;
export const HEADER_SLOTS = HEADER_BYTES * 8;
export const MAX_PAYLOAD_BYTES = 64 * 1024 * 1024;
export const NOT_CLOAKED = "This image does not carry a vault file, or it was recompressed or edited.";

const MAGIC = [0x49, 0x45, 0x53, 0x4b]; // "IESK"
const GOLDEN = 0.6180339887;
// SHA-256("IES-CLOAK-V1"): the public whitening key (checked against Python).
const WHITENING_KEY_HEX = "aea24278e8f786efd3deb35dc4a71ae1c4c2e4ea8e6a4d3dd72af7bcbf42858c";

export class CloakError extends Error {
  constructor(message) {
    super(message);
    this.name = "CloakError";
  }
}

// ---------------------------------------------------------------- sizes

export function capacity(width, height, bits) {
  const slots = 9 * Math.floor(width / 2) * Math.floor(height / 2);
  return Math.max(0, Math.floor(((slots - HEADER_SLOTS) * bits) / 8));
}

// The smallest even size of this shape whose capacity holds `length` bytes
// (cloak._size_to_fit): pages use it to enlarge a cover that is too small.
export function sizeToFit(width, height, length, bits) {
  const needed = HEADER_SLOTS + Math.ceil((length * 8) / bits);
  const scale = Math.sqrt(needed / 2.25 / Math.max(width * height, 1));
  let w = Math.max(width, Math.ceil(width * scale));
  let h = Math.max(height, Math.ceil(height * scale));
  w += w % 2;
  h += h % 2;
  while (capacity(w, h, bits) < length) {
    w += 2;
    h += 2;
  }
  return [w, h];
}

// The gentlest embedding that fits, or null.
export function chooseBits(width, height, length) {
  return BITS.find((k) => capacity(width, height, k) >= length) ?? null;
}

function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}

function multiplier(total) {
  let a = Math.max(1, Math.trunc(total * GOLDEN));
  while (gcd(a, total) !== 1) a += 1;
  return a;
}

// Coefficient index of every stream slot from `start` up to `stop`.
export function slotOrder(total, start = 0, stop = total) {
  const a = multiplier(total);
  const out = new Int32Array(Math.max(0, stop - start));
  // start * a stays below 2^53 for any cover under the pixel ceilings.
  if (!Number.isSafeInteger(start * a)) throw new CloakError("The picture is too large to cloak.");
  let position = (start * a + Math.floor(total / 3)) % total;
  for (let i = 0; i < out.length; i += 1) {
    out[i] = position;
    position += a;
    if (position >= total) position -= total;
  }
  return out;
}

// ---------------------------------------------------------------- ChaCha20 (RFC 8439)

function rotl(v, c) {
  return (v << c) | (v >>> (32 - c));
}

function quarterRound(x, a, b, c, d) {
  x[a] = (x[a] + x[b]) | 0; x[d] = rotl(x[d] ^ x[a], 16);
  x[c] = (x[c] + x[d]) | 0; x[b] = rotl(x[b] ^ x[c], 12);
  x[a] = (x[a] + x[b]) | 0; x[d] = rotl(x[d] ^ x[a], 8);
  x[c] = (x[c] + x[d]) | 0; x[b] = rotl(x[b] ^ x[c], 7);
}

// `length` bytes of ChaCha20 keystream. `nonce16` is the 16-byte value the
// `cryptography` package takes: a little-endian 32-bit counter, then the
// 96-bit nonce.
export function chacha20Stream(key, nonce16, length) {
  if (key.length !== 32 || nonce16.length !== 16) throw new CloakError("Bad ChaCha20 key or nonce.");
  const kv = new DataView(key.buffer, key.byteOffset, 32);
  const nv = new DataView(nonce16.buffer, nonce16.byteOffset, 16);
  const state = new Uint32Array(16);
  state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574;
  for (let i = 0; i < 8; i += 1) state[4 + i] = kv.getUint32(i * 4, true);
  for (let i = 0; i < 4; i += 1) state[12 + i] = nv.getUint32(i * 4, true);
  const out = new Uint8Array(length);
  const working = new Uint32Array(16);
  const block = new Uint8Array(64);
  const bv = new DataView(block.buffer);
  for (let offset = 0; offset < length; offset += 64) {
    working.set(state);
    for (let round = 0; round < 10; round += 1) {
      quarterRound(working, 0, 4, 8, 12); quarterRound(working, 1, 5, 9, 13);
      quarterRound(working, 2, 6, 10, 14); quarterRound(working, 3, 7, 11, 15);
      quarterRound(working, 0, 5, 10, 15); quarterRound(working, 1, 6, 11, 12);
      quarterRound(working, 2, 7, 8, 13); quarterRound(working, 3, 4, 9, 14);
    }
    for (let i = 0; i < 16; i += 1) bv.setUint32(i * 4, (working[i] + state[i]) >>> 0, true);
    out.set(block.subarray(0, Math.min(64, length - offset)), offset);
    state[12] = (state[12] + 1) >>> 0;
  }
  return out;
}

function hexBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function whitening(length) {
  return chacha20Stream(hexBytes(WHITENING_KEY_HEX), new Uint8Array(16), length);
}

async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

// ---------------------------------------------------------------- wavelet

function checkImage(image) {
  const { data, width, height, channels } = image ?? {};
  if (
    !(data instanceof Uint8Array || data instanceof Uint8ClampedArray) ||
    (channels !== 3 && channels !== 4) ||
    !Number.isSafeInteger(width) || !Number.isSafeInteger(height) ||
    width < 1 || height < 1 || data.length !== width * height * channels
  ) {
    throw new CloakError("Pixels must be RGB or RGBA bytes matching the width and height.");
  }
  return { data, width, height, channels, w: width - (width % 2), h: height - (height % 2) };
}

// One level of integer Haar lifting (iwt.forward) on the even part of every
// channel. Returns the LL bands and every detail coefficient in slot order:
// (channel, band LH/HL/HH, row-major).
function forward(image, margin) {
  const { data, width, channels, w, h } = image;
  const half = w / 2;
  const quarter = (w / 2) * (h / 2);
  const lows = [new Int16Array(quarter), new Int16Array(quarter), new Int16Array(quarter)];
  const details = new Int16Array(9 * quarter);
  const lo = margin;
  const hi = 255 - margin;
  const px = (y, x, c) => {
    const v = data[(y * width + x) * channels + c];
    return v < lo ? lo : v > hi ? hi : v;
  };
  for (let c = 0; c < 3; c += 1) {
    const ll = lows[c];
    const base = 3 * c * quarter;
    for (let i = 0; i < h / 2; i += 1) {
      for (let j = 0; j < half; j += 1) {
        const a0 = px(2 * i, 2 * j, c);
        const b0 = px(2 * i, 2 * j + 1, c);
        const a1 = px(2 * i + 1, 2 * j, c);
        const b1 = px(2 * i + 1, 2 * j + 1, c);
        const d0 = a0 - b0;
        const s0 = b0 + (d0 >> 1);
        const d1 = a1 - b1;
        const s1 = b1 + (d1 >> 1);
        const lh = s0 - s1;
        const hh = d0 - d1;
        const k = i * half + j;
        ll[k] = s1 + (lh >> 1);
        details[base + k] = lh;
        details[base + quarter + k] = d1 + (hh >> 1);
        details[base + 2 * quarter + k] = hh;
      }
    }
  }
  return { lows, details, quarter, half };
}

// iwt.inverse, written into `out` (w x h, same channel count as the input).
function inverse(lows, details, quarter, half, w, h, channels) {
  const out = new Uint8Array(w * h * channels);
  for (let c = 0; c < 3; c += 1) {
    const ll = lows[c];
    const base = 3 * c * quarter;
    for (let i = 0; i < h / 2; i += 1) {
      for (let j = 0; j < half; j += 1) {
        const k = i * half + j;
        const lh = details[base + k];
        const hl = details[base + quarter + k];
        const hh = details[base + 2 * quarter + k];
        const s1 = ll[k] - (lh >> 1);
        const s0 = s1 + lh;
        const d1 = hl - (hh >> 1);
        const d0 = d1 + hh;
        const rows = [
          [2 * i, s0, d0],
          [2 * i + 1, s1, d1],
        ];
        for (const [y, s, d] of rows) {
          const b = s - (d >> 1);
          const a = b + d;
          if (a < 0 || a > 255 || b < 0 || b > 255) {
            throw new CloakError("Internal error: a cloaked pixel left the 0-255 range.");
          }
          out[(y * w + 2 * j) * channels + c] = a;
          out[(y * w + 2 * j + 1) * channels + c] = b;
        }
      }
    }
  }
  if (channels === 4) for (let p = 3; p < out.length; p += 4) out[p] = 255;
  return out;
}

// ---------------------------------------------------------------- symbols

function bitAt(bytes, index) {
  return (bytes[index >> 3] >> (7 - (index & 7))) & 1;
}

function header(bits, length, digest) {
  const out = new Uint8Array(HEADER_BYTES);
  const view = new DataView(out.buffer);
  out.set(MAGIC, 0);
  out[4] = CLOAK_VERSION;
  out[5] = bits;
  view.setUint16(6, 0, false);
  view.setUint32(8, length, false);
  out.set(digest, 12);
  return out;
}

function xor(data, stream, offset = 0) {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += 1) out[i] = data[i] ^ stream[offset + i];
  return out;
}

// ---------------------------------------------------------------- cloak / uncloak

// Hide `payload` in `cover`. Returns the cloaked pixels (even width and
// height, same channel count; alpha opaque) and the bits used. `bits` null or
// undefined picks the gentlest embedding that fits, as cloak.py does.
export async function cloakPixels(payload, cover, { bits = null } = {}) {
  if (!(payload instanceof Uint8Array)) throw new CloakError("The payload must be bytes.");
  if (payload.length > MAX_PAYLOAD_BYTES) throw new CloakError("The vault file is too large to cloak.");
  if (bits !== null && !BITS.includes(bits)) throw new CloakError("Bits per coefficient must be 1, 2, or 3.");
  const image = checkImage(cover);
  const { w, h } = image;
  const chosen = bits ?? chooseBits(w, h, payload.length);
  if (chosen === null || capacity(w, h, chosen) < payload.length) {
    const shown = chosen ?? BITS[BITS.length - 1];
    throw new CloakError(
      `The vault file (${payload.length.toLocaleString("en")} bytes) does not fit this cover at ` +
        `${shown} bit(s) per coefficient; use a larger cover.`,
    );
  }
  const stream = whitening(HEADER_BYTES + payload.length);
  const head = xor(header(chosen, payload.length, await sha256(payload)), stream, 0);
  const body = xor(payload, stream, HEADER_BYTES);

  const { lows, details, quarter, half } = forward(image, MARGINS[chosen]);
  const total = details.length;
  const symbolCount = HEADER_SLOTS + Math.ceil((payload.length * 8) / chosen);
  const slots = slotOrder(total, 0, symbolCount);
  for (let s = 0; s < HEADER_SLOTS; s += 1) {
    const at = slots[s];
    details[at] = (details[at] & ~1) | bitAt(head, s);
  }
  const mask = (1 << chosen) - 1;
  const bitCount = payload.length * 8;
  for (let s = HEADER_SLOTS; s < symbolCount; s += 1) {
    let symbol = 0;
    const first = (s - HEADER_SLOTS) * chosen;
    for (let b = 0; b < chosen; b += 1) {
      const index = first + b;
      symbol = (symbol << 1) | (index < bitCount ? bitAt(body, index) : 0);
    }
    const at = slots[s];
    details[at] = (details[at] & ~mask) | symbol;
  }
  const data = inverse(lows, details, quarter, half, w, h, image.channels);
  return { data, width: w, height: h, channels: image.channels, bits: chosen };
}

function notCloaked() {
  return new CloakError(NOT_CLOAKED);
}

// The vault file hidden in `pixels`, exactly as it was cloaked.
export async function uncloakPixels(pixels) {
  let image;
  try {
    image = checkImage(pixels);
  } catch {
    throw notCloaked();
  }
  const { w, h } = image;
  if (9 * (w / 2) * (h / 2) < HEADER_SLOTS) throw notCloaked();
  const { details } = forward(image, 0);
  const total = details.length;
  const headSlots = slotOrder(total, 0, HEADER_SLOTS);
  const whitenedHead = new Uint8Array(HEADER_BYTES);
  for (let s = 0; s < HEADER_SLOTS; s += 1) {
    whitenedHead[s >> 3] |= (details[headSlots[s]] & 1) << (7 - (s & 7));
  }
  const head = xor(whitenedHead, whitening(HEADER_BYTES));
  const view = new DataView(head.buffer);
  const bits = head[5];
  const length = view.getUint32(8, false);
  if (
    MAGIC.some((byte, i) => head[i] !== byte) ||
    head[4] !== CLOAK_VERSION ||
    !BITS.includes(bits) ||
    view.getUint16(6, false) !== 0 ||
    length > Math.min(capacity(w, h, bits), MAX_PAYLOAD_BYTES)
  ) {
    throw notCloaked();
  }
  const symbolCount = Math.ceil((length * 8) / bits);
  const slots = slotOrder(total, HEADER_SLOTS, HEADER_SLOTS + symbolCount);
  const mask = (1 << bits) - 1;
  const body = new Uint8Array(length);
  const bitCount = length * 8;
  for (let s = 0; s < symbolCount; s += 1) {
    const symbol = details[slots[s]] & mask;
    for (let b = 0; b < bits; b += 1) {
      const index = s * bits + b;
      if (index >= bitCount) break;
      body[index >> 3] |= ((symbol >> (bits - 1 - b)) & 1) << (7 - (index & 7));
    }
  }
  const payload = xor(body, whitening(HEADER_BYTES + length), HEADER_BYTES);
  const digest = await sha256(payload);
  if (digest.some((byte, i) => byte !== head[12 + i])) throw notCloaked();
  return payload;
}

// The lowest bit of every HH (diagonal detail) coefficient, one pixel per 2x2
// block and one colour channel per image channel, so a page can show what a
// steganalyst looks at: smooth parts of a cover have near-zero detail, and a
// cloak turns those low bits into noise. Returns RGB pixels, half size.
export function detailLowBits(pixels) {
  const image = checkImage(pixels);
  const { details, quarter, half } = forward(image, 0);
  const rows = image.h / 2;
  const data = new Uint8Array(quarter * 3);
  for (let c = 0; c < 3; c += 1) {
    const hh = 3 * c * quarter + 2 * quarter;
    for (let k = 0; k < quarter; k += 1) data[k * 3 + c] = (details[hh + k] & 1) * 255;
  }
  return { data, width: half, height: rows, channels: 3 };
}

// Peak signal-to-noise ratio between two pixel arrays of the same layout,
// over the RGB channels only (alpha is ignored).
export function psnr(a, b) {
  const { data: x, channels } = a;
  const y = b.data;
  let sum = 0;
  let count = 0;
  for (let i = 0; i < x.length; i += 1) {
    if (channels === 4 && i % 4 === 3) continue;
    const d = x[i] - y[i];
    sum += d * d;
    count += 1;
  }
  if (sum === 0) return Infinity;
  return 10 * Math.log10((255 * 255) / (sum / count));
}
