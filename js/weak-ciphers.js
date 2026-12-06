// Teaching code: two image ciphers of the kind image-encryption papers still
// propose, the chosen-plaintext attacks that break them, and AES-256-GCM
// facing the same attack. Never use the first two to protect anything.
//
// Images here are square RGB byte arrays (size * size * 3).

// ---------------------------------------------------------------- logistic-map XOR

// Keystream from the logistic map x -> r x (1 - x), r close to 4 (chaos),
// x0 and r taken from the key. One byte per step, after a burn-in.
export function logisticKeystream({ x0, r }, length) {
  let x = x0;
  for (let i = 0; i < 1000; i += 1) x = r * x * (1 - x);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    x = r * x * (1 - x);
    out[i] = Math.floor(x * 1e6) & 255;
  }
  return out;
}

export function logisticKey(random = Math.random) {
  return { x0: 0.1 + random() * 0.8, r: 3.99 + random() * 0.0099 };
}

export function logisticEncrypt(key, pixels) {
  const stream = logisticKeystream(key, pixels.length);
  return pixels.map((value, i) => value ^ stream[i]);
}

// The attack: encrypting an all-black picture returns the keystream itself,
// and the keystream decrypts every other picture made under the same key.
export function breakLogistic(oracle, ciphertext) {
  const chosen = new Uint8Array(ciphertext.length);
  const keystream = oracle(chosen);
  return { chosen, chosenCipher: keystream, recovered: ciphertext.map((value, i) => value ^ keystream[i]) };
}

// ---------------------------------------------------------------- Arnold cat map

// One round moves pixel (x, y) to ((x + y) mod N, (x + 2y) mod N); the key is
// the number of rounds.
export function arnoldKey(random = Math.random) {
  return { rounds: 5 + Math.floor(random() * 40) };
}

function arnoldPermutation(size, rounds) {
  const n = size * size;
  let where = new Uint32Array(n);
  for (let i = 0; i < n; i += 1) where[i] = i;
  const next = new Uint32Array(n);
  for (let round = 0; round < rounds; round += 1) {
    for (let i = 0; i < n; i += 1) {
      const p = where[i];
      const x = p % size;
      const y = Math.floor(p / size);
      next[i] = ((x + 2 * y) % size) * size + ((x + y) % size);
    }
    where = next.slice();
  }
  return where; // pixel i of the plaintext lands at index where[i]
}

export function arnoldEncrypt(key, pixels, size) {
  const where = arnoldPermutation(size, key.rounds);
  const out = new Uint8Array(pixels.length);
  for (let i = 0; i < size * size; i += 1) {
    out.set(pixels.subarray(i * 3, i * 3 + 3), where[i] * 3);
  }
  return out;
}

// The attack: a chosen picture whose pixel i spells out the number i (red is
// the high byte, green the low byte) shows exactly where every pixel goes.
export function breakArnold(oracle, ciphertext, size) {
  const n = size * size;
  const chosen = new Uint8Array(n * 3);
  for (let i = 0; i < n; i += 1) {
    chosen[i * 3] = i >> 8;
    chosen[i * 3 + 1] = i & 255;
    chosen[i * 3 + 2] = 128;
  }
  const chosenCipher = oracle(chosen);
  const recovered = new Uint8Array(n * 3);
  for (let at = 0; at < n; at += 1) {
    const from = (chosenCipher[at * 3] << 8) | chosenCipher[at * 3 + 1];
    recovered.set(ciphertext.subarray(at * 3, at * 3 + 3), from * 3);
  }
  return { chosen, chosenCipher, recovered };
}

// ---------------------------------------------------------------- AES-256-GCM

export async function gcmKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt"]);
}

// The ciphertext bytes (the 16-byte tag dropped), as the picture an attacker sees.
export async function gcmEncrypt(key, pixels) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pixels));
  return sealed.subarray(0, pixels.length);
}

// The keystream attack that breaks the logistic cipher: every encryption uses
// a fresh nonce, so the chosen picture's keystream says nothing about yours.
export async function attackGcm(oracle, ciphertext) {
  const chosen = new Uint8Array(ciphertext.length);
  const keystream = await oracle(chosen);
  return { chosen, chosenCipher: keystream, recovered: ciphertext.map((value, i) => value ^ keystream[i]) };
}

// ---------------------------------------------------------------- scoring

// Share of pixels recovered exactly (all three channels equal).
export function pixelMatch(a, b) {
  let same = 0;
  const n = a.length / 3;
  for (let i = 0; i < n; i += 1) {
    if (a[i * 3] === b[i * 3] && a[i * 3 + 1] === b[i * 3 + 1] && a[i * 3 + 2] === b[i * 3 + 2]) same += 1;
  }
  return same / n;
}
