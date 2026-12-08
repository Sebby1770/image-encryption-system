// The public site's page code: the four-step demo, the attack, the hero seal,
// and the lab scorecard. Cryptography comes from the vault's own modules in
// js/vault/ (copied unchanged by scripts/build_site.py).
import * as ies from "./vault/ies-crypto.js";
import {
  CloakError,
  chooseBits,
  cloakPixels,
  detailLowBits,
  psnr,
  sizeToFit,
  uncloakPixels,
} from "./vault/ies-cloak.js";
import { ImageError, prepareImage, sniffFormat } from "./vault/ies-image.js";
import { drawRosette } from "./vault/guilloche.js";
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
} from "./weak-ciphers.js";

const $ = (selector) => document.querySelector(selector);
const MAX_COVER_PIXELS = 12_000_000; // the vault's cloak ceiling
const ATTACK_SIZE = 256;

const state = {
  photo: null, // { bytes, format, mime, width, height, name, removed }
  ies: null, // Uint8Array of the .ies file made in step 2
  commitment: null,
  dataKey: null, // kept in memory only, for the tamper buttons
  cloaked: null, // Blob of the PNG made in step 3
  openFile: null, // a file the visitor dropped into step 4
  covers: [],
  urls: new Map(),
};

// ---------------------------------------------------------------- small helpers

function explain(error) {
  if (error instanceof ies.CryptoError || error instanceof CloakError || error instanceof ImageError) {
    return error.message;
  }
  return error && error.message ? error.message : String(error);
}

function status(message, kind = "info") {
  const line = $("#demo-status");
  line.hidden = !message;
  line.textContent = message || "";
  line.dataset.kind = kind;
}

function setResult(selector, message, kind = "info") {
  const line = $(selector);
  line.hidden = !message;
  line.textContent = message || "";
  line.dataset.kind = kind;
}

function size(bytes) {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

function hex(bytes, limit = bytes.length) {
  const shown = Array.from(bytes.subarray(0, limit), (b) => b.toString(16).padStart(2, "0")).join("");
  return limit < bytes.length ? `${shown}…` : shown;
}

function objectURL(key, blob) {
  const old = state.urls.get(key);
  if (old) URL.revokeObjectURL(old);
  const url = URL.createObjectURL(blob);
  state.urls.set(key, url);
  return url;
}

function facts(selector, rows) {
  const list = $(selector);
  list.replaceChildren();
  for (const [term, value, isCode] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = term;
    const dd = document.createElement("dd");
    if (isCode) {
      const code = document.createElement("code");
      code.textContent = value;
      dd.append(code);
    } else {
      dd.textContent = value;
    }
    list.append(dt, dd);
  }
  list.hidden = false;
}

function showInFrame(frameSelector, node, note = "") {
  const frame = $(frameSelector);
  frame.querySelector(".frame-mat").replaceChildren(node);
  const noteNode = frame.querySelector(".frame-note");
  if (noteNode) noteNode.textContent = note;
}

function imageNode(url, alt) {
  const img = new Image();
  img.src = url;
  img.alt = alt;
  img.decoding = "async";
  return img;
}

function baseName(name) {
  return (name || "photo").replace(/\.[^.]+$/, "") || "photo";
}

function markDone(stepSelector, done = true) {
  const step = $(stepSelector);
  if (done) step.dataset.done = "";
  else delete step.dataset.done;
}

async function readFile(file) {
  return new Uint8Array(await file.arrayBuffer());
}

// Decode to raw RGBA without colour management, so pixels are exactly what
// the file holds (the cloak depends on it).
async function decodePixels(blob, width, height, { maxPixels = Infinity } = {}) {
  const bitmap = await createImageBitmap(blob, { colorSpaceConversion: "none", premultiplyAlpha: "none" });
  if (bitmap.width * bitmap.height > maxPixels) {
    bitmap.close();
    throw new CloakError(`Use a cover picture of at most ${(maxPixels / 1e6).toFixed(0)} megapixels.`);
  }
  const w = width ?? bitmap.width;
  const h = height ?? bitmap.height;
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const context = canvas.getContext("2d", { willReadFrequently: true });
  context.fillStyle = "#ffffff"; // transparency is flattened on white, as cloak.load_cover does
  context.fillRect(0, 0, w, h);
  context.imageSmoothingQuality = "high";
  context.drawImage(bitmap, 0, 0, w, h);
  bitmap.close();
  return { data: context.getImageData(0, 0, w, h).data, width: w, height: h, channels: 4 };
}

function pixelsToCanvas({ data, width, height, channels }) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const rgba = new ImageData(width, height);
  for (let i = 0, j = 0; i < width * height; i += 1, j += channels) {
    rgba.data[i * 4] = data[j];
    rgba.data[i * 4 + 1] = data[j + 1];
    rgba.data[i * 4 + 2] = data[j + 2];
    rgba.data[i * 4 + 3] = 255;
  }
  canvas.getContext("2d").putImageData(rgba, 0, 0);
  return canvas;
}

function canvasToPNG(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("The browser could not write a PNG."))), "image/png");
  });
}

// Ciphertext bytes laid out as RGB pixels in the photo's proportions.
function ciphertextCanvas(bytes, ratio) {
  const pixels = Math.floor(bytes.length / 3);
  let width = Math.max(1, Math.floor(Math.sqrt(pixels * ratio)));
  width = Math.min(width, 480);
  const height = Math.max(1, Math.min(Math.floor(pixels / width), Math.round(width / ratio)));
  const canvas = pixelsToCanvas({ data: bytes, width, height, channels: 3 });
  canvas.classList.add("pixels");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", "The encrypted file's bytes drawn as pixels: uniform noise");
  return canvas;
}

// ---------------------------------------------------------------- Scrypt off the main thread

function useScryptWorker() {
  let worker;
  try {
    worker = new Worker(new URL("./vault/scrypt-worker.js", import.meta.url), { type: "module" });
  } catch {
    return;
  }
  const pending = new Map();
  let next = 1;
  worker.addEventListener("message", (event) => {
    const { id, key, error } = event.data;
    const job = pending.get(id);
    pending.delete(id);
    if (!job) return;
    if (error) job.reject(new ies.CryptoError(error));
    else job.resolve(new Uint8Array(key));
  });
  worker.addEventListener("error", () => {
    ies.setScryptImplementation(null);
    for (const job of pending.values()) ies.scryptRaw(...job.args).then(job.resolve, job.reject);
    pending.clear();
  });
  ies.setScryptImplementation(
    (password, salt, n, r, p, length) =>
      new Promise((resolve, reject) => {
        const id = next;
        next += 1;
        pending.set(id, { resolve, reject, args: [password.slice(), salt, n, r, p, length] });
        worker.postMessage({ id, password, salt, n, r, p, length });
      }),
  );
}

// ---------------------------------------------------------------- hero seal

async function heroSeal(seed, { engrave = false, caption } = {}) {
  drawRosette($("#hero-seal"), seed, { engrave });
  $("#hero-seal-bytes").textContent = hex(seed);
  if (caption) $("#hero-seal-caption").textContent = caption;
}

// ---------------------------------------------------------------- step 1: the photo

async function usePhoto(bytes, name) {
  try {
    const prepared = prepareImage(bytes);
    state.photo = { ...prepared, name };
    const url = objectURL("photo", new Blob([prepared.bytes], { type: prepared.mime }));
    const removed = prepared.removed.length ? `removed ${prepared.removed.join(", ")}` : "no metadata to remove";
    showInFrame("#frame-photo", imageNode(url, `Your photo, ${name}`), `${prepared.format}, ${prepared.width} × ${prepared.height}, ${size(prepared.bytes.length)}`);
    setResult("#photo-result", `${name}: ${prepared.format}, ${prepared.width} × ${prepared.height}; ${removed}.`);
    markDone("#step-photo");
    $("#lock-run").disabled = false;
    $("#attack-note").textContent = `Uses ${name}, cut to a ${ATTACK_SIZE}-pixel square.`;
    status("");
  } catch (error) {
    setResult("#photo-result", explain(error), "error");
  }
}

async function loadSample() {
  const response = await fetch("assets/sample.jpg");
  await usePhoto(new Uint8Array(await response.arrayBuffer()), "sample.jpg");
}

// ---------------------------------------------------------------- step 2: lock

function suggestPassphrase() {
  const alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const groups = [];
  for (let g = 0; g < 4; g += 1) {
    groups.push(Array.from(bytes.subarray(g * 5, g * 5 + 5), (b) => alphabet[b % alphabet.length]).join(""));
  }
  $("#lock-passphrase").value = groups.join("-");
}

async function lock() {
  const passphrase = $("#lock-passphrase").value;
  if (!state.photo) return;
  if (passphrase.length < 8) {
    status("Use a passphrase of at least 8 characters, or press Suggest one.", "error");
    return;
  }
  const button = $("#lock-run");
  button.disabled = true;
  status("Deriving the key with Scrypt (64 MiB of memory), then encrypting…");
  try {
    const photo = state.photo;
    const sealed = await ies.encryptImage(photo.bytes, {
      algorithm: ies.AES_GCM_PASSPHRASE,
      passphrase,
      context: {
        filename: photo.name,
        mime: photo.mime,
        format: photo.format,
        width: photo.width,
        height: photo.height,
        source: "browser",
      },
    });
    const file = ies.packIES(sealed.ciphertext, sealed.metadata);
    state.ies = file;
    state.dataKey = sealed.dataKey;
    state.cloaked = null;
    renderAnatomy(file, sealed.metadata);
    state.commitment = ies.b64decode(sealed.metadata.key_commitment);
    const nonce = ies.b64decode(sealed.metadata.image_nonce);
    facts("#lock-facts", [
      ["Format", `version ${sealed.metadata.version}, AES-256-GCM`],
      ["File size", size(file.length)],
      ["Nonce", hex(nonce), true],
      ["Key commitment", hex(state.commitment, 16), true],
      ["Key from", "Scrypt, N = 2^16, r = 8"],
    ]);
    const download = $("#lock-download");
    download.href = objectURL("ies", new Blob([file], { type: "application/octet-stream" }));
    download.download = `${baseName(photo.name)}.ies`;
    download.hidden = false;
    showInFrame("#frame-cipher", ciphertextCanvas(sealed.ciphertext, photo.width / photo.height), `${size(sealed.ciphertext.length)} of ciphertext`);
    $("#commitment-bytes").textContent = hex(state.commitment);
    $("#commitment-live").hidden = false;
    $("#open-passphrase").value = passphrase;
    $("#open-source").textContent = "The .ies file from step two (or choose another file)";
    $("#open-run").disabled = false;
    $("#hide-run").disabled = false;
    markDone("#step-lock");
    markDone("#step-hide", false);
    await heroSeal(state.commitment, { engrave: true, caption: "Drawn from your file's key commitment." });
    status("Encrypted. The seal at the top of the page is now drawn from this file's key commitment.");
  } catch (error) {
    status(explain(error), "error");
  } finally {
    button.disabled = false;
  }
}

// ---------------------------------------------------------------- step 3: hide

async function loadCovers() {
  const response = await fetch("assets/covers/index.json");
  state.covers = await response.json();
  const field = $("#cover-choices");
  state.covers.forEach((cover, index) => {
    const label = document.createElement("label");
    label.className = "cover-choice";
    const input = document.createElement("input");
    input.type = "radio";
    input.name = "cover";
    input.value = cover.palette;
    input.checked = index === 0;
    const img = imageNode(`assets/covers/${cover.palette}-thumb.jpg`, `${cover.palette} landscape`);
    img.width = 84;
    img.height = 56;
    label.append(input, img);
    field.append(label);
  });
}

async function chosenCover() {
  const own = $("#cover-input").files[0];
  if (own) return { blob: own, name: own.name };
  const palette = document.querySelector('input[name="cover"]:checked')?.value ?? "dusk";
  const response = await fetch(`assets/covers/${palette}.png`);
  return { blob: await response.blob(), name: `${palette} landscape` };
}

async function hide() {
  if (!state.ies) return;
  const button = $("#hide-run");
  button.disabled = true;
  status("Hiding the file in the cover's wavelet detail bits…");
  try {
    const { blob, name } = await chosenCover();
    let cover = await decodePixels(blob, undefined, undefined, { maxPixels: MAX_COVER_PIXELS });
    const length = state.ies.length;
    let enlarged = false;
    if (chooseBits(cover.width, cover.height, length) === null) {
      let target = null;
      for (const bits of [2, 3]) {
        const [w, h] = sizeToFit(Math.max(cover.width, 2), Math.max(cover.height, 2), length, bits);
        if (w * h <= MAX_COVER_PIXELS) {
          target = [w, h];
          break;
        }
      }
      if (!target) throw new CloakError("This file is too large to hide in a picture of up to 12 megapixels.");
      cover = await decodePixels(blob, ...target);
      enlarged = true;
    }
    const stego = await cloakPixels(state.ies, cover);
    const canvas = pixelsToCanvas(stego);
    const png = await canvasToPNG(canvas);
    // Read the PNG back before offering it: if the browser altered a pixel,
    // say so instead of handing over a file that cannot be opened.
    const check = await uncloakPixels(await decodePixels(png));
    if (check.length !== state.ies.length || check.some((b, i) => b !== state.ies[i])) {
      throw new CloakError("This browser changed the picture's pixels while saving it, so the file would not survive. Try another browser.");
    }
    state.cloaked = png;
    const cropped = cropTo(cover, stego.width, stego.height);
    const quality = psnr(cropped, stego);
    renderTrace(cropped, stego);
    const used = Math.round((length / Math.floor((((9 * (stego.width / 2) * (stego.height / 2)) - 352) * stego.bits) / 8)) * 100);
    facts("#hide-facts", [
      ["Cover", `${name}, ${stego.width} × ${stego.height}${enlarged ? " (enlarged to fit)" : ""}`],
      ["Embedding", `${stego.bits} bit${stego.bits > 1 ? "s" : ""} per detail coefficient`],
      ["Capacity used", `${used}%`],
      ["Change", `PSNR ${quality.toFixed(1)} dB against the cover`],
      ["Checked", "reads back byte for byte"],
    ]);
    const download = $("#hide-download");
    download.href = objectURL("cloak", png);
    download.download = `${baseName(state.photo?.name)}.cloaked.png`;
    download.hidden = false;
    showInFrame("#frame-cloak", imageNode(objectURL("cloak-view", png), "The cover picture, now carrying the encrypted file"), `PNG, ${size(png.size)}, ${quality.toFixed(1)} dB`);
    $("#open-source").textContent = "The cloaked PNG from step three (or choose another file)";
    markDone("#step-hide");
    status("Hidden. Download the PNG and open it with the vault's ies uncloak, or in step four.");
  } catch (error) {
    status(explain(error), "error");
  } finally {
    button.disabled = false;
  }
}

function cropTo(image, width, height) {
  if (image.width === width && image.height === height) return image;
  const out = new Uint8ClampedArray(width * height * image.channels);
  for (let y = 0; y < height; y += 1) {
    const from = y * image.width * image.channels;
    out.set(image.data.subarray(from, from + width * image.channels), y * width * image.channels);
  }
  return { data: out, width, height, channels: image.channels };
}

// ---------------------------------------------------------------- step 4: open

async function openFile() {
  const passphrase = $("#open-passphrase").value;
  const button = $("#open-run");
  button.disabled = true;
  status("Opening…");
  try {
    let bytes;
    if (state.openFile) bytes = await readFile(state.openFile);
    else if (state.cloaked) bytes = new Uint8Array(await state.cloaked.arrayBuffer());
    else if (state.ies) bytes = state.ies;
    else throw new ies.CryptoError("Choose a .ies file or a cloaked PNG first.");

    let note = "";
    if (sniffFormat(bytes) === "PNG") {
      bytes = await uncloakPixels(await decodePixels(new Blob([bytes], { type: "image/png" })));
      note = "found in the picture, then ";
    }
    const { ciphertext, metadata } = ies.unpackIES(bytes);
    if (metadata.key_wrap?.type !== ies.WRAP_SCRYPT) {
      throw new ies.CryptoError("This file is locked to a vault account's key, so open it in the vault.");
    }
    let dataKey;
    try {
      dataKey = await ies.unwrapDataKey(metadata.key_wrap, passphrase);
    } catch {
      throw new ies.CryptoError("That passphrase does not open this file.");
    }
    const plaintext = await ies.decryptImage(ciphertext, metadata, dataKey);
    const mime = metadata.context?.mime || "image/png";
    const url = objectURL("opened", new Blob([plaintext], { type: mime }));
    const name = metadata.context?.filename || "image";
    showInFrame("#frame-open", imageNode(url, `The opened image, ${name}`), `${name}, version ${metadata.version}`);
    let same = "";
    if (state.photo && !state.openFile) {
      const match = plaintext.length === state.photo.bytes.length && plaintext.every((b, i) => b === state.photo.bytes[i]);
      same = match ? " It matches the original byte for byte." : "";
    }
    setResult("#open-result", `Opened ${name}: ${note}decrypted after the key commitment checked out.${same}`);
    markDone("#step-open");
    status("");
  } catch (error) {
    setResult("#open-result", explain(error), "error");
    status("");
  } finally {
    button.disabled = false;
  }
}

// ---------------------------------------------------------------- inside the file

const FIELD_NOTES = {
  version: "The format version. Version 4 adds the key commitment.",
  algorithm: "How the data key is locked. AES-GCM here means a passphrase: Scrypt, then AES-GCM.",
  image_nonce: "Twelve random bytes, used once with this image's key.",
  "key_wrap.type": "Scrypt turns the passphrase into a key, which seals the 32-byte data key.",
  "key_wrap.salt": "Sixteen random bytes, so the same passphrase never gives the same key twice.",
  "key_wrap.nonce": "The nonce used to seal the data key.",
  "key_wrap.wrapped_key": "The data key, sealed: 32 bytes and a 16-byte tag.",
  "key_wrap.n": "Scrypt's cost. With r = 8, every guess at the passphrase needs 64 MiB of memory.",
  "key_wrap.r": "Scrypt's block size.",
  "key_wrap.p": "Scrypt's parallelism.",
  context: "Facts about the image, authenticated with the ciphertext: change one and decryption fails.",
  key_commitment: "Derived from the data key, the nonce and the context, and checked before AES-GCM runs.",
  ciphertext_sha256: "Checked before decrypting, so a damaged file fails early and clearly.",
};

function fieldValue(value) {
  if (typeof value === "string" && /^[0-9a-f]{64}$/.test(value)) return `${value.slice(0, 32)}… (SHA-256, hex)`;
  if (typeof value === "string") {
    let bytes = null;
    try {
      if (value.length >= 16 && /^[A-Za-z0-9+/]+=*$/.test(value)) bytes = ies.b64decode(value).length;
    } catch {
      bytes = null;
    }
    const shown = value.length > 44 ? `${value.slice(0, 44)}…` : value;
    return bytes ? `${shown} (${bytes} bytes)` : shown;
  }
  return typeof value === "object" ? ies.canonicalJSON(value) : String(value);
}

function renderAnatomy(file, metadata) {
  const metaLength = new DataView(file.buffer, file.byteOffset + 4, 4).getUint32(0, false);
  const parts = [
    ["magic", "Magic", 0, 4, "“IES1”"],
    ["length", "Length", 4, 8, `${metaLength} bytes of JSON`],
    ["meta", "Metadata", 8, 8 + metaLength, size(metaLength)],
    ["cipher", "Ciphertext", 8 + metaLength, file.length - 16, size(file.length - 24 - metaLength)],
    ["tag", "GCM tag", file.length - 16, file.length, "16 bytes"],
  ];
  const bar = $("#filebar");
  bar.replaceChildren();
  for (const [kind, label, , , note] of parts) {
    const part = document.createElement("div");
    part.className = `filebar-part part-${kind}`;
    const strong = document.createElement("strong");
    strong.textContent = label;
    const small = document.createElement("span");
    small.textContent = note;
    part.append(strong, small);
    bar.append(part);
  }
  bar.setAttribute("aria-label", parts.map(([, label, , , note]) => `${label}: ${note}`).join("; "));

  const kindAt = (offset) => parts.find(([, , start, end]) => offset >= start && offset < end)[0];
  const dump = $("#hexdump");
  dump.replaceChildren();
  const row = (start) => {
    const line = document.createDocumentFragment();
    const offset = document.createElement("span");
    offset.className = "offset";
    offset.textContent = `${start.toString(16).padStart(8, "0")}  `;
    line.append(offset);
    let text = "";
    for (let i = start; i < Math.min(start + 16, file.length); i += 1) {
      const span = document.createElement("span");
      span.className = `part-${kindAt(i)}`;
      span.textContent = `${file[i].toString(16).padStart(2, "0")} `;
      line.append(span);
      text += file[i] >= 32 && file[i] < 127 ? String.fromCharCode(file[i]) : ".";
    }
    line.append(document.createTextNode(` ${text}\n`));
    return line;
  };
  for (let start = 0; start < Math.min(96, file.length); start += 16) dump.append(row(start));
  const tailStart = Math.max(96, file.length - 32 - (file.length % 16));
  if (tailStart > 96) {
    const gap = document.createElement("span");
    gap.className = "gap";
    gap.textContent = `          … ${(tailStart - 96).toLocaleString("en")} more bytes …\n`;
    dump.append(gap);
  }
  for (let start = tailStart; start < file.length; start += 16) dump.append(row(start));

  const list = $("#fields");
  list.replaceChildren();
  const add = (key, value) => {
    const item = document.createElement("div");
    const dt = document.createElement("dt");
    const code = document.createElement("code");
    code.textContent = key;
    dt.append(code);
    const dd = document.createElement("dd");
    const shown = document.createElement("span");
    shown.className = "value";
    shown.textContent = fieldValue(value);
    dd.append(shown, document.createTextNode(FIELD_NOTES[key] || ""));
    item.append(dt, dd);
    list.append(item);
  };
  for (const key of ["version", "algorithm", "image_nonce"]) add(key, metadata[key]);
  for (const [key, value] of Object.entries(metadata.key_wrap)) add(`key_wrap.${key}`, value);
  add("context", metadata.context);
  add("key_commitment", metadata.key_commitment);
  add("ciphertext_sha256", metadata.ciphertext_sha256);
  $("#anatomy-empty").hidden = true;
  $("#anatomy").hidden = false;
  $("#tamper-result").hidden = true;
}

const TAMPER_NOTES = {
  bit: "The ciphertext's SHA-256 no longer matches, so it is refused before decrypting; without that check, AES-GCM's tag would refuse it.",
  name: "The file name is part of the authenticated context, so the key commitment no longer matches.",
};

async function tamper(kind) {
  if (!state.ies || !state.dataKey) return;
  const { ciphertext, metadata } = ies.unpackIES(state.ies);
  const edited = ciphertext.slice();
  const meta = structuredClone(metadata);
  if (kind === "bit") edited[edited.length >> 1] ^= 0x01;
  if (kind === "name") meta.context = { ...meta.context, filename: "renamed.png" };
  const result = $("#tamper-result");
  try {
    const plaintext = await ies.decryptImage(edited, meta, state.dataKey);
    result.dataset.kind = "opened";
    result.textContent = `Opened: ${size(plaintext.length)} of ${meta.context.format || "image"}, byte for byte what you encrypted.`;
  } catch (error) {
    result.dataset.kind = "refused";
    result.textContent = `Refused. ${explain(error)} ${TAMPER_NOTES[kind] || ""}`;
  }
  result.hidden = false;
}

// ---------------------------------------------------------------- the cloak's trace

function renderTrace(cover, stego) {
  // The change itself, amplified: invisible at 1x, everywhere at 120x.
  const amplified = new Uint8Array(stego.width * stego.height * 3);
  let largest = 0;
  for (let p = 0; p < stego.width * stego.height; p += 1) {
    for (let c = 0; c < 3; c += 1) {
      const d = Math.abs(stego.data[p * stego.channels + c] - cover.data[p * cover.channels + c]);
      largest = Math.max(largest, d);
      amplified[p * 3 + c] = Math.min(255, d * 120);
    }
  }
  // Which 2x2 blocks had a low detail bit flipped.
  const before = detailLowBits(cover);
  const after = detailLowBits(stego);
  const flipped = new Uint8Array(before.data.length);
  let changed = 0;
  for (let i = 0; i < before.data.length; i += 3) {
    if (before.data[i] !== after.data[i] || before.data[i + 1] !== after.data[i + 1] || before.data[i + 2] !== after.data[i + 2]) {
      flipped[i] = flipped[i + 1] = flipped[i + 2] = 255;
      changed += 1;
    }
  }
  const frame = (selector, image, label, note) => {
    const canvas = pixelsToCanvas(image);
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", label);
    showInFrame(selector, canvas, note);
  };
  frame("#trace-cover", stego, "The cloaked picture", "Looks like the cover");
  frame(
    "#trace-cloak",
    { data: amplified, width: stego.width, height: stego.height, channels: 3 },
    "The difference from the cover, amplified 120 times",
    `No pixel moved more than ${largest} level${largest === 1 ? "" : "s"}`,
  );
  frame(
    "#trace-diff",
    { ...before, data: flipped },
    "The 2×2 blocks whose lowest detail bits changed",
    `${Math.round((changed / (before.data.length / 3)) * 100)}% of 2×2 blocks changed`,
  );
  $("#trace-empty").hidden = true;
  $("#trace-strip").hidden = false;
}

// ---------------------------------------------------------------- break a cipher

async function attackPixels() {
  if (!state.photo) await loadSample();
  const pixels = await decodePixels(new Blob([state.photo.bytes], { type: state.photo.mime }));
  // Centre square, scaled to ATTACK_SIZE.
  const side = Math.min(pixels.width, pixels.height);
  const source = pixelsToCanvas(pixels);
  const canvas = document.createElement("canvas");
  canvas.width = ATTACK_SIZE;
  canvas.height = ATTACK_SIZE;
  const context = canvas.getContext("2d", { willReadFrequently: true });
  context.imageSmoothingQuality = "high";
  context.drawImage(source, (pixels.width - side) / 2, (pixels.height - side) / 2, side, side, 0, 0, ATTACK_SIZE, ATTACK_SIZE);
  const rgba = context.getImageData(0, 0, ATTACK_SIZE, ATTACK_SIZE).data;
  const rgb = new Uint8Array(ATTACK_SIZE * ATTACK_SIZE * 3);
  for (let i = 0; i < ATTACK_SIZE * ATTACK_SIZE; i += 1) rgb.set(rgba.subarray(i * 4, i * 4 + 3), i * 3);
  return rgb;
}

function square(rgb, label) {
  const canvas = pixelsToCanvas({ data: rgb, width: ATTACK_SIZE, height: ATTACK_SIZE, channels: 3 });
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", label);
  return canvas;
}

async function runAttack() {
  const button = $("#attack-run");
  button.disabled = true;
  try {
    const cipher = document.querySelector('input[name="weak-cipher"]:checked').value;
    const plain = await attackPixels();
    let ciphertext;
    let result;
    let chosenNote;
    if (cipher === "logistic") {
      const key = logisticKey(() => crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32);
      const oracle = (picture) => logisticEncrypt(key, picture);
      ciphertext = oracle(plain);
      result = breakLogistic(oracle, ciphertext);
      chosenNote = "An all-black picture: its ciphertext is the keystream";
    } else if (cipher === "arnold") {
      const key = arnoldKey(() => crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32);
      const oracle = (picture) => arnoldEncrypt(key, picture, ATTACK_SIZE);
      ciphertext = oracle(plain);
      result = breakArnold(oracle, ciphertext, ATTACK_SIZE);
      chosenNote = "Each pixel spells its own position, so this shows where every pixel went";
    } else {
      const key = await gcmKey();
      const oracle = (picture) => gcmEncrypt(key, picture);
      ciphertext = await oracle(plain);
      result = await attackGcm(oracle, ciphertext);
      chosenNote = "An all-black picture, encrypted under a fresh nonce";
    }
    const match = pixelMatch(plain, result.recovered);
    showInFrame("#attack-plain", square(plain, "Your photo"));
    showInFrame("#attack-cipher", square(ciphertext, "Your photo, encrypted"));
    showInFrame("#attack-chosen", square(result.chosenCipher, "The chosen picture, encrypted"), chosenNote);
    showInFrame("#attack-recovered", square(result.recovered, "What the attacker recovered"));
    const verdict = $("#attack-verdict");
    verdict.hidden = false;
    if (match > 0.99) {
      verdict.dataset.kind = "broken";
      verdict.textContent = `Broken: one chosen picture recovered ${(match * 100).toFixed(1)}% of your photo's pixels exactly, without the key.`;
    } else {
      verdict.dataset.kind = "strong";
      verdict.textContent = `Held: the same move recovered ${(match * 100).toFixed(2)}% of the pixels, which is chance. A fresh nonce means the chosen picture says nothing about yours.`;
    }
  } catch (error) {
    status(explain(error), "error");
  } finally {
    button.disabled = false;
  }
}

// ---------------------------------------------------------------- lab scorecard

async function loadLab() {
  try {
    const summary = await (await fetch("lab/summary.json")).json();
    const body = $("#lab-table tbody");
    for (const row of summary.results) {
      const tr = document.createElement("tr");
      const name = document.createElement("th");
      name.scope = "row";
      name.textContent = row.title;
      const family = document.createElement("span");
      family.className = "family";
      family.textContent = row.family;
      name.append(family);
      const verdict = document.createElement("td");
      const chip = document.createElement("span");
      chip.className = `verdict verdict-${row.verdict_slug}`;
      chip.textContent = row.verdict;
      verdict.append(chip);
      const why = document.createElement("td");
      why.textContent = row.headline;
      const stats = document.createElement("td");
      stats.className = "number";
      stats.textContent = `${row.statistics.passed} of ${row.statistics.judged}`;
      tr.append(name, verdict, why, stats);
      body.append(tr);
    }
    if (summary.forged["salamander-1"]) $("#forged-1").src = summary.forged["salamander-1"];
    if (summary.forged["salamander-2"]) $("#forged-2").src = summary.forged["salamander-2"];
  } catch {
    $("#lab-table tbody").innerHTML = "";
  }
}

// ---------------------------------------------------------------- wiring

function wireDrop(zone, input, onFile) {
  zone.addEventListener("dragover", (event) => {
    event.preventDefault();
    zone.dataset.over = "";
  });
  zone.addEventListener("dragleave", () => delete zone.dataset.over);
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    delete zone.dataset.over;
    const file = event.dataTransfer.files[0];
    if (file) onFile(file);
  });
  input.addEventListener("change", () => {
    if (input.files[0]) onFile(input.files[0]);
  });
}

function fillMicroprint() {
  const text = "IES1".repeat(600);
  for (const strip of document.querySelectorAll(".microprint")) strip.textContent = text;
}

// After one visit the page works offline (sw.js); say so once it is ready.
async function offlineReady() {
  if (!("serviceWorker" in navigator)) return;
  try {
    await navigator.serviceWorker.register("sw.js");
    await navigator.serviceWorker.ready;
    $("#offline-note").hidden = false;
  } catch {
    // A browser that refuses service workers still runs the demo online.
  }
}

async function start() {
  fillMicroprint();
  useScryptWorker();
  offlineReady();
  const heroBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("Image Encryption System")));
  await heroSeal(heroBytes, { engrave: true });

  wireDrop($("#photo-drop"), $("#photo-input"), async (file) => usePhoto(await readFile(file), file.name));
  $("#photo-sample").addEventListener("click", loadSample);
  $("#lock-suggest").addEventListener("click", suggestPassphrase);
  $("#lock-run").addEventListener("click", lock);
  $("#hide-run").addEventListener("click", hide);
  $("#open-run").addEventListener("click", openFile);
  $("#cover-input").addEventListener("change", () => {
    const file = $("#cover-input").files[0];
    if (file) for (const radio of document.querySelectorAll('input[name="cover"]')) radio.checked = false;
  });
  $("#cover-choices").addEventListener("change", () => {
    $("#cover-input").value = "";
  });
  $("#open-input").addEventListener("change", () => {
    const file = $("#open-input").files[0];
    state.openFile = file || null;
    if (file) {
      $("#open-source").textContent = file.name;
      $("#open-run").disabled = false;
    }
  });
  $("#attack-run").addEventListener("click", runAttack);
  $("#tamper-bit").addEventListener("click", () => tamper("bit"));
  $("#tamper-name").addEventListener("click", () => tamper("name"));
  $("#tamper-none").addEventListener("click", () => tamper("none"));
  await Promise.all([loadCovers(), loadLab()]);
}

start().catch((error) => status(explain(error), "error"));
