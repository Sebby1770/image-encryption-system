// Guilloche rosettes: the fine interlaced line work printed on banknotes,
// drawn from bytes. Each band is one wavy closed curve, redrawn many times
// with a small turn between copies; the overlaps make the woven pattern.
// The same bytes always draw the same seal.

const SVG = "http://www.w3.org/2000/svg";
const TAU = Math.PI * 2;

// A small deterministic stream of numbers in [0, 1) from the seed bytes.
function numbers(seed) {
  let state = 0x9e3779b9;
  for (const byte of seed) state = Math.imul(state ^ byte, 0x85ebca6b) ^ (state >>> 13);
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 2 ** 32;
  };
}

// The seal's layers for a seed. Rings are a wavy circle redrawn with a small
// turn between copies (the rope edge and the inner band); trochoids are
// spirograph curves whose loops cross into lace (the two inks interlace).
export function design(seed) {
  const next = numbers(seed);
  const pick = (low, high) => low + Math.floor(next() * (high - low + 1));
  const trochoid = (ink, scale, copies, width, [lowR, highR] = [11, 19], [lowr, highr] = [4, 8]) => {
    let R = pick(lowR, highR);
    const r = pick(lowr, highr);
    if (R % r === 0) R += 1;
    return { kind: "trochoid", ink, R, r, pen: 0.62 + next() * 0.33, scale, copies, width, spin: next() * TAU };
  };
  return [
    { kind: "ring", ink: "green", radius: 0.95, wave: 0.022, lobes: pick(54, 78), drift: 0, copies: 4, phase: next() * TAU, width: 0.09 },
    trochoid("green", 0.86, 3, 0.11),
    trochoid("violet", 0.66, 3, 0.11),
    { kind: "ring", ink: "brass", radius: 0.34, wave: 0.075, lobes: pick(8, 14), drift: pick(2, 4), copies: pick(9, 12), phase: next() * TAU, width: 0.07 },
    trochoid("green", 0.2, 5, 0.1, [7, 11], [2, 4]),
  ];
}

function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}

function point(x, y, first) {
  return `${first ? "M" : "L"}${(50 + 50 * x).toFixed(2)} ${(50 + 50 * y).toFixed(2)}`;
}

function ringPath(layer, copy, steps) {
  const turn = (TAU / layer.lobes) * (copy / layer.copies);
  let d = "";
  for (let i = 0; i <= steps; i += 1) {
    const t = (i / steps) * TAU;
    const r =
      layer.radius +
      layer.wave * Math.sin(layer.lobes * (t + turn) + layer.phase) +
      layer.wave * 0.35 * Math.sin(layer.drift * t);
    d += point(r * Math.cos(t), r * Math.sin(t), i === 0);
  }
  return `${d}Z`;
}

function trochoidPath(layer, copy, steps) {
  const { R, r, pen, scale } = layer;
  const turns = r / gcd(R, r);
  const d0 = pen * r;
  const norm = scale / (R - r + d0);
  const offset = layer.spin + (TAU * copy) / (layer.copies * (R / gcd(R, r)) * 2);
  const total = Math.round(steps * turns);
  let d = "";
  for (let i = 0; i <= total; i += 1) {
    const t = (i / total) * TAU * turns;
    const x = (R - r) * Math.cos(t) + d0 * Math.cos(((R - r) / r) * t);
    const y = (R - r) * Math.sin(t) - d0 * Math.sin(((R - r) / r) * t);
    const c = Math.cos(offset);
    const s = Math.sin(offset);
    d += point(norm * (x * c - y * s), norm * (x * s + y * c), i === 0);
  }
  return d;
}

// Draw the rosette for `seed` (bytes) into `host`, replacing what is there.
// With { engrave: true } the lines draw themselves in once.
export function drawRosette(host, seed, { engrave = false, detail = 1 } = {}) {
  const spec = design(seed);
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 100 100");
  svg.setAttribute("class", "rosette");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  const steps = Math.round(240 * detail);
  const add = (d, ink, width) => {
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", d);
    path.setAttribute("class", `ink-${ink}`);
    path.setAttribute("stroke-width", String(width));
    path.setAttribute("pathLength", "1");
    svg.append(path);
    return path;
  };
  // Widths are in viewBox units (the seal is 100 wide): about 0.5px at 480px.
  const paths = [];
  for (const layer of spec) {
    for (let copy = 0; copy < layer.copies; copy += 1) {
      const d = layer.kind === "ring" ? ringPath(layer, copy, steps * 2) : trochoidPath(layer, copy, steps);
      paths.push(add(d, layer.ink, layer.width));
    }
  }
  host.replaceChildren(svg);
  if (engrave && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    paths.forEach((path, index) => {
      path.style.animationDelay = `${(index % 40) * 18}ms`;
    });
    let running = paths.length;
    svg.addEventListener("animationend", () => {
      running -= 1;
      if (running === 0) svg.classList.remove("drawing");
    });
    svg.classList.add("drawing");
  }
  return svg;
}
