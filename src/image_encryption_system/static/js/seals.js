// Inks every image's seal (templates/_seal.html) with guilloche line work
// drawn from the image's id, as it scrolls into view. The id is the stored
// ciphertext's name, so the seal reveals nothing about the picture while the
// owner, every recipient and every link visitor see the same one.
import { inkSeal } from "./guilloche.js";

// The server sends SHA-256("ies-seal/" + id) as hex (web._seal_seed).
function seedFor(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function ink(svg) {
  if (svg.dataset.inked) return;
  svg.dataset.inked = "1";
  inkSeal(svg, seedFor(svg.dataset.seal), { detail: svg.closest(".auth-seal") ? 1 : 0.55 });
}

const seals = document.querySelectorAll("svg.seal[data-seal]");
if ("IntersectionObserver" in window) {
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        observer.unobserve(entry.target);
        ink(entry.target);
      }
    },
    { rootMargin: "200px" },
  );
  for (const svg of seals) observer.observe(svg);
} else {
  for (const svg of seals) ink(svg);
}
