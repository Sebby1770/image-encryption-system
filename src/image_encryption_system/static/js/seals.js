// Inks every image's seal (templates/_seal.html) with guilloche line work
// drawn from the image's id, as it scrolls into view. The id is the stored
// ciphertext's name, so the seal reveals nothing about the picture while the
// owner, every recipient and every link visitor see the same one.
import { inkSeal } from "./guilloche.js";

async function seedFor(key) {
  const bytes = new TextEncoder().encode(`ies-seal/${key}`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function ink(svg) {
  if (svg.dataset.inked) return;
  svg.dataset.inked = "1";
  inkSeal(svg, await seedFor(svg.dataset.seal), { detail: svg.closest(".auth-seal") ? 1 : 0.55 });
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
