// The public site's service worker: after one visit the page and its demo work
// with the network off, which is the plainest proof that nothing is uploaded.
//
// scripts/build_site.py replaces VERSION (a hash of every file in the build)
// and the PRECACHE list, so each deploy installs a fresh cache and removes the
// old one. Files not precached (other covers, the full lab report) are cached
// the first time they are fetched. Only this site's own GET requests are
// handled; nothing else passes through here.
const VERSION = "dev";
const PRECACHE = [/* PRECACHE */];
const CACHE = `ies-site-${VERSION}`;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(PRECACHE))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key.startsWith("ies-site-") && key !== CACHE).map((key) => caches.delete(key))),
      )
      .then(() => self.clients.claim()),
  );
});

async function respond(request) {
  const cache = await caches.open(CACHE);
  const hit = await cache.match(request, { ignoreSearch: true });
  if (hit) return hit;
  try {
    const response = await fetch(request);
    if (response.ok && response.type === "basic") await cache.put(request, response.clone());
    return response;
  } catch (error) {
    if (request.mode === "navigate") {
      const page = await cache.match("index.html");
      if (page) return page;
    }
    throw error;
  }
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) return;
  event.respondWith(respond(request));
});
