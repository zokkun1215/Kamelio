// kamelio Web PWA Service Worker (app-shell + immutable WASM/ONNX cache; never caches RPC/POST).
const CACHE_NAME = "kamelio-pwa-v2";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Never intercept node RPC endpoints, content-addressed object delivery, or node metadata.
  // (/obj/ responses carry their own immutable Cache-Control; the browser HTTP cache
  // handles them, so caching them again here would just duplicate encrypted bytes.)
  if (
    url.pathname.startsWith("/rpc") ||
    url.pathname.startsWith("/obj/") ||
    url.pathname.endsWith("/kamelio-node.json")
  ) {
    return;
  }
  // Network-first for HTML navigations so deploys are picked up immediately;
  // fallback to cache when offline.
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            void caches.open(CACHE_NAME).then((c) => c.put(req, copy));
          }
          return res;
        })
        .catch(() => caches.match(req).then((hit) => hit || caches.match("./"))),
    );
    return;
  }
  // Cache-first for versioned static assets (including content-hashed .wasm and immutable AI models).
  if (
    url.pathname.includes("/assets/") ||
    url.pathname.includes("/icons/") ||
    url.pathname.includes("/models/")
  ) {
    event.respondWith(
      caches.match(req).then(
        (hit) =>
          hit ||
          fetch(req).then((res) => {
            if (res.ok) {
              const copy = res.clone();
              void caches.open(CACHE_NAME).then((c) => c.put(req, copy));
            }
            return res;
          }),
      ),
    );
  }
});
