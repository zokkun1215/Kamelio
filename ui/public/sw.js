// kamelio Web PWA Service Worker (app-shell + immutable WASM/ONNX cache; never caches RPC/POST).
// ビルドごとにキャッシュ名を変える(scripts/stamp-sw.mjs が BUILD_ID を刻印する)。
// 古いキャッシュは activate で消すので、内容ハッシュ付きアセットの旧版が溜まり続けない。
const BUILD_ID = "__KAMELIO_BUILD_ID__";
const CACHE_NAME = `kamelio-pwa-${BUILD_ID}`;
const SHARE_CACHE = "kamelio-share-inbox";
const SHARE_MAX_FILES = 4;
const SHARE_MAX_FILE_BYTES = 12 * 1024 * 1024;
const SHARE_MAX_ENTRIES = 48;
const SHARE_MAX_TOTAL_BYTES = 64 * 1024 * 1024;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((c) => c.add(new Request("./", { cache: "reload" })).catch(() => undefined))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k !== CACHE_NAME && k !== SHARE_CACHE)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

function shareBase() {
  return new URL("./", self.registration.scope).href;
}

// Web Share Target (POST multipart): 共有された本文・URL・画像を Cache Storage に置き、
// HashRouter の `/compose?share=<token>` へ 303 で飛ばす。アプリ側が取り出して投稿画面に入れる。
async function handleShareTarget(request) {
  let form = null;
  try {
    form = await request.formData();
  } catch {
    // 壊れたフォームは通常の投稿画面へ
  }
  const text = form ? String(form.get("text") || "") : "";
  const url = form ? String(form.get("url") || "") : "";
  const title = form ? String(form.get("title") || "") : "";
  const rawFiles = form
    ? form
        .getAll("media")
        .filter((f) => typeof File !== "undefined" && f instanceof File)
        .filter((f) => f.size > 0 && f.size <= SHARE_MAX_FILE_BYTES)
        .slice(0, SHARE_MAX_FILES)
    : [];
  const token = (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`)
    .replace(/[^0-9a-zA-Z-]/g, "")
    .slice(0, 48);
  const base = shareBase();
  try {
    const cache = await caches.open(SHARE_CACHE);
    // 前回の共有が取り出されずに残っていても件数・合計容量を抑え、トークン単位で丸ごと掃除する。
    const existing = await cache.keys();
    const tokenOrder = [];
    const byToken = new Map();
    for (const k of existing) {
      const m = new URL(k.url).pathname.match(/\/__share\/([^/]+)\//);
      const tok = m ? m[1] : k.url;
      if (!byToken.has(tok)) {
        tokenOrder.push(tok);
        byToken.set(tok, []);
      }
      byToken.get(tok).push(k);
    }
    let entryCount = existing.length;
    const incomingBytes = rawFiles.reduce((acc, f) => acc + f.size, 0);
    let totalBytes = 0;
    for (const k of existing) {
      const res = await cache.match(k);
      const len = Number(res?.headers.get("content-length") || 0);
      if (Number.isFinite(len) && len > 0) totalBytes += len;
    }
    while (
      tokenOrder.length > 0 &&
      (entryCount > SHARE_MAX_ENTRIES - 6 || totalBytes + incomingBytes > SHARE_MAX_TOTAL_BYTES)
    ) {
      const oldTok = tokenOrder.shift();
      const oldKeys = byToken.get(oldTok) || [];
      for (const oldKey of oldKeys) {
        const res = await cache.match(oldKey);
        const len = Number(res?.headers.get("content-length") || 0);
        if (Number.isFinite(len) && len > 0) totalBytes = Math.max(0, totalBytes - len);
        await cache.delete(oldKey);
        entryCount = Math.max(0, entryCount - 1);
      }
    }
    const meta = {
      text: text.slice(0, 2000),
      url: url.slice(0, 2000),
      title: title.slice(0, 300),
      files: rawFiles.map((f) => ({
        name: f.name || "shared-image",
        type: f.type || "application/octet-stream",
      })),
    };
    const metaBody = JSON.stringify(meta);
    await cache.put(
      new Request(new URL(`__share/${token}/meta`, base).href),
      new Response(metaBody, {
        headers: {
          "content-type": "application/json",
          "content-length": String(new Blob([metaBody]).size),
        },
      }),
    );
    for (let i = 0; i < rawFiles.length; i += 1) {
      const f = rawFiles[i];
      await cache.put(
        new Request(new URL(`__share/${token}/file/${i}`, base).href),
        new Response(f, {
          headers: {
            "content-type": f.type || "application/octet-stream",
            "content-length": String(f.size),
          },
        }),
      );
    }
  } catch {
    // キャッシュ不可でも本文だけは投稿画面へ渡せるようにする(URL のハッシュに載せる)
    const q = new URLSearchParams();
    if (text) q.set("text", text.slice(0, 2000));
    if (url) q.set("url", url.slice(0, 2000));
    const suffix = q.toString() ? `?${q.toString()}` : "";
    return Response.redirect(new URL(`./#/compose${suffix}`, base).href, 303);
  }
  return Response.redirect(
    new URL(`./#/compose?share=${encodeURIComponent(token)}`, base).href,
    303,
  );
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (
    url.origin === self.location.origin &&
    req.method === "POST" &&
    req.mode === "navigate" &&
    url.pathname.endsWith("/share-target")
  ) {
    event.respondWith(handleShareTarget(req));
    return;
  }
  if (req.method !== "GET") return;
  if (url.origin !== self.location.origin) return;
  // Never intercept node RPC endpoints, content-addressed object delivery, or node metadata.
  // (/obj/ responses carry their own immutable Cache-Control; the browser HTTP cache
  // handles them, so caching them again here would just duplicate encrypted bytes.)
  const basePath = new URL(shareBase()).pathname;
  const relPath = url.pathname.startsWith(basePath) ? url.pathname.slice(basePath.length) : url.pathname.replace(/^\//, "");
  if (
    relPath === "rpc" ||
    relPath.startsWith("rpc/") ||
    relPath.startsWith("obj/") ||
    url.pathname.startsWith("/rpc") ||
    url.pathname.startsWith("/obj/") ||
    url.pathname.endsWith("/kamelio-node.json") ||
    url.pathname.endsWith("/node-info")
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
        .catch(async () => {
          const cache = await caches.open(CACHE_NAME);
          const hit = (await cache.match(req)) || (await cache.match("./"));
          return (
            hit ||
            new Response("オフラインのためページを読み込めませんでした。接続後に再読み込みしてください。", {
              status: 503,
              headers: { "content-type": "text/plain; charset=utf-8" },
            })
          );
        }),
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
      caches.open(CACHE_NAME).then((cache) =>
        cache.match(req).then(
          (hit) =>
            hit ||
            fetch(req).then((res) => {
              if (res.ok) {
                const copy = res.clone();
                void cache.put(req, copy);
              }
              return res;
            }),
        ),
      ),
    );
  }
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const path =
    typeof data.path === "string" && data.path.startsWith("/") && !data.path.startsWith("//")
      ? data.path
      : "/notifications";
  event.waitUntil(
    (async () => {
      const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const client of clients) {
        if (new URL(client.url).origin !== self.location.origin) continue;
        await client.focus();
        client.postMessage({ type: "kamelio-navigate", path });
        return;
      }
      if (self.clients.openWindow) {
        await self.clients.openWindow(new URL(`#${path}`, shareBase()).href);
      }
    })(),
  );
});
