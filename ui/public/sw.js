// kamelio Web PWA Service Worker (app-shell + immutable WASM/ONNX cache; never caches RPC/POST).
// ビルドごとにキャッシュ名を変える(scripts/stamp-sw.mjs が BUILD_ID を刻印する)。
// ただし内容ハッシュ付きの /assets/ は ASSET_CACHE にビルドをまたいで残し、activate で
// 今回のビルドに無いものだけ消す(大きな wasm/ONNX を更新のたびに取り直さない)。
const BUILD_ID = "__KAMELIO_BUILD_ID__";
const CACHE_NAME = `kamelio-pwa-${BUILD_ID}`;
const ASSET_CACHE = "kamelio-assets-v1";
// 現行ビルドの /assets/ 配下(スコープからの相対パス)。stamp-sw.mjs が一覧を埋める。
const ASSET_FILES = new Set(/*__KAMELIO_ASSET_FILES__*/[]);
const SHARE_CACHE = "kamelio-share-inbox";
const SHARE_MAX_FILES = 4;
const SHARE_MAX_FILE_BYTES = 12 * 1024 * 1024;
const SHARE_MAX_ENTRIES = 48;
const SHARE_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
// manifest.webmanifest の share_target が受け付ける画像だけに限る。
const SHARE_ALLOWED_TYPES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp"]);

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((c) =>
        Promise.all(
          ["./", "./theme-init.js"].map((path) =>
            // 初回描画前のテーマ適用はオフラインでも効くよう app shell と一緒に持つ。
            c.add(new Request(path, { cache: "reload" })).catch(() => undefined),
          ),
        ),
      )
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((k) => k !== CACHE_NAME && k !== ASSET_CACHE && k !== SHARE_CACHE)
          .map((k) => caches.delete(k)),
      );
      // 内容ハッシュ付きアセットは現行ビルドに載っているものだけ残す
      // (古いハッシュのファイルが更新のたびに溜まり続けないようにする)。
      // Keep current and previous build assets so old tabs can load lazy chunks.
      try {
        const cache = await caches.open(ASSET_CACHE);
        const manifestKey = new URL("__asset-manifest__", self.registration.scope).href;
        let previous = [];
        try {
          const prevRes = await cache.match(manifestKey);
          if (prevRes) {
            const parsed = await prevRes.json();
            if (Array.isArray(parsed)) {
              previous = parsed.filter((x) => typeof x === "string");
            }
          }
        } catch {
          // ignore missing/corrupt previous manifest
        }
        const keep = new Set([...ASSET_FILES, ...previous]);
        const reqs = await cache.keys();
        await Promise.all(
          reqs.map((req) => {
            const rel = scopeRelativePath(req.url);
            if (rel && rel.startsWith("assets/") && !keep.has(rel)) {
              return cache.delete(req);
            }
            return undefined;
          }),
        );
        await cache.put(
          new Request(manifestKey),
          new Response(JSON.stringify([...ASSET_FILES]), {
            headers: { "content-type": "application/json" },
          }),
        );
      } catch {
        // キャッシュを整理できなくても配信自体は続ける
      }
      await self.clients.claim();
    })(),
  );
});

function shareBase() {
  return new URL("./", self.registration.scope).href;
}

/** スコープからの相対パス(先頭スラッシュなし)。スコープ外なら null。 */
function scopeRelativePath(rawUrl) {
  try {
    const basePath = new URL("./", self.registration.scope).pathname;
    const path = new URL(rawUrl).pathname;
    return path.startsWith(basePath) ? path.slice(basePath.length) : null;
  } catch {
    return null;
  }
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
        .filter(
          (f) =>
            typeof f.type === "string" && SHARE_ALLOWED_TYPES.has(f.type.toLowerCase()),
        )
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
    const site = req.headers.get("sec-fetch-site");
    if (site && site !== "same-origin" && site !== "none") {
      event.respondWith(
        new Response("Forbidden", {
          status: 403,
          headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" },
        }),
      );
      return;
    }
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
  if (relPath === "theme-init.js") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            event.waitUntil(
              caches
                .open(CACHE_NAME)
                .then((c) => c.put(req, copy))
                .catch(() => undefined),
            );
          }
          return res;
        })
        .catch(async () => {
          const cache = await caches.open(CACHE_NAME);
          return (await cache.match(req)) || Response.error();
        }),
    );
    return;
  }
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            event.waitUntil(
              caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => undefined),
            );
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
  // /assets/ は内容ハッシュ付きなので、ビルドをまたいで ASSET_CACHE を使い回す。
  if (scopeRelativePath(url.href)?.startsWith("assets/")) {
    event.respondWith(
      caches.open(ASSET_CACHE).then((cache) =>
        cache.match(req).then(
          (hit) =>
            hit ||
            fetch(req).then((res) => {
              if (res.ok) {
                const copy = res.clone();
                event.waitUntil(cache.put(req, copy).catch(() => undefined));
              }
              return res;
            }),
        ),
      ),
    );
    return;
  }
  if (url.pathname.includes("/icons/") || url.pathname.includes("/models/")) {
    event.respondWith(
      caches.open(CACHE_NAME).then((cache) =>
        cache.match(req).then(
          (hit) =>
            hit ||
            fetch(req).then((res) => {
              if (res.ok) {
                const copy = res.clone();
                event.waitUntil(cache.put(req, copy).catch(() => undefined));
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
