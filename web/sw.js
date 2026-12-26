/* acmesh panel — 静态壳离线缓存（v0.1.87，规则 47）
 * 只允许缓存页面静态资源；所有 /api/* 一律走网络，绝不缓存任何业务数据或凭证。
 */
const CACHE = 'acmesh-shell-v1';
const SHELL = ['/', '/style.css', '/app.js', '/extras.js', '/assets/logo.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()).catch(() => {}));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // 网络优先：静态壳离线时回落缓存；接口、登录、导出、下载全部不拦截。
  const isShell = SHELL.includes(url.pathname);
  if (!isShell) return;
  e.respondWith(
    fetch(req).then((res) => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy)).catch(() => {});
      }
      return res;
    }).catch(() => caches.match(req).then((hit) => hit || Response.error())),
  );
});
