const CACHE_NAME = 'env-manager-v6';
const APP_ASSETS = [
  './',
  './index.html',
  './app.css',
  './app.mjs',
  './env-data.mjs',
  './vault-data.mjs',
  './vault.mjs',
  './sync.mjs',
  './manifest.webmanifest',
  './icon.svg',
  './env.example',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(
        APP_ASSETS.map((asset) => new URL(asset, self.registration.scope)),
      ))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)),
      ))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET')
    return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin)
    return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE_NAME);

    const templatePath = new URL('./env.example', self.registration.scope).pathname;
    if (url.pathname === templatePath) {
      try {
        const response = await fetch(request);
        if (response.ok)
          await cache.put(request, response.clone());
        return response;
      } catch {
        const cached = await cache.match(request);
        if (cached)
          return cached;
        throw new Error('The local environment template is unavailable.');
      }
    }

    const cached = await cache.match(request);
    if (cached)
      return cached;

    return fetch(request);
  })());
});
