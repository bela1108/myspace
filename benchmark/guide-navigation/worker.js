const cacheName = 'paper-guide-offline-v1';

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(cacheName);
    await cache.add('/local-index');
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.mode !== 'navigate' || !url.pathname.startsWith('/guide/')) return;
  event.respondWith((async () => {
    await fetch('/policy/' + url.searchParams.get('token'), {cache:'no-store'});
    try {
      const response = await fetch(event.request);
      if (response.ok) return response;
    } catch {
      // A failed upstream connection also uses the installed local index.
    }
    const cache = await caches.open(cacheName);
    return await cache.match('/local-index');
  })());
});
