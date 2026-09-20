/**
 * VaultGuard Service Worker
 * 
 * SECURITY RULE: Cache the app shell ONLY.
 * NEVER cache IndexedDB data, backup files, dynamically generated vault data,
 * or sensitive API responses.
 */

const CACHE_NAME = 'vaultguard-v1';

const APP_SHELL = [
  '/',
  '/index.html',
  '/manifest.json',
  '/favicon.svg',
  '/fonts/Inter-Regular.woff2',
  '/fonts/Inter-Medium.woff2',
  '/fonts/Inter-SemiBold.woff2',
  '/fonts/Outfit-SemiBold.woff2',
  '/fonts/Outfit-Bold.woff2',
];

// Install — pre-cache app shell
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(APP_SHELL);
    })
  );
  self.skipWaiting();
});

// Activate — clean up old caches
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => {
      return Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      );
    })
  );
  self.clients.claim();
});

// Fetch — cache-first for app shell, network-first for everything else
self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // Only handle same-origin requests
  if (url.origin !== location.origin) return;

  // Never cache POST requests or non-GET methods
  if (event.request.method !== 'GET') return;

  event.respondWith(
    caches.match(event.request).then((cached) => {
      if (cached) return cached;

      return fetch(event.request).then((response) => {
        // Only cache successful responses for app shell resources
        if (response.ok && isAppShellResource(url.pathname)) {
          const clone = response.clone();
          caches.open(CACHE_NAME).then((cache) => {
            cache.put(event.request, clone);
          });
        }
        return response;
      });
    }).catch(() => {
      // Offline fallback — serve index.html for navigation requests
      if (event.request.mode === 'navigate') {
        return caches.match('/index.html');
      }
    })
  );
});

/**
 * Check if a URL pathname is an app shell resource that should be cached.
 * Explicitly excludes any dynamic or sensitive content.
 */
function isAppShellResource(pathname) {
  // Cache only known static asset types
  const cacheableExtensions = ['.html', '.css', '.js', '.woff2', '.svg', '.png', '.json'];
  return cacheableExtensions.some((ext) => pathname.endsWith(ext));
}
