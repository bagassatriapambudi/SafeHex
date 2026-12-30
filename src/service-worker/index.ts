import { version } from '$app/env';
import { assets, immutable, prerendered } from '$app/manifest';
import { resolve } from '$app/paths';
import { self } from '$app/service-worker';

const CACHE_NAME = `safehex-static-${version}`;
const BASE_HREF = `${self.location.origin}${resolve('/').replace(/\/?$/, '/')}`;

function toAssetPath(path: string): string {
	return new URL(path.replace(/^\.?\//, ''), BASE_HREF).pathname;
}

const STATIC_ASSETS = Array.from(
	new Set([...immutable, ...assets].map((entry) => toAssetPath(entry.path)))
);
const PRERENDERED_PATHS = prerendered.map((entry) => toAssetPath(entry.path));
const PRECACHE_URLS = Array.from(new Set([...STATIC_ASSETS, ...PRERENDERED_PATHS]));
const STATIC_ASSET_SET = new Set(STATIC_ASSETS);

self.addEventListener('install', (event) => {
	event.waitUntil(
		(async () => {
			const cache = await caches.open(CACHE_NAME);
			await cache.addAll(PRECACHE_URLS);
			await self.skipWaiting();
		})()
	);
});

self.addEventListener('activate', (event) => {
	event.waitUntil(
		(async () => {
			const keys = await caches.keys();
			await Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)));
			await self.clients.claim();
		})()
	);
});

self.addEventListener('fetch', (event) => {
	const req = event.request;
	if (req.method !== 'GET') return;

	const url = new URL(req.url);
	if (url.origin !== self.location.origin) return;
	if (url.pathname.startsWith('/@')) return; // Bypass Vite dev internals

	// Cache-first for versioned SvelteKit build assets and static files
	if (STATIC_ASSET_SET.has(url.pathname)) {
		event.respondWith(
			(async () => {
				const cache = await caches.open(CACHE_NAME);
				const cached = await cache.match(req);
				if (cached) return cached;
				const fresh = await fetch(req);
				if (fresh.status === 200) {
					await cache.put(req, fresh.clone());
				}
				return fresh;
			})()
		);
		return;
	}

	// Network-first with offline fallback for SPA HTML navigations
	if (req.mode === 'navigate') {
		event.respondWith(
			(async () => {
				const cache = await caches.open(CACHE_NAME);
				try {
					const fresh = await fetch(req);
					if (fresh.status === 200) {
						await cache.put(req, fresh.clone());
					}
					return fresh;
				} catch {
					return (await cache.match(req)) ?? (await cache.match(resolve('/'))) ?? Response.error();
				}
			})()
		);
	}
});
