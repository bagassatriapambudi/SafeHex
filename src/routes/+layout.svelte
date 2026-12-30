<script lang="ts">
	import './layout.css';
	import favicon from '#lib/assets/Logo.webp';
	import type { LayoutProps } from './$types';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	let { children }: LayoutProps = $props();

	function normalizePath(path: string): string {
		return path.replace(/\/+$/, '');
	}

	let isHome = $derived(normalizePath(page.url.pathname) === normalizePath(resolve('/')));
	let isAbout = $derived(normalizePath(page.url.pathname) === normalizePath(resolve('/about')));
	let isOnline = $state(true);
	let offlineReady = $state(false);

	$effect(() => {
		isOnline = navigator.onLine;
		const handleOnline = () => (isOnline = true);
		const handleOffline = () => (isOnline = false);
		window.addEventListener('online', handleOnline);
		window.addEventListener('offline', handleOffline);

		if ('serviceWorker' in navigator) {
			void navigator.serviceWorker.ready.then(() => {
				offlineReady = true;
			});
		}

		return () => {
			window.removeEventListener('online', handleOnline);
			window.removeEventListener('offline', handleOffline);
		};
	});
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	<title>SafeHex — Client-Side Binary &amp; Archive Inspector</title>
</svelte:head>

<div class="flex min-h-screen flex-col bg-slate-50/70 text-slate-900">
	<header class="sticky top-0 z-40 border-b border-slate-200/80 bg-white/85 backdrop-blur-md">
		<nav
			class="mx-auto flex h-16 max-w-7xl items-center justify-between gap-2 px-4 sm:gap-3 sm:px-6"
		>
			<a
				href={resolve('/')}
				class="group flex shrink-0 items-center gap-2 text-slate-900 transition"
			>
				<span class="text-base font-bold tracking-tight">SafeHex</span>
				<span
					title="Original files are never modified. Single-entry extraction and report exports are opt-in and local."
					class="hidden rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] font-semibold text-indigo-600 ring-1 ring-indigo-600/15 ring-inset sm:inline-block"
				>
					Read-Only
				</span>
			</a>

			<div class="flex shrink-0 items-center gap-2 sm:gap-3">
				{#if !isOnline}
					<div
						role="status"
						aria-live="polite"
						title="You are offline. SafeHex continues to run locally from browser cache."
						class="flex items-center gap-1.5 text-[11px] font-medium text-amber-700"
					>
						<span class="h-2 w-2 shrink-0 rounded-full bg-amber-500"></span>
						<span class="sm:hidden">Offline</span>
						<span class="hidden sm:inline">Offline mode</span>
					</div>
					<span class="h-4 w-px bg-slate-200" aria-hidden="true"></span>
				{:else if offlineReady}
					<div
						role="status"
						aria-live="polite"
						title="Cached for offline use. All file inspection runs locally in your browser."
						class="hidden items-center gap-1.5 text-[11px] font-medium text-slate-500 sm:flex"
					>
						<span class="h-2 w-2 shrink-0 rounded-full bg-emerald-500"></span>
						<span>Offline ready</span>
					</div>
					<span class="hidden h-4 w-px bg-slate-200 sm:inline-block" aria-hidden="true"></span>
				{/if}

				<div class="flex items-center gap-1 sm:gap-1.5">
					<a
						href={resolve('/')}
						aria-current={isHome ? 'page' : undefined}
						class="rounded-lg px-2.5 py-1.5 text-xs font-medium transition sm:px-3.5 sm:text-sm {isHome
							? 'bg-slate-900 text-white shadow-sm'
							: 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'}"
					>
						Inspector
					</a>
					<a
						href={resolve('/about')}
						aria-current={isAbout ? 'page' : undefined}
						class="rounded-lg px-2.5 py-1.5 text-xs font-medium transition sm:px-3.5 sm:text-sm {isAbout
							? 'bg-slate-900 text-white shadow-sm'
							: 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'}"
					>
						About
					</a>
				</div>
			</div>
		</nav>
	</header>

	<main class="flex-1">
		{@render children()}
	</main>
</div>
