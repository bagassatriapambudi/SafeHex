<script lang="ts">
	import type { ExtractedString } from '../types/inspector';
	import { formatHexOffset } from '../utils/format';

	interface Props {
		strings: ExtractedString[];
		truncated: boolean;
		hasRun: boolean;
		isScanning: boolean;
		onExtract: (minLength: number, maxBytes: number, maxResults: number) => void;
		onJumpOffset: (offset: number) => void;
	}

	let { strings, truncated, hasRun, isScanning, onExtract, onJumpOffset }: Props = $props();

	let minLength = $state(5);
	let scanLimitMb = $state(8);
	let search = $state('');
	let tagFilter = $state<'all' | 'url' | 'email' | 'ip' | 'path'>('all');
	let encFilter = $state<'all' | 'ascii' | 'utf16le'>('all');
	let displayLimit = $state(200);
	let copiedAll = $state(false);
	let copiedKey = $state<string | null>(null);

	let tagCounts = $derived.by(() => {
		const counts = { url: 0, email: 0, ip: 0, path: 0 };
		for (const s of strings) {
			if (s.tag) counts[s.tag]++;
		}
		return counts;
	});

	let filteredStrings = $derived.by(() => {
		const q = search.trim().toLowerCase();
		return strings.filter((s) => {
			if (tagFilter !== 'all' && s.tag !== tagFilter) return false;
			if (encFilter !== 'all' && s.encoding !== encFilter) return false;
			if (q && !s.value.toLowerCase().includes(q)) return false;
			return true;
		});
	});

	let visibleStringsView = $derived(
		filteredStrings.slice(0, displayLimit).map((item) => {
			const displayedBytes = item.encoding === 'ascii' ? item.value.length : item.value.length * 2;
			return {
				item,
				key: `${item.offset}-${item.encoding}`,
				isTruncatedValue: item.length > displayedBytes
			};
		})
	);

	function runExtract() {
		displayLimit = 200;
		onExtract(minLength, scanLimitMb * 1024 * 1024, 3000);
	}

	async function copyOne(item: ExtractedString, key: string) {
		await navigator.clipboard.writeText(item.value);
		copiedKey = key;
		setTimeout(() => {
			if (copiedKey === key) copiedKey = null;
		}, 1200);
	}

	async function copyAllFiltered() {
		const text = filteredStrings
			.map((s) => `0x${formatHexOffset(s.offset)}\t${s.encoding}\t${s.value}`)
			.join('\n');
		await navigator.clipboard.writeText(text);
		copiedAll = true;
		setTimeout(() => (copiedAll = false), 1500);
	}

	function tagClass(tag: ExtractedString['tag']): string {
		switch (tag) {
			case 'url':
				return 'bg-indigo-100 text-indigo-700';
			case 'email':
				return 'bg-emerald-100 text-emerald-700';
			case 'ip':
				return 'bg-amber-100 text-amber-800';
			case 'path':
				return 'bg-orange-100 text-orange-800';
			default:
				return '';
		}
	}
</script>

<div class="rounded-xl border border-slate-200 bg-white">
	<div class="space-y-3 border-b border-slate-200 p-4">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 class="text-sm font-semibold text-slate-900">
					String Extractor (ASCII &amp; UTF-16LE)
				</h2>
				<p class="text-xs text-slate-500">
					Finds printable sequences and highlights URLs, emails, IPv4 addresses, and file paths.
				</p>
			</div>

			<div class="flex flex-wrap items-center gap-2 text-xs">
				<label class="inline-flex items-center gap-1.5 text-slate-600">
					<span>Min len</span>
					<input
						type="number"
						min={3}
						max={32}
						bind:value={minLength}
						class="w-14 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-center text-xs text-slate-900"
					/>
				</label>
				<label class="inline-flex items-center gap-1.5 text-slate-600">
					<span>Scan</span>
					<select
						bind:value={scanLimitMb}
						class="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-xs text-slate-900"
					>
						<option value={4}>First 4 MiB</option>
						<option value={8}>First 8 MiB</option>
						<option value={16}>First 16 MiB</option>
						<option value={32}>First 32 MiB</option>
					</select>
				</label>
				<button
					type="button"
					onclick={runExtract}
					disabled={isScanning}
					class="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
				>
					{isScanning ? 'Extracting...' : hasRun ? 'Re-scan' : 'Extract Strings'}
				</button>
			</div>
		</div>

		{#if hasRun}
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex flex-wrap gap-1.5">
					{#each [['all', `All (${strings.length})`], ['url', `URL (${tagCounts.url})`], ['email', `Email (${tagCounts.email})`], ['ip', `IP (${tagCounts.ip})`], ['path', `Path (${tagCounts.path})`]] as [tag, label] (tag)}
						<button
							type="button"
							onclick={() => {
								tagFilter = tag as typeof tagFilter;
								displayLimit = 200;
							}}
							class="rounded-lg px-2.5 py-1 text-xs font-medium transition {tagFilter === tag
								? 'bg-slate-900 text-white'
								: 'bg-slate-100 text-slate-600 hover:bg-slate-200'}"
						>
							{label}
						</button>
					{/each}
				</div>

				<div class="flex items-center gap-2">
					<select
						bind:value={encFilter}
						aria-label="Filter encoding"
						class="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-xs text-slate-700"
					>
						<option value="all">ASCII + UTF-16LE</option>
						<option value="ascii">ASCII only</option>
						<option value="utf16le">UTF-16LE only</option>
					</select>
					<button
						type="button"
						disabled={filteredStrings.length === 0}
						onclick={copyAllFiltered}
						class="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-40"
					>
						{copiedAll ? 'Copied!' : 'Copy Filtered'}
					</button>
				</div>
			</div>

			<input
				type="text"
				bind:value={search}
				oninput={() => (displayLimit = 200)}
				placeholder="Search extracted strings..."
				class="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none"
			/>

			{#if truncated}
				<p class="text-[11px] text-amber-700">
					Results capped by scan limit or max count (3,000 strings) to keep memory responsive.
				</p>
			{/if}
		{/if}
	</div>

	{#if !hasRun}
		<div class="px-4 py-12 text-center text-xs text-slate-400">
			Click <strong>Extract Strings</strong> to scan printable text safely in the background Web Worker.
		</div>
	{:else if visibleStringsView.length === 0}
		<div class="px-4 py-10 text-center text-xs text-slate-400">
			No strings match the current filter.
		</div>
	{:else}
		<ul class="divide-y divide-slate-100">
			{#each visibleStringsView as row (row.key)}
				<li
					class="flex flex-wrap items-start justify-between gap-3 px-4 py-2 text-xs hover:bg-slate-50/70"
				>
					<div class="min-w-0 flex-1">
						<div class="mb-0.5 flex flex-wrap items-center gap-1.5">
							<span class="font-mono text-[11px] text-slate-400">
								0x{formatHexOffset(row.item.offset)}
							</span>
							<span
								class="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500 uppercase"
							>
								{row.item.encoding}
							</span>
							{#if row.item.tag}
								<span
									class="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase {tagClass(
										row.item.tag
									)}"
								>
									{row.item.tag}
								</span>
							{/if}
							{#if row.isTruncatedValue}
								<span
									class="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500"
									title="Full string length is {row.item.length} bytes; preview capped at 512 chars"
								>
									{row.item.length} B (preview 512)
								</span>
							{/if}
						</div>
						<p class="font-mono break-all text-slate-800">{row.item.value}</p>
					</div>

					<div class="flex shrink-0 items-center gap-1">
						<button
							type="button"
							onclick={() => copyOne(row.item, row.key)}
							class="rounded-md border border-slate-200 px-2 py-1 text-[11px] text-slate-600 hover:bg-slate-100"
						>
							{copiedKey === row.key ? 'Copied' : 'Copy'}
						</button>
						<button
							type="button"
							onclick={() => onJumpOffset(row.item.offset)}
							class="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-700 hover:bg-indigo-100"
						>
							Hex
						</button>
					</div>
				</li>
			{/each}
		</ul>

		{#if filteredStrings.length > displayLimit}
			<div
				class="flex items-center justify-between border-t border-slate-200 px-4 py-2.5 text-xs text-slate-500"
			>
				<span>
					Showing {visibleStringsView.length.toLocaleString()} of {filteredStrings.length.toLocaleString()}
				</span>
				<button
					type="button"
					onclick={() => (displayLimit += 200)}
					class="rounded-lg border border-slate-200 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100"
				>
					Load 200 more
				</button>
			</div>
		{/if}
	{/if}
</div>
