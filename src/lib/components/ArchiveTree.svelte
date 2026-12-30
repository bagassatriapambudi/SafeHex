<script lang="ts">
	import type { ArchiveEntry, RiskSeverity } from '../types/inspector';
	import { formatBytes, formatHexOffset, severityMeta, zipMethodName } from '../utils/format';
	import { escapeBidiChars, findBidiControlChars } from '../utils/riskRules';

	interface Props {
		entries: ArchiveEntry[];
		totalUncompressedSize: number;
		onJumpOffset: (offset: number) => void;
		onRequestExtract: (entry: ArchiveEntry) => void;
	}

	let { entries, totalUncompressedSize, onJumpOffset, onRequestExtract }: Props = $props();

	type FilterMode = 'all' | 'flagged' | 'files' | 'encrypted';
	type SortKey = 'index' | 'name' | 'size' | 'ratio' | 'risk';

	const RISK_RANK: Record<RiskSeverity, number> = {
		critical: 4,
		high: 3,
		medium: 2,
		info: 1
	};

	let search = $state('');
	let filterMode = $state<FilterMode>('all');
	let sortKey = $state<SortKey>('index');
	let sortAsc = $state(true);
	let displayLimit = $state(200);

	let flaggedCount = $derived(entries.filter((e) => e.risks.length > 0).length);
	let encryptedCount = $derived(entries.filter((e) => e.encrypted).length);

	let filteredEntries = $derived.by(() => {
		const q = search.trim().toLowerCase();
		const list = entries.filter((entry) => {
			if (filterMode === 'flagged' && entry.risks.length === 0) return false;
			if (filterMode === 'files' && entry.isDirectory) return false;
			if (filterMode === 'encrypted' && !entry.encrypted) return false;
			if (q && !entry.name.toLowerCase().includes(q)) return false;
			return true;
		});

		const dir = sortAsc ? 1 : -1;
		return list.sort((a, b) => {
			switch (sortKey) {
				case 'name':
					return a.name.localeCompare(b.name) * dir;
				case 'size':
					return (a.uncompressedSize - b.uncompressedSize) * dir;
				case 'ratio':
					return (a.compressionRatio - b.compressionRatio) * dir;
				case 'risk': {
					const ra = a.risks[0] ? RISK_RANK[a.risks[0]] : 0;
					const rb = b.risks[0] ? RISK_RANK[b.risks[0]] : 0;
					return (ra - rb) * dir;
				}
				default:
					return (a.index - b.index) * dir;
			}
		});
	});

	let visibleEntriesView = $derived(
		filteredEntries.slice(0, displayLimit).map((entry) => {
			const topRisk = entry.risks[0];
			return {
				entry,
				topRiskMeta: topRisk ? severityMeta(topRisk) : null,
				allRisksTitle: entry.risks.map((r) => r.toUpperCase()).join(', '),
				displayName: escapeBidiChars(entry.name),
				hasBidi: findBidiControlChars(entry.name).length > 0,
				crcHex: (entry.crc32 >>> 0).toString(16).toUpperCase().padStart(8, '0')
			};
		})
	);

	function toggleSort(key: SortKey) {
		if (sortKey === key) {
			sortAsc = !sortAsc;
		} else {
			sortKey = key;
			sortAsc = key === 'index' || key === 'name';
		}
	}
</script>

<div class="rounded-xl border border-slate-200 bg-white">
	<div class="space-y-3 border-b border-slate-200 p-4">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div>
				<h2 class="text-sm font-semibold text-slate-900">
					Archive Contents (Zero-Extract Central Directory)
				</h2>
				<p class="text-xs text-slate-500">
					{entries.length.toLocaleString()} entries · {formatBytes(totalUncompressedSize)} declared uncompressed
					· read safely without decompressing payloads.
				</p>
			</div>

			<div class="flex flex-wrap gap-1.5">
				{#each [['all', `All (${entries.length})`], ['flagged', `Flagged (${flaggedCount})`], ['files', 'Files Only'], ['encrypted', `Encrypted (${encryptedCount})`]] as [mode, label] (mode)}
					<button
						type="button"
						onclick={() => {
							filterMode = mode as FilterMode;
							displayLimit = 200;
						}}
						class="rounded-lg px-2.5 py-1 text-xs font-medium transition {filterMode === mode
							? 'bg-slate-900 text-white'
							: 'bg-slate-100 text-slate-600 hover:bg-slate-200'}"
					>
						{label}
					</button>
				{/each}
			</div>
		</div>

		<input
			type="text"
			bind:value={search}
			oninput={() => (displayLimit = 200)}
			placeholder="Filter entry paths (e.g. .exe, vbaProject, ../)..."
			class="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none"
		/>
	</div>

	<div class="overflow-x-auto">
		<table class="w-full min-w-195 text-left text-xs">
			<thead class="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600">
				<tr>
					<th class="px-3 py-2">
						<button type="button" onclick={() => toggleSort('index')} class="hover:text-slate-900">
							# {sortKey === 'index' ? (sortAsc ? '↑' : '↓') : ''}
						</button>
					</th>
					<th class="px-3 py-2">
						<button type="button" onclick={() => toggleSort('name')} class="hover:text-slate-900">
							Entry Path {sortKey === 'name' ? (sortAsc ? '↑' : '↓') : ''}
						</button>
					</th>
					<th class="px-3 py-2">Method</th>
					<th class="px-3 py-2 text-right">
						<button type="button" onclick={() => toggleSort('size')} class="hover:text-slate-900">
							Size {sortKey === 'size' ? (sortAsc ? '↑' : '↓') : ''}
						</button>
					</th>
					<th class="px-3 py-2 text-right">
						<button type="button" onclick={() => toggleSort('ratio')} class="hover:text-slate-900">
							Ratio {sortKey === 'ratio' ? (sortAsc ? '↑' : '↓') : ''}
						</button>
					</th>
					<th class="px-3 py-2">CRC-32</th>
					<th class="px-3 py-2">
						<button type="button" onclick={() => toggleSort('risk')} class="hover:text-slate-900">
							Flags {sortKey === 'risk' ? (sortAsc ? '↑' : '↓') : ''}
						</button>
					</th>
					<th class="px-3 py-2 text-right">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100">
				{#if visibleEntriesView.length === 0}
					<tr>
						<td colspan="8" class="px-4 py-8 text-center text-slate-400">
							No archive entries match your filter.
						</td>
					</tr>
				{:else}
					{#each visibleEntriesView as item (item.entry.index)}
						<tr class="hover:bg-slate-50/80">
							<td class="px-3 py-2 font-mono text-[11px] text-slate-400">
								{item.entry.index + 1}
							</td>
							<td class="max-w-xs px-3 py-2">
								<span
									class="flex items-center gap-1.5 font-mono text-slate-900 {item.entry.isDirectory
										? 'font-semibold text-indigo-700'
										: ''}"
									title={item.displayName}
								>
									{#if item.entry.isDirectory}
										<svg
											class="h-3.5 w-3.5 shrink-0 text-indigo-600"
											viewBox="0 0 20 20"
											fill="currentColor"
											aria-hidden="true"
										>
											<path
												d="M2 5.5A1.5 1.5 0 013.5 4h3.379a1.5 1.5 0 011.06.44l1.122 1.12a.5.5 0 00.353.146H16.5A1.5 1.5 0 0118 7.207V14.5a1.5 1.5 0 01-1.5 1.5h-13A1.5 1.5 0 012 14.5v-9z"
											/>
										</svg>
									{/if}
									<span class="truncate">{item.displayName}</span>
								</span>
								<span class="text-[10px] text-slate-400">{item.entry.lastModified}</span>
							</td>
							<td class="px-3 py-2 text-slate-600">
								{item.entry.isDirectory ? 'Dir' : zipMethodName(item.entry.method)}
							</td>
							<td class="px-3 py-2 text-right font-mono text-slate-700">
								{#if item.entry.isDirectory}
									—
								{:else}
									<div>{formatBytes(item.entry.uncompressedSize)}</div>
									<div class="text-[10px] text-slate-400">
										{formatBytes(item.entry.compressedSize)} packed
									</div>
								{/if}
							</td>
							<td
								class="px-3 py-2 text-right font-mono {item.entry.compressionRatio >= 100
									? 'font-semibold text-red-600'
									: 'text-slate-600'}"
							>
								{item.entry.isDirectory ? '—' : `${item.entry.compressionRatio.toFixed(1)}:1`}
							</td>
							<td class="px-3 py-2 font-mono text-[11px] text-slate-500">
								{item.entry.isDirectory ? '—' : item.crcHex}
							</td>
							<td class="px-3 py-2">
								<div class="flex flex-wrap gap-1">
									{#if item.entry.encrypted}
										<span
											class="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-medium text-slate-700"
										>
											Locked
										</span>
									{/if}
									{#if item.hasBidi}
										<span
											class="rounded bg-red-100 px-1.5 py-0.5 text-[10px] font-medium text-red-800"
											title="Contains hidden Unicode BiDi control characters"
										>
											BiDi
										</span>
									{/if}
									{#if item.topRiskMeta}
										<span
											class="rounded px-1.5 py-0.5 text-[10px] font-medium {item.topRiskMeta
												.badgeClass}"
											title={item.allRisksTitle}
										>
											{item.topRiskMeta.label}
										</span>
									{/if}
									{#if !item.entry.encrypted && !item.topRiskMeta && !item.hasBidi}
										<span class="text-[10px] text-slate-300">—</span>
									{/if}
								</div>
							</td>
							<td class="px-3 py-2 text-right">
								<div class="inline-flex items-center gap-1">
									<button
										type="button"
										onclick={() => onJumpOffset(item.entry.localHeaderOffset)}
										title="Jump to local header at 0x{formatHexOffset(
											item.entry.localHeaderOffset
										)}"
										class="rounded-md border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
									>
										Hex
									</button>
									<button
										type="button"
										disabled={item.entry.isDirectory || item.entry.encrypted}
										onclick={() => onRequestExtract(item.entry)}
										class="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-700 hover:bg-indigo-100 disabled:cursor-not-allowed disabled:border-slate-200 disabled:bg-slate-50 disabled:text-slate-300"
									>
										Extract
									</button>
								</div>
							</td>
						</tr>
					{/each}
				{/if}
			</tbody>
		</table>
	</div>

	{#if filteredEntries.length > displayLimit}
		<div
			class="flex items-center justify-between border-t border-slate-200 px-4 py-2.5 text-xs text-slate-500"
		>
			<span>
				Showing {visibleEntriesView.length.toLocaleString()} of {filteredEntries.length.toLocaleString()}
			</span>
			<div class="flex gap-2">
				<button
					type="button"
					onclick={() => (displayLimit += 200)}
					class="rounded-lg border border-slate-200 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100"
				>
					Load 200 more
				</button>
				{#if filteredEntries.length <= 2000}
					<button
						type="button"
						onclick={() => (displayLimit = filteredEntries.length)}
						class="rounded-lg bg-slate-900 px-2.5 py-1 font-medium text-white hover:bg-slate-800"
					>
						Show all
					</button>
				{/if}
			</div>
		</div>
	{/if}
</div>
