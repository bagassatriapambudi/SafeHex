<script lang="ts">
	import type { BinaryDiffReport, DiffRegion } from '../types/inspector';
	import { exportDiffAsJson, formatBytes, formatHexOffset } from '../utils/format';
	import { escapeBidiChars } from '../utils/riskRules';

	interface Props {
		primaryFile: File;
		diffReport: BinaryDiffReport | null;
		isComparing: boolean;
		onCompare: (fileA: File, fileB: File, maxScanBytes: number) => void;
		onRequestRange: (
			file: File,
			offset: number,
			length: number
		) => Promise<Uint8Array<ArrayBuffer>>;
		onJumpPrimaryOffset: (offset: number, length?: number, label?: string) => void;
	}

	interface DiffByteCell {
		col: number;
		hexA: string;
		hexB: string;
		asciiA: string;
		asciiB: string;
		state: 'same' | 'mod' | 'only-a' | 'only-b' | 'empty';
	}

	interface DiffRowView {
		offsetLabel: string;
		cells: DiffByteCell[];
	}

	let {
		primaryFile,
		diffReport,
		isComparing,
		onCompare,
		onRequestRange,
		onJumpPrimaryOffset
	}: Props = $props();

	let customFileA = $state<File | null>(null);
	let fileB = $state<File | null>(null);
	let maxScanBytes = $state(64 * 1024 * 1024);
	let selectedRegionIdx = $state(-1);
	let regionLimit = $state(100);
	let windowBytesA = $state<Uint8Array<ArrayBuffer> | null>(null);
	let windowBytesB = $state<Uint8Array<ArrayBuffer> | null>(null);
	let windowStart = $state(0);
	let windowLoading = $state(false);
	let windowSeq = 0;

	let fileAInputEl = $state<HTMLInputElement | null>(null);
	let fileBInputEl = $state<HTMLInputElement | null>(null);

	let activeFileA = $derived(customFileA ?? primaryFile);
	let safeNameA = $derived(escapeBidiChars(activeFileA.name));
	let safeNameB = $derived(fileB ? escapeBidiChars(fileB.name) : '');
	let isFileAWorkspace = $derived(activeFileA === primaryFile);

	let diffPercent = $derived.by(() => {
		if (!diffReport || diffReport.comparedBytes === 0) return 0;
		return (diffReport.differingBytes / diffReport.comparedBytes) * 100;
	});

	let visibleRegions = $derived(
		diffReport
			? diffReport.regions.slice(0, regionLimit).map((region, idx) => ({
					region,
					idx,
					previewA: region.sampleA
						.slice(0, 8)
						.map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
						.join(' '),
					previewB: region.sampleB
						.slice(0, 8)
						.map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
						.join(' ')
				}))
			: []
	);

	let activeRegion = $derived<DiffRegion | null>(
		diffReport && selectedRegionIdx >= 0 && selectedRegionIdx < diffReport.regions.length
			? diffReport.regions[selectedRegionIdx]
			: null
	);

	let sideBySideRows = $derived.by<DiffRowView[]>(() => {
		if (!windowBytesA || !windowBytesB) return [];
		const maxLen = Math.max(windowBytesA.length, windowBytesB.length);
		const rowCount = Math.ceil(maxLen / 16);
		const rows: DiffRowView[] = [];

		for (let r = 0; r < rowCount; r++) {
			const rowOff = windowStart + r * 16;
			const cells: DiffByteCell[] = [];
			for (let c = 0; c < 16; c++) {
				const idx = r * 16 + c;
				const hasA = idx < windowBytesA.length;
				const hasB = idx < windowBytesB.length;
				const bA = hasA ? windowBytesA[idx] : 0;
				const bB = hasB ? windowBytesB[idx] : 0;

				let state: DiffByteCell['state'] = 'empty';
				if (hasA && hasB) state = bA === bB ? 'same' : 'mod';
				else if (hasA) state = 'only-a';
				else if (hasB) state = 'only-b';

				cells.push({
					col: c,
					hexA: hasA ? bA.toString(16).toUpperCase().padStart(2, '0') : '  ',
					hexB: hasB ? bB.toString(16).toUpperCase().padStart(2, '0') : '  ',
					asciiA: hasA ? (bA >= 0x20 && bA <= 0x7e ? String.fromCharCode(bA) : '.') : ' ',
					asciiB: hasB ? (bB >= 0x20 && bB <= 0x7e ? String.fromCharCode(bB) : '.') : ' ',
					state
				});
			}
			rows.push({
				offsetLabel: formatHexOffset(rowOff, 8),
				cells
			});
		}
		return rows;
	});

	async function loadWindow(offset: number) {
		if (!fileB) return;
		const aligned = Math.max(0, Math.floor(offset / 16) * 16);
		const seq = ++windowSeq;
		windowLoading = true;
		windowStart = aligned;
		try {
			const [a, b] = await Promise.all([
				aligned < activeFileA.size
					? onRequestRange(activeFileA, aligned, Math.min(256, activeFileA.size - aligned))
					: Promise.resolve(new Uint8Array(new ArrayBuffer(0))),
				aligned < fileB.size
					? onRequestRange(fileB, aligned, Math.min(256, fileB.size - aligned))
					: Promise.resolve(new Uint8Array(new ArrayBuffer(0)))
			]);
			if (seq !== windowSeq) return;
			windowBytesA = a;
			windowBytesB = b;
		} catch {
			if (seq === windowSeq) {
				windowBytesA = null;
				windowBytesB = null;
			}
		} finally {
			if (seq === windowSeq) windowLoading = false;
		}
	}

	function selectRegion(idx: number) {
		if (!diffReport || idx < 0 || idx >= diffReport.regions.length) return;
		selectedRegionIdx = idx;
		void loadWindow(diffReport.regions[idx].offset);
	}

	function stepRegion(delta: number) {
		if (!diffReport || diffReport.regions.length === 0) return;
		const len = diffReport.regions.length;
		const next = selectedRegionIdx < 0 ? 0 : (selectedRegionIdx + delta + len) % len;
		selectRegion(next);
	}

	function handleRun() {
		if (!fileB || isComparing) return;
		selectedRegionIdx = -1;
		windowBytesA = null;
		windowBytesB = null;
		regionLimit = 100;
		onCompare(activeFileA, fileB, maxScanBytes);
	}

	function handleSwap() {
		if (!fileB) return;
		const prevA = activeFileA;
		customFileA = fileB;
		fileB = prevA;
		selectedRegionIdx = -1;
		windowBytesA = null;
		windowBytesB = null;
	}

	function pickFileA(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const f = input.files?.[0];
		if (f) {
			customFileA = f;
			windowBytesA = null;
			windowBytesB = null;
		}
		input.value = '';
	}

	function pickFileB(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const f = input.files?.[0];
		if (f) {
			fileB = f;
			windowBytesA = null;
			windowBytesB = null;
			selectedRegionIdx = -1;
		}
		input.value = '';
	}

	function cellBg(state: DiffByteCell['state']): string {
		if (state === 'mod') return 'bg-amber-200 text-slate-950 font-semibold';
		if (state === 'only-a') return 'bg-rose-100 text-rose-900 font-semibold';
		if (state === 'only-b') return 'bg-emerald-100 text-emerald-900 font-semibold';
		return 'text-slate-600';
	}

	function kindBadge(kind: DiffRegion['kind']): { label: string; cls: string } {
		if (kind === 'modified') return { label: 'Modified', cls: 'bg-amber-100 text-amber-800' };
		if (kind === 'added-b') return { label: 'Only in B', cls: 'bg-emerald-100 text-emerald-800' };
		return { label: 'Only in A', cls: 'bg-rose-100 text-rose-800' };
	}

	$effect(() => {
		if (diffReport && diffReport.regions.length > 0 && selectedRegionIdx === -1) {
			selectedRegionIdx = 0;
			void loadWindow(diffReport.regions[0].offset);
		}
	});
</script>

<input bind:this={fileAInputEl} type="file" onchange={pickFileA} class="hidden" />
<input bind:this={fileBInputEl} type="file" onchange={pickFileB} class="hidden" />

<div class="space-y-4">
	<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
		<div class="grid grid-cols-1 gap-3 md:grid-cols-[1fr_auto_1fr]">
			<div class="rounded-xl border border-slate-200 bg-slate-50/70 p-3">
				<div class="flex items-center justify-between gap-2">
					<span class="text-[11px] font-bold tracking-wide text-slate-500 uppercase">File A</span>
					<button
						type="button"
						onclick={() => fileAInputEl?.click()}
						class="cursor-pointer text-[11px] font-semibold text-indigo-600 hover:underline"
					>
						Change
					</button>
				</div>
				<p class="mt-1 truncate font-mono text-xs font-semibold text-slate-900" title={safeNameA}>
					{safeNameA}
				</p>
				<p class="mt-0.5 text-[11px] text-slate-500 tabular-nums">
					{formatBytes(activeFileA.size)} ({activeFileA.size.toLocaleString()} B)
					{#if isFileAWorkspace}
						· active workspace file
					{/if}
				</p>
			</div>

			<div class="flex items-center justify-center">
				<button
					type="button"
					disabled={!fileB || isComparing}
					onclick={handleSwap}
					title="Swap File A and File B"
					class="cursor-pointer rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
				>
					⇄ Swap
				</button>
			</div>

			<div class="rounded-xl border border-slate-200 bg-slate-50/70 p-3">
				<div class="flex items-center justify-between gap-2">
					<span class="text-[11px] font-bold tracking-wide text-slate-500 uppercase">File B</span>
					<button
						type="button"
						onclick={() => fileBInputEl?.click()}
						class="cursor-pointer text-[11px] font-semibold text-indigo-600 hover:underline"
					>
						{fileB ? 'Change' : 'Choose File B'}
					</button>
				</div>
				{#if fileB}
					<p class="mt-1 truncate font-mono text-xs font-semibold text-slate-900" title={safeNameB}>
						{safeNameB}
					</p>
					<p class="mt-0.5 text-[11px] text-slate-500 tabular-nums">
						{formatBytes(fileB.size)} ({fileB.size.toLocaleString()} B)
					</p>
				{:else}
					<p class="mt-1 text-xs text-slate-400">Select a second file to compare byte-by-byte.</p>
				{/if}
			</div>
		</div>

		<div class="mt-3 flex flex-wrap items-center justify-between gap-2">
			<div class="flex flex-wrap items-center gap-2">
				<label for="diff-cap-select" class="text-xs font-medium text-slate-600">Scan limit:</label>
				<select
					id="diff-cap-select"
					bind:value={maxScanBytes}
					class="rounded-xl border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-indigo-500 focus:outline-none"
				>
					<option value={16 * 1024 * 1024}>First 16 MiB</option>
					<option value={64 * 1024 * 1024}>First 64 MiB</option>
					<option value={256 * 1024 * 1024}>First 256 MiB</option>
					<option value={0}>Full files (streaming)</option>
				</select>
			</div>

			<div class="flex flex-wrap items-center gap-2">
				{#if diffReport}
					<button
						type="button"
						onclick={() => diffReport && exportDiffAsJson(diffReport)}
						class="cursor-pointer rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
					>
						Export Diff JSON
					</button>
				{/if}
				<button
					type="button"
					disabled={!fileB || isComparing}
					onclick={handleRun}
					class="cursor-pointer rounded-xl bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-40"
				>
					{isComparing ? 'Comparing...' : 'Run Binary Diff'}
				</button>
			</div>
		</div>
	</section>

	{#if diffReport}
		<div class="grid grid-cols-2 gap-3 lg:grid-cols-4">
			<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
				<div class="text-[11px] font-semibold text-slate-500">Differing Bytes</div>
				<div class="mt-1 text-lg font-bold text-slate-900 tabular-nums">
					{diffReport.differingBytes.toLocaleString()}
				</div>
				<p class="mt-0.5 text-[11px] text-slate-500 tabular-nums">
					{diffPercent.toFixed(2)}% of {formatBytes(
						diffReport.comparedBytes
					)}{diffReport.scanTruncated ? ' (capped)' : ''}
				</p>
			</div>
			<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
				<div class="text-[11px] font-semibold text-slate-500">Size Delta (B − A)</div>
				<div class="mt-1 text-lg font-bold text-slate-900 tabular-nums">
					{diffReport.sizeDiff === 0
						? 'Equal'
						: `${diffReport.sizeDiff > 0 ? '+' : '−'}${formatBytes(Math.abs(diffReport.sizeDiff))}`}
				</div>
				<p class="mt-0.5 text-[11px] text-slate-500 tabular-nums">
					{diffReport.sizeDiff.toLocaleString()} bytes
				</p>
			</div>
			<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
				<div class="text-[11px] font-semibold text-slate-500">Diff Regions</div>
				<div class="mt-1 text-lg font-bold text-slate-900 tabular-nums">
					{diffReport.totalRegionsDetected.toLocaleString()}
				</div>
				<p class="mt-0.5 text-[11px] text-slate-500">
					{diffReport.regionsTruncated
						? `Showing first ${diffReport.regions.length}`
						: 'Contiguous byte runs'}
				</p>
			</div>
			<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
				<div class="text-[11px] font-semibold text-slate-500">Identical Prefix</div>
				<div class="mt-1 text-lg font-bold text-slate-900 tabular-nums">
					{formatBytes(diffReport.identicalPrefixBytes)}
				</div>
				<p class="mt-0.5 font-mono text-[11px] text-slate-500">
					First diff @ 0x{formatHexOffset(diffReport.identicalPrefixBytes, 4)}
				</p>
			</div>
		</div>

		{#if diffReport.differingBytes === 0 && !diffReport.scanTruncated}
			<div
				class="rounded-2xl border border-emerald-200 bg-emerald-50/70 p-6 text-center text-xs font-medium text-emerald-800"
			>
				Both files are byte-for-byte identical ({formatBytes(diffReport.maxLength)}).
			</div>
		{:else if diffReport.regions.length > 0}
			<div class="grid grid-cols-1 gap-4 xl:grid-cols-[340px_1fr]">
				<section class="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
					<div
						class="flex items-center justify-between border-b border-slate-200 bg-slate-50/70 px-3.5 py-2.5"
					>
						<h3 class="text-xs font-bold text-slate-700">Diff Regions</h3>
						<div class="flex items-center gap-1">
							<button
								type="button"
								onclick={() => stepRegion(-1)}
								class="cursor-pointer rounded-lg border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
							>
								Prev
							</button>
							<button
								type="button"
								onclick={() => stepRegion(1)}
								class="cursor-pointer rounded-lg border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
							>
								Next
							</button>
						</div>
					</div>
					<ul class="max-h-104 divide-y divide-slate-100 overflow-y-auto">
						{#each visibleRegions as item (item.region.offset)}
							<li>
								<button
									type="button"
									onclick={() => selectRegion(item.idx)}
									class="w-full cursor-pointer px-3.5 py-2.5 text-left text-xs transition {selectedRegionIdx ===
									item.idx
										? 'bg-indigo-50/80 ring-1 ring-indigo-300 ring-inset'
										: 'hover:bg-slate-50'}"
								>
									<div class="flex items-center justify-between gap-2">
										<span class="font-mono font-semibold text-slate-900">
											0x{formatHexOffset(item.region.offset, 6)}
										</span>
										<span
											class="rounded px-1.5 py-0.5 text-[10px] font-semibold {kindBadge(
												item.region.kind
											).cls}"
										>
											{kindBadge(item.region.kind).label} · {item.region.length.toLocaleString()} B
										</span>
									</div>
									<div class="mt-1 space-y-0.5 font-mono text-[10px] text-slate-500">
										<div class="truncate">A: {item.previewA || '—'}</div>
										<div class="truncate">B: {item.previewB || '—'}</div>
									</div>
								</button>
							</li>
						{/each}
					</ul>
					{#if diffReport.regions.length > regionLimit}
						<div class="border-t border-slate-200 p-2 text-center">
							<button
								type="button"
								onclick={() => (regionLimit += 100)}
								class="cursor-pointer rounded-lg border border-slate-200 px-3 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
							>
								Load 100 more
							</button>
						</div>
					{/if}
				</section>

				<section class="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
					<div
						class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/70 px-3.5 py-2.5"
					>
						<div class="text-xs font-bold text-slate-700">
							Side-by-Side Hex Window (0x{formatHexOffset(windowStart, 8)})
						</div>
						{#if activeRegion && isFileAWorkspace}
							<button
								type="button"
								onclick={() =>
									activeRegion &&
									onJumpPrimaryOffset(
										activeRegion.offset,
										activeRegion.length,
										`Diff (${activeRegion.kind})`
									)}
								class="cursor-pointer rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100"
							>
								Open A in Hex Inspector
							</button>
						{/if}
					</div>

					{#if windowLoading}
						<div class="p-8 text-center text-xs text-slate-400">Loading byte slices...</div>
					{:else if sideBySideRows.length > 0}
						<div class="overflow-x-auto">
							<table class="w-full min-w-205 font-mono text-[11px]">
								<thead class="border-b border-slate-200 bg-slate-50 text-[10px] text-slate-500">
									<tr>
										<th class="px-2.5 py-1.5 text-left">Offset</th>
										<th class="px-2.5 py-1.5 text-left">File A (Hex)</th>
										<th class="px-2.5 py-1.5 text-left">File B (Hex)</th>
										<th class="px-2.5 py-1.5 text-left">ASCII A / B</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-slate-50">
									{#each sideBySideRows as row (row.offsetLabel)}
										<tr class="hover:bg-slate-50/60">
											<td class="px-2.5 py-1 text-slate-400 select-none">{row.offsetLabel}</td>
											<td class="px-2.5 py-1 whitespace-nowrap">
												<div class="inline-flex gap-0.5">
													{#each row.cells as cell (cell.col)}
														<span
															class="inline-block w-4.5 rounded-xs text-center {cellBg(
																cell.state
															)} {cell.col === 7 ? 'mr-1' : ''}"
														>
															{cell.hexA}
														</span>
													{/each}
												</div>
											</td>
											<td class="px-2.5 py-1 whitespace-nowrap">
												<div class="inline-flex gap-0.5">
													{#each row.cells as cell (cell.col)}
														<span
															class="inline-block w-4.5 rounded-xs text-center {cellBg(
																cell.state
															)} {cell.col === 7 ? 'mr-1' : ''}"
														>
															{cell.hexB}
														</span>
													{/each}
												</div>
											</td>
											<td class="px-2.5 py-1 whitespace-nowrap">
												<div class="flex flex-col leading-tight">
													<span class="text-slate-700">
														{row.cells.map((c) => c.asciiA).join('')}
													</span>
													<span class="text-slate-400">
														{row.cells.map((c) => c.asciiB).join('')}
													</span>
												</div>
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</section>
			</div>
		{/if}
	{/if}
</div>
