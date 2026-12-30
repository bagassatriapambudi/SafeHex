<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import type { HexBookmark, HexHighlightRange } from '../types/inspector';
	import { formatHexOffset, parseOffsetInput } from '../utils/format';

	interface Props {
		file: File;
		selectedOffset: number;
		jumpRequest: { offset: number; seq: number } | null;
		searchMatches: number[];
		activeMatchOffset: number | null;
		patternLength: number;
		highlightRange?: HexHighlightRange | null;
		bookmarks: HexBookmark[];
		onSelectOffset: (offset: number) => void;
		onClearHighlight?: () => void;
		onRequestRange: (offset: number, length: number) => Promise<Uint8Array<ArrayBuffer>>;
	}

	interface HexCell {
		col: number;
		absOff: number;
		inBounds: boolean;
		hex: string;
		ascii: string;
		cssClass: string;
		title: string;
		shadowStyle: string;
		isMidGap: boolean;
	}

	interface HexRowView {
		rowIdx: number;
		offsetLabel: string;
		cells: HexCell[];
	}

	let {
		file,
		selectedOffset,
		jumpRequest,
		searchMatches,
		activeMatchOffset,
		patternLength,
		highlightRange = null,
		bookmarks,
		onSelectOffset,
		onClearHighlight,
		onRequestRange
	}: Props = $props();

	const BYTES_PER_ROW = 16;
	const ROW_HEIGHT = 24;
	const PAGE_BYTES = 4096; // 256 rows per cached slice
	const MAX_CACHED_PAGES = 128;
	const MAX_SCROLL_HEIGHT = 10_000_000; // Prevents browser DOM height clipping on multi-GB files
	const OVERSCAN = 4;
	const COLS = Array.from({ length: BYTES_PER_ROW }, (_, i) => i);

	let scrollEl = $state<HTMLDivElement | null>(null);
	let scrollTop = $state(0);
	let viewportHeight = $state(480);
	let jumpInput = $state('');
	let jumpError = $state('');
	let uppercaseHex = $state(true);

	let cachedForFile: File | null = null;
	const pageCache = new SvelteMap<number, Uint8Array<ArrayBuffer>>();
	const inFlight = new SvelteSet<number>();
	const pageOrder: number[] = [];

	function touchPage(page: number) {
		const idx = pageOrder.indexOf(page);
		if (idx !== -1) pageOrder.splice(idx, 1);
		pageOrder.push(page);
	}

	let totalRows = $derived(Math.max(1, Math.ceil(file.size / BYTES_PER_ROW)));
	let rawHeight = $derived(totalRows * ROW_HEIGHT);
	let virtualHeight = $derived(Math.min(rawHeight, MAX_SCROLL_HEIGHT));
	let offsetWidth = $derived(
		Math.max(8, Math.ceil(Math.max(1, file.size).toString(16).length / 2) * 2)
	);
	let visibleCount = $derived(Math.max(1, Math.ceil(viewportHeight / ROW_HEIGHT)));

	let firstRow = $derived.by(() => {
		if (totalRows <= visibleCount) return 0;
		if (rawHeight <= MAX_SCROLL_HEIGHT) {
			return Math.max(0, Math.min(totalRows - visibleCount, Math.floor(scrollTop / ROW_HEIGHT)));
		}
		const maxScroll = Math.max(1, virtualHeight - viewportHeight);
		const ratio = Math.max(0, Math.min(1, scrollTop / maxScroll));
		return Math.floor(ratio * (totalRows - visibleCount));
	});

	let startRow = $derived(Math.max(0, firstRow - OVERSCAN));
	let endRow = $derived(Math.min(totalRows, firstRow + visibleCount + OVERSCAN));

	let bookmarkMap = $derived.by(() => {
		const map = new SvelteMap<number, HexBookmark[]>();
		for (const bm of bookmarks) {
			const list = map.get(bm.offset);
			if (list) list.push(bm);
			else map.set(bm.offset, [bm]);
		}
		return map;
	});

	function bookmarkUnderlineStyle(bms: HexBookmark[] | undefined): string {
		if (!bms || bms.length === 0) return '';
		if (bms.length === 1) {
			return `box-shadow: inset 0 -2px 0 ${bms[0].color};`;
		}
		const step = 100 / bms.length;
		const stops = bms
			.map(
				(bm, i) =>
					`${bm.color} ${(i * step).toFixed(1)}%, ${bm.color} ${((i + 1) * step).toFixed(1)}%`
			)
			.join(', ');
		return `background-image: linear-gradient(to right, ${stops}); background-repeat: no-repeat; background-position: bottom; background-size: 100% 2px;`;
	}

	let visibleMatchSet = $derived.by(() => {
		const offsets: number[] = [];
		if (patternLength > 0 && searchMatches.length > 0) {
			const minOff = startRow * BYTES_PER_ROW - patternLength;
			const maxOff = endRow * BYTES_PER_ROW;
			for (const matchOffset of searchMatches) {
				if (matchOffset < minOff || matchOffset >= maxOff) continue;
				for (let k = 0; k < patternLength; k++) {
					offsets.push(matchOffset + k);
				}
			}
		}
		return new SvelteSet<number>(offsets);
	});

	function resetCacheIfNeeded(activeFile: File): boolean {
		if (cachedForFile !== activeFile) {
			cachedForFile = activeFile;
			pageCache.clear();
			inFlight.clear();
			pageOrder.length = 0;
			scrollTop = 0;
			if (scrollEl) scrollEl.scrollTop = 0;
			return true;
		}
		return false;
	}

	function ensurePages(activeFile: File, startOffset: number, endOffset: number) {
		const firstPage = Math.floor(startOffset / PAGE_BYTES);
		const lastPage = Math.floor(Math.max(startOffset, endOffset - 1) / PAGE_BYTES);

		for (let p = firstPage; p <= lastPage; p++) {
			if (pageCache.has(p)) {
				touchPage(p);
				continue;
			}
			if (inFlight.has(p)) continue;
			const pageStart = p * PAGE_BYTES;
			if (pageStart >= activeFile.size) continue;

			inFlight.add(p);
			onRequestRange(pageStart, Math.min(PAGE_BYTES, activeFile.size - pageStart))
				.then((bytes) => {
					if (cachedForFile !== activeFile) return;
					if (!pageCache.has(p) && pageCache.size >= MAX_CACHED_PAGES) {
						const lru = pageOrder.shift();
						if (lru !== undefined) pageCache.delete(lru);
					}
					pageCache.set(p, bytes);
					touchPage(p);
				})
				.catch(() => {
					// Transient read errors keep cells as ".."
				})
				.finally(() => {
					if (cachedForFile === activeFile) {
						inFlight.delete(p);
					}
				});
		}
	}

	function readByte(absOffset: number): number | null {
		if (absOffset < 0 || absOffset >= file.size) return null;
		const page = pageCache.get(Math.floor(absOffset / PAGE_BYTES));
		if (!page) return null;
		const idx = absOffset % PAGE_BYTES;
		return idx < page.length ? page[idx] : null;
	}

	function formatByte(val: number): string {
		const hex = val.toString(16).padStart(2, '0');
		return uppercaseHex ? hex.toUpperCase() : hex;
	}

	function scrollToRow(targetRow: number) {
		if (!scrollEl) return;
		const clampedRow = Math.max(0, Math.min(totalRows - 1, targetRow));
		if (rawHeight <= MAX_SCROLL_HEIGHT) {
			const topY = clampedRow * ROW_HEIGHT;
			const bottomY = topY + ROW_HEIGHT;
			if (topY < scrollEl.scrollTop) {
				scrollEl.scrollTop = Math.max(0, topY - ROW_HEIGHT * 2);
			} else if (bottomY > scrollEl.scrollTop + viewportHeight) {
				scrollEl.scrollTop = Math.max(0, bottomY - viewportHeight + ROW_HEIGHT * 2);
			}
		} else {
			const maxRow = Math.max(1, totalRows - visibleCount);
			const ratio = Math.max(0, Math.min(1, clampedRow / maxRow));
			scrollEl.scrollTop = ratio * Math.max(0, virtualHeight - viewportHeight);
		}
		scrollTop = scrollEl.scrollTop;
	}

	$effect(() => {
		const activeFile = file;
		const currentStart = startRow * BYTES_PER_ROW;
		const currentEnd = Math.min(activeFile.size, endRow * BYTES_PER_ROW);
		const initialEnd = Math.min(activeFile.size, (visibleCount + OVERSCAN) * BYTES_PER_ROW);

		untrack(() => {
			if (resetCacheIfNeeded(activeFile)) {
				ensurePages(activeFile, 0, initialEnd);
			} else {
				ensurePages(activeFile, currentStart, currentEnd);
			}
		});
	});

	$effect(() => {
		const el = scrollEl;
		if (!el) return;
		const ro = new ResizeObserver((entries) => {
			for (const entry of entries) {
				viewportHeight = Math.max(160, Math.floor(entry.contentRect.height));
			}
		});
		ro.observe(el);
		return () => ro.disconnect();
	});

	$effect(() => {
		if (!jumpRequest || file.size === 0) return;
		const safeOff = Math.max(0, Math.min(file.size - 1, Math.floor(jumpRequest.offset)));
		untrack(() => scrollToRow(Math.floor(safeOff / BYTES_PER_ROW)));
	});

	function handleScroll() {
		if (!scrollEl) return;
		scrollTop = scrollEl.scrollTop;
	}

	function handleJumpSubmit(event: SubmitEvent) {
		event.preventDefault();
		const parsed = parseOffsetInput(jumpInput);
		if (parsed === null || parsed >= file.size) {
			jumpError = `Enter 0 to 0x${formatHexOffset(Math.max(0, file.size - 1), 1)}`;
			return;
		}
		jumpError = '';
		onSelectOffset(parsed);
		scrollToRow(Math.floor(parsed / BYTES_PER_ROW));
	}

	function handleKeydown(event: KeyboardEvent) {
		if (file.size === 0) return;
		let next = selectedOffset;
		if (event.key === 'ArrowRight') next += 1;
		else if (event.key === 'ArrowLeft') next -= 1;
		else if (event.key === 'ArrowDown') next += BYTES_PER_ROW;
		else if (event.key === 'ArrowUp') next -= BYTES_PER_ROW;
		else if (event.key === 'PageDown') next += visibleCount * BYTES_PER_ROW;
		else if (event.key === 'PageUp') next -= visibleCount * BYTES_PER_ROW;
		else if (event.key === 'Home') next = 0;
		else if (event.key === 'End') next = file.size - 1;
		else return;

		event.preventDefault();
		const clamped = Math.max(0, Math.min(file.size - 1, next));
		onSelectOffset(clamped);
		scrollToRow(Math.floor(clamped / BYTES_PER_ROW));
	}

	function byteClass(absOff: number, val: number | null): string {
		if (absOff === selectedOffset) {
			return 'bg-indigo-600 text-white font-semibold';
		}
		if (
			activeMatchOffset !== null &&
			patternLength > 0 &&
			absOff >= activeMatchOffset &&
			absOff < activeMatchOffset + patternLength
		) {
			return 'bg-orange-400 text-slate-950 font-semibold';
		}
		if (visibleMatchSet.has(absOff)) {
			return 'bg-amber-200 text-slate-900';
		}
		if (
			highlightRange !== null &&
			highlightRange.length > 0 &&
			absOff >= highlightRange.offset &&
			absOff < highlightRange.offset + highlightRange.length
		) {
			return 'bg-indigo-100 text-indigo-900 font-medium ring-1 ring-inset ring-indigo-300/80';
		}
		if (val === 0x00) return 'text-slate-300 hover:bg-slate-100';
		if (val !== null && val >= 0x20 && val <= 0x7e) return 'text-slate-900 hover:bg-slate-100';
		return 'text-indigo-700/80 hover:bg-slate-100';
	}

	let visibleRows = $derived.by<HexRowView[]>(() => {
		const list: HexRowView[] = [];
		for (let r = startRow; r < endRow; r++) {
			const baseOffset = r * BYTES_PER_ROW;
			const cells: HexCell[] = [];

			for (const col of COLS) {
				const absOff = baseOffset + col;
				if (absOff >= file.size) {
					cells.push({
						col,
						absOff,
						inBounds: false,
						hex: '',
						ascii: '',
						cssClass: '',
						title: '',
						shadowStyle: '',
						isMidGap: col === 7
					});
					continue;
				}

				const val = readByte(absOff);
				const bms = bookmarkMap.get(absOff);
				const ascii =
					val === null ? ' ' : val >= 0x20 && val <= 0x7e ? String.fromCharCode(val) : '.';
				const title =
					bms && bms.length > 0
						? `${bms.map((bm) => bm.label).join(' · ')} (0x${formatHexOffset(absOff)})`
						: `0x${formatHexOffset(absOff)}`;

				cells.push({
					col,
					absOff,
					inBounds: true,
					hex: val === null ? '..' : formatByte(val),
					ascii,
					cssClass: byteClass(absOff, val),
					title,
					shadowStyle: bookmarkUnderlineStyle(bms),
					isMidGap: col === 7
				});
			}

			list.push({
				rowIdx: r,
				offsetLabel: formatHexOffset(baseOffset, offsetWidth),
				cells
			});
		}
		return list;
	});
</script>

<div class="flex flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
	<div
		class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/70 px-3.5 py-2.5"
	>
		<form onsubmit={handleJumpSubmit} class="flex flex-wrap items-center gap-2">
			<label for="hex-jump-input" class="text-xs font-semibold text-slate-600">Go to offset</label>
			<input
				id="hex-jump-input"
				type="text"
				bind:value={jumpInput}
				placeholder="0x1A4 or 420"
				class="w-32 rounded-xl border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-indigo-500 focus:outline-none"
			/>
			<button
				type="submit"
				class="cursor-pointer rounded-xl bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700"
			>
				Jump
			</button>
			{#if jumpError}
				<span class="text-[11px] font-medium text-red-600">{jumpError}</span>
			{/if}
		</form>

		<div class="flex flex-wrap items-center gap-2">
			{#if highlightRange && highlightRange.length > 0}
				<span
					class="inline-flex items-center gap-1.5 rounded-full bg-indigo-100 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-800 ring-1 ring-indigo-300/70 ring-inset"
				>
					<span class="max-w-36 truncate">{highlightRange.label ?? 'Range'}</span>
					<span>({highlightRange.length.toLocaleString()} B)</span>
					{#if onClearHighlight}
						<button
							type="button"
							onclick={onClearHighlight}
							aria-label="Clear byte range highlight"
							class="cursor-pointer rounded-full px-0.5 text-indigo-600 hover:bg-indigo-200 hover:text-indigo-900"
						>
							×
						</button>
					{/if}
				</span>
			{/if}
			<button
				type="button"
				onclick={() => (uppercaseHex = !uppercaseHex)}
				class="cursor-pointer rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] font-semibold text-slate-700 transition hover:bg-slate-50"
			>
				{uppercaseHex ? 'AA' : 'aa'}
			</button>
			<span
				class="rounded-full bg-indigo-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-700 tabular-nums"
			>
				Rows {totalRows.toLocaleString()}
			</span>
		</div>
	</div>

	<div class="overflow-x-auto">
		<div class="min-w-170">
			<div
				class="grid grid-cols-[96px_1fr_144px] items-center border-b border-slate-200 bg-slate-50/80 px-3.5 py-1.5 font-mono text-[11px] font-semibold text-slate-500"
			>
				<div>Offset</div>
				<div class="grid grid-cols-16 gap-0.5 text-center">
					{#each COLS as col (col)}
						<span class={col === 7 ? 'pr-1' : ''}>
							{col.toString(16).toUpperCase().padStart(2, '0')}
						</span>
					{/each}
				</div>
				<div class="pl-3">ASCII</div>
			</div>

			{#if file.size === 0}
				<div class="flex h-40 items-center justify-center text-xs text-slate-400">
					Empty file (0 bytes).
				</div>
			{:else}
				<div
					bind:this={scrollEl}
					onscroll={handleScroll}
					onkeydown={handleKeydown}
					tabindex="0"
					role="grid"
					aria-label="Virtualized hex viewer"
					aria-rowcount={totalRows}
					class="relative h-120 overflow-y-auto font-mono text-xs focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500/40 focus-visible:ring-inset"
				>
					<div style="height: {virtualHeight}px; position: relative;" role="presentation">
						<div class="sticky top-0 h-120 overflow-hidden" role="presentation">
							<div
								style="transform: translateY({(startRow - firstRow) * ROW_HEIGHT}px);"
								role="rowgroup"
							>
								{#each visibleRows as row (row.rowIdx)}
									<div
										role="row"
										aria-rowindex={row.rowIdx + 1}
										style="height: {ROW_HEIGHT}px;"
										class="grid grid-cols-[96px_1fr_144px] items-center border-b border-slate-50 px-3.5 hover:bg-slate-50/80"
									>
										<div role="gridcell" class="text-[11px] text-slate-400 select-none">
											{row.offsetLabel}
										</div>

										<div role="gridcell" class="grid grid-cols-16 gap-0.5 text-center">
											{#each row.cells as cell (cell.col)}
												{#if cell.inBounds}
													<button
														type="button"
														onclick={() => onSelectOffset(cell.absOff)}
														style={cell.shadowStyle}
														title={cell.title}
														class="h-5 cursor-pointer rounded-[3px] text-[11px] leading-5 transition-none {cell.isMidGap
															? 'mr-1'
															: ''} {cell.cssClass}"
													>
														{cell.hex}
													</button>
												{:else}
													<span class="h-5"></span>
												{/if}
											{/each}
										</div>

										<div role="gridcell" class="flex pl-3 text-[11px]">
											{#each row.cells as cell (cell.col)}
												{#if cell.inBounds}
													<button
														type="button"
														onclick={() => onSelectOffset(cell.absOff)}
														title={cell.title}
														class="w-2 cursor-pointer rounded-xs text-center leading-5 {cell.cssClass}"
													>
														{cell.ascii}
													</button>
												{:else}
													<span class="w-2"></span>
												{/if}
											{/each}
										</div>
									</div>
								{/each}
							</div>
						</div>
					</div>
				</div>
			{/if}
		</div>
	</div>
</div>
