<script lang="ts">
	import { beforeNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { SvelteMap } from 'svelte/reactivity';

	import ArchiveTree from '#lib/components/ArchiveTree.svelte';
	import ByteInspector from '#lib/components/ByteInspector.svelte';
	import EntropyBar from '#lib/components/EntropyBar.svelte';
	import HexViewer from '#lib/components/HexViewer.svelte';
	import StringsPanel from '#lib/components/StringsPanel.svelte';
	import type {
		ArchiveEntry,
		EntropyBlock,
		ExtractedString,
		HexBookmark,
		InspectionReport,
		WorkerCommand,
		WorkerResponse
	} from '../lib/types/inspector';
	import { classifyEntropy } from '../lib/utils/entropy';
	import {
		buildDemoSuspiciousZip,
		buildDemoZkencFile,
		downloadBlob,
		exportReportAsJson,
		exportReportAsMarkdown,
		formatBytes,
		formatHexOffset,
		severityMeta
	} from '../lib/utils/format';
	import { sanitizeEntryFileName, summarizeSeverity } from '../lib/utils/riskRules';
	import { parseHexSearchQuery, textToSearchPattern } from '../lib/utils/signatures';

	type WorkspaceTab = 'overview' | 'hex' | 'archive' | 'strings';

	interface PendingRange {
		resolve: (bytes: Uint8Array<ArrayBuffer>) => void;
		reject: (err: Error) => void;
	}

	const FORMAT_CHIPS = [
		'ZIP / JAR / APK',
		'DOCX / XLSX',
		'EXE / DLL',
		'ELF',
		'WASM',
		'SQLite 3',
		'PDF',
		'PNG',
		'.zkenc'
	];

	let worker: Worker | null = null;
	let reqCounter = 0;
	let jumpSeq = 0;
	let activeInspectId = '';
	let activeEntropyId = '';
	let activeStringsId = '';
	let activeSearchId = '';
	let activeExtractId = '';
	let dragDepth = 0;
	let toastTimer: ReturnType<typeof setTimeout> | null = null;
	const pendingRanges = new SvelteMap<string, PendingRange>();

	let activeFile = $state<File | null>(null);
	let report = $state<InspectionReport | null>(null);
	let activeTab = $state<WorkspaceTab>('overview');
	let isDragging = $state(false);
	let computeHashesOption = $state(true);

	let isInspecting = $state(false);
	let progressStage = $state('');
	let progressPercent = $state(0);
	let errorMessage = $state('');
	let toastMessage = $state('');

	// Entropy state
	let entropyBlocks = $state<EntropyBlock[]>([]);
	let entropyOverall = $state<number | null>(null);
	let isComputingEntropy = $state(false);

	// Hex Viewer & Byte Inspector state
	let selectedOffset = $state(0);
	let selectedBytes = $state<Uint8Array<ArrayBuffer> | null>(null);
	let hexJumpRequest = $state<{ offset: number; seq: number } | null>(null);
	let bookmarks = $state<HexBookmark[]>([]);

	// Binary search state
	let searchMode = $state<'hex' | 'text'>('hex');
	let searchQuery = $state('');
	let searchMatches = $state<number[]>([]);
	let searchPatternLen = $state(0);
	let searchTruncated = $state(false);
	let activeMatchIndex = $state(-1);
	let isSearching = $state(false);
	let searchError = $state('');

	// Strings state
	let extractedStrings = $state<ExtractedString[]>([]);
	let stringsTruncated = $state(false);
	let stringsHasRun = $state(false);
	let isExtractingStrings = $state(false);

	// Safe single-entry extraction modal
	let pendingExtractEntry = $state<ArchiveEntry | null>(null);
	let isExtractingEntry = $state(false);

	// Unsaved session guard
	let allowLeave = $state(false);
	let pendingNavUrl = $state<{ routeId: string | null; href: string } | null>(null);

	let fileInputEl = $state<HTMLInputElement | null>(null);

	let summary = $derived(report ? summarizeSeverity(report.findings) : null);
	let summaryMeta = $derived(summary ? severityMeta(summary.highest) : null);
	let activeMatchOffset = $derived(
		activeMatchIndex >= 0 && activeMatchIndex < searchMatches.length
			? searchMatches[activeMatchIndex]
			: null
	);
	let displayEntropy = $derived(entropyOverall ?? report?.overallEntropy ?? null);
	let entropyClass = $derived(displayEntropy !== null ? classifyEntropy(displayEntropy) : null);
	let findingsView = $derived(
		report
			? report.findings.map((finding) => ({
					finding,
					meta: severityMeta(finding.severity)
				}))
			: []
	);
	let pendingExtractSanitized = $derived(
		pendingExtractEntry ? sanitizeEntryFileName(pendingExtractEntry.name) : ''
	);
	let workspaceTabs = $derived<{ key: WorkspaceTab; label: string; count: number | null }[]>([
		{
			key: 'overview',
			label: 'Overview & Risk',
			count: report ? report.findings.length : null
		},
		{ key: 'hex', label: 'Hex Inspector', count: null },
		{
			key: 'archive',
			label: 'Archive Tree',
			count: report?.isZipLike ? report.archiveEntries.length : null
		},
		{
			key: 'strings',
			label: 'Strings',
			count: stringsHasRun ? extractedStrings.length : null
		}
	]);
	let isBusy = $derived(
		isInspecting || isComputingEntropy || isExtractingStrings || isSearching || isExtractingEntry
	);

	function nextId(prefix: string): string {
		return `${prefix}-${++reqCounter}`;
	}

	function showToast(msg: string) {
		toastMessage = msg;
		if (toastTimer) clearTimeout(toastTimer);
		toastTimer = setTimeout(() => {
			toastMessage = '';
			toastTimer = null;
		}, 3000);
	}

	function dismissToast() {
		toastMessage = '';
		if (toastTimer) {
			clearTimeout(toastTimer);
			toastTimer = null;
		}
	}

	function postToWorker(cmd: WorkerCommand) {
		worker?.postMessage(cmd);
	}

	function requestRange(offset: number, length: number): Promise<Uint8Array<ArrayBuffer>> {
		const file = activeFile;
		if (!file || !worker) {
			return Promise.reject(new Error('No active file loaded.'));
		}
		const requestId = nextId('rng');
		return new Promise((resolve, reject) => {
			pendingRanges.set(requestId, { resolve, reject });
			postToWorker({ type: 'READ_RANGE', requestId, file, offset, length });
		});
	}

	async function loadSelectedBytes(offset: number) {
		if (!activeFile || activeFile.size === 0) {
			selectedBytes = null;
			return;
		}
		try {
			const data = await requestRange(offset, 16);
			if (selectedOffset === offset) {
				selectedBytes = data;
			}
		} catch {
			selectedBytes = null;
		}
	}

	$effect(() => {
		const instance = new Worker(new URL('../lib/workers/inspector.worker.ts', import.meta.url), {
			type: 'module'
		});
		worker = instance;

		instance.onmessage = (event: MessageEvent<WorkerResponse>) => {
			const msg = event.data;

			if (msg.type === 'RANGE_DONE') {
				const pending = pendingRanges.get(msg.requestId);
				if (pending) {
					pendingRanges.delete(msg.requestId);
					pending.resolve(msg.bytes);
				}
				return;
			}

			if (msg.type === 'ERROR') {
				const pending = pendingRanges.get(msg.requestId);
				if (pending) {
					pendingRanges.delete(msg.requestId);
					pending.reject(new Error(msg.message));
					return;
				}
				if (msg.requestId === activeInspectId) {
					isInspecting = false;
					errorMessage = msg.message;
				} else if (msg.requestId === activeEntropyId) {
					isComputingEntropy = false;
					errorMessage = msg.message;
				} else if (msg.requestId === activeStringsId) {
					isExtractingStrings = false;
					errorMessage = msg.message;
				} else if (msg.requestId === activeSearchId) {
					isSearching = false;
					searchError = msg.message;
				} else if (msg.requestId === activeExtractId) {
					isExtractingEntry = false;
					errorMessage = msg.message;
				}
				return;
			}

			if (msg.type === 'PROGRESS') {
				if (
					msg.requestId === activeInspectId ||
					msg.requestId === activeEntropyId ||
					msg.requestId === activeStringsId ||
					msg.requestId === activeSearchId ||
					msg.requestId === activeExtractId
				) {
					progressStage = msg.stage;
					progressPercent = msg.percent;
				}
				return;
			}

			if (msg.type === 'INSPECT_DONE' && msg.requestId === activeInspectId) {
				report = msg.report;
				isInspecting = false;
				progressStage = '';
				progressPercent = 0;
				selectedOffset = 0;
				void loadSelectedBytes(0);
				if (activeFile && activeFile.size <= 32 * 1024 * 1024) {
					startEntropyScan();
				}
				return;
			}

			if (msg.type === 'ENTROPY_DONE' && msg.requestId === activeEntropyId) {
				entropyBlocks = msg.blocks;
				entropyOverall = msg.overall;
				isComputingEntropy = false;
				progressStage = '';
				return;
			}

			if (msg.type === 'STRINGS_DONE' && msg.requestId === activeStringsId) {
				extractedStrings = msg.strings;
				stringsTruncated = msg.truncated;
				stringsHasRun = true;
				isExtractingStrings = false;
				progressStage = '';
				return;
			}

			if (msg.type === 'SEARCH_DONE' && msg.requestId === activeSearchId) {
				searchMatches = msg.matches;
				searchTruncated = msg.truncated;
				isSearching = false;
				progressStage = '';
				if (msg.matches.length > 0) {
					activeMatchIndex = 0;
					jumpToOffset(msg.matches[0]);
				} else {
					activeMatchIndex = -1;
					searchError = 'Pattern not found.';
				}
				return;
			}

			if (msg.type === 'EXTRACT_DONE' && msg.requestId === activeExtractId) {
				isExtractingEntry = false;
				progressStage = '';
				downloadBlob(new Blob([msg.bytes], { type: 'application/octet-stream' }), msg.fileName);
				showToast(`Extracted ${msg.fileName} (CRC-32 verified)`);
			}
		};

		return () => {
			if (toastTimer) {
				clearTimeout(toastTimer);
				toastTimer = null;
			}
			for (const pending of pendingRanges.values()) {
				pending.reject(new Error('Worker terminated.'));
			}
			pendingRanges.clear();
			instance.terminate();
			worker = null;
		};
	});

		function normalizePath(path: string): string {
		return path.replace(/\/+$/, '') || '/';
	}

	beforeNavigate(({ from, to, type, cancel }) => {
		if (allowLeave || !activeFile || !to) return;
		if (type === 'leave') return;

		const isSameRoute =
			from !== null &&
			to.url.origin === from.url.origin &&
			((to.route.id !== null && from.route.id !== null && to.route.id === from.route.id) ||
				normalizePath(to.url.pathname) === normalizePath(from.url.pathname));

		if (isSameRoute) return;

		cancel();
		pendingNavUrl = { routeId: to.route.id, href: to.url.href };
	});

	function handleBeforeUnload(event: BeforeUnloadEvent) {
		if (activeFile && !allowLeave) {
			event.preventDefault();
		}
	}

	async function confirmLeave() {
		const target = pendingNavUrl;
		pendingNavUrl = null;
		allowLeave = true;
		if (target) {
			if (target.routeId === '/' || target.routeId === '/about') {
				await goto(resolve(target.routeId));
			} else {
				window.location.href = target.href;
			}
		}
		allowLeave = false;
	}

	function hasFilesInDrag(e: DragEvent): boolean {
		return Boolean(e.dataTransfer?.types && Array.from(e.dataTransfer.types).includes('Files'));
	}

	function handleWindowDragEnter(e: DragEvent) {
		if (!hasFilesInDrag(e)) return;
		e.preventDefault();
		dragDepth++;
		isDragging = true;
	}

	function handleWindowDragOver(e: DragEvent) {
		if (!hasFilesInDrag(e)) return;
		e.preventDefault();
	}

	function handleWindowDragLeave(e: DragEvent) {
		if (!hasFilesInDrag(e)) return;
		dragDepth = Math.max(0, dragDepth - 1);
		if (dragDepth === 0) isDragging = false;
	}

	function handleWindowDrop(e: DragEvent) {
		if (!hasFilesInDrag(e)) return;
		e.preventDefault();
		dragDepth = 0;
		isDragging = false;
		const file = e.dataTransfer?.files?.[0];
		if (file) startInspect(file);
	}

	function handleWindowKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			if (pendingNavUrl) pendingNavUrl = null;
			else if (pendingExtractEntry) pendingExtractEntry = null;
		}
	}

	function resetWorkspace() {
		activeInspectId = '';
		activeEntropyId = '';
		activeStringsId = '';
		activeSearchId = '';
		activeExtractId = '';
		activeFile = null;
		report = null;
		activeTab = 'overview';
		errorMessage = '';
		dismissToast();
		progressStage = '';
		progressPercent = 0;
		entropyBlocks = [];
		entropyOverall = null;
		isComputingEntropy = false;
		selectedOffset = 0;
		selectedBytes = null;
		hexJumpRequest = null;
		bookmarks = [];
		searchMatches = [];
		searchPatternLen = 0;
		searchTruncated = false;
		activeMatchIndex = -1;
		searchError = '';
		extractedStrings = [];
		stringsTruncated = false;
		stringsHasRun = false;
		isExtractingStrings = false;
		pendingExtractEntry = null;
	}

	function startInspect(file: File) {
		if (!worker) return;
		resetWorkspace();
		activeFile = file;
		isInspecting = true;
		progressStage = 'Starting local inspection...';
		progressPercent = 5;

		const requestId = nextId('inspect');
		activeInspectId = requestId;
		postToWorker({
			type: 'INSPECT_FILE',
			requestId,
			file,
			computeHashes: computeHashesOption
		});
	}

	function startEntropyScan() {
		if (!activeFile || !worker || isComputingEntropy) return;
		isComputingEntropy = true;
		const requestId = nextId('entropy');
		activeEntropyId = requestId;
		postToWorker({ type: 'COMPUTE_ENTROPY', requestId, file: activeFile, maxBlocks: 256 });
	}

	function startStringsScan(minLength: number, maxBytes: number, maxResults: number) {
		if (!activeFile || !worker || isExtractingStrings) return;
		isExtractingStrings = true;
		errorMessage = '';
		const requestId = nextId('strings');
		activeStringsId = requestId;
		postToWorker({
			type: 'EXTRACT_STRINGS',
			requestId,
			file: activeFile,
			minLength,
			maxBytes,
			maxResults
		});
	}

	function handleSelectOffset(offset: number) {
		selectedOffset = offset;
		void loadSelectedBytes(offset);
	}

	function jumpToOffset(offset: number) {
		if (!activeFile || activeFile.size === 0) return;
		const clamped = Math.max(0, Math.min(activeFile.size - 1, Math.floor(offset)));
		activeTab = 'hex';
		selectedOffset = clamped;
		hexJumpRequest = { offset: clamped, seq: ++jumpSeq };
		void loadSelectedBytes(clamped);
	}

	function handleAddBookmark(offset: number, label: string, color: string) {
		bookmarks = [...bookmarks, { id: nextId('bm'), offset, label, color }].sort(
			(a, b) => a.offset - b.offset
		);
		showToast(`Bookmarked 0x${formatHexOffset(offset, 4)}`);
	}

	function handleRemoveBookmark(id: string) {
		bookmarks = bookmarks.filter((bm) => bm.id !== id);
	}

	function runBinarySearch(event: SubmitEvent) {
		event.preventDefault();
		if (!activeFile || !worker) return;
		searchError = '';

		const pattern =
			searchMode === 'hex' ? parseHexSearchQuery(searchQuery) : textToSearchPattern(searchQuery);
		if (!pattern) {
			searchError =
				searchMode === 'hex'
					? 'Invalid hex pattern (use e.g. 50 4B ?? 04).'
					: 'Enter text to search.';
			return;
		}

		isSearching = true;
		searchPatternLen = pattern.length;
		searchMatches = [];
		activeMatchIndex = -1;

		const requestId = nextId('search');
		activeSearchId = requestId;
		postToWorker({ type: 'SEARCH_HEX', requestId, file: activeFile, pattern, maxMatches: 500 });
	}

	function stepMatch(delta: number) {
		if (searchMatches.length === 0) return;
		const len = searchMatches.length;
		activeMatchIndex = (activeMatchIndex + delta + len) % len;
		jumpToOffset(searchMatches[activeMatchIndex]);
	}

	function confirmSafeExtract() {
		const entry = pendingExtractEntry;
		if (!entry || !activeFile || !worker) return;
		pendingExtractEntry = null;
		isExtractingEntry = true;
		errorMessage = '';

		const requestId = nextId('extract');
		activeExtractId = requestId;
		postToWorker({ type: 'EXTRACT_ENTRY', requestId, file: activeFile, entry });
	}

	async function copyText(text: string, label: string) {
		await navigator.clipboard.writeText(text);
		showToast(`${label} copied`);
	}

	function handleFileInput(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (file) startInspect(file);
		input.value = '';
	}
</script>

<svelte:window
	onbeforeunload={handleBeforeUnload}
	onkeydown={handleWindowKeydown}
	ondragenter={handleWindowDragEnter}
	ondragover={handleWindowDragOver}
	ondragleave={handleWindowDragLeave}
	ondrop={handleWindowDrop}
/>

<input bind:this={fileInputEl} type="file" onchange={handleFileInput} class="hidden" />

<!-- Full-window drop overlay when workspace is active -->
{#if isDragging && activeFile}
	<div
		class="pointer-events-none fixed inset-0 z-40 flex items-center justify-center bg-indigo-950/30 p-6 backdrop-blur-[2px]"
	>
		<div
			class="flex flex-col items-center rounded-3xl border-2 border-dashed border-indigo-400 bg-white/95 px-12 py-10 text-center shadow-2xl"
		>
			<p class="text-base font-bold text-slate-900">Drop file to inspect in SafeHex</p>
			<p class="mt-1 text-xs text-slate-500">
				Read-only analysis in browser memory — zero uploads
			</p>
		</div>
	</div>
{/if}

<div class="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 {!activeFile ? 'sm:py-10' : ''}">
	<!-- Header -->
	<header
		class={!activeFile
			? 'mb-8 text-center'
			: 'mb-4 flex flex-wrap items-baseline justify-between gap-2'}
	>
		<div>
			<h1
				class="font-bold tracking-tight text-slate-900 {!activeFile
					? 'text-3xl sm:text-4xl'
					: 'text-xl'}"
			>
				SafeHex
				{#if !activeFile}
					<span class="block text-xl font-semibold text-indigo-600 sm:inline sm:text-3xl">
						· Binary &amp; Archive Inspector
					</span>
				{/if}
			</h1>
			{#if !activeFile}
				<p class="mx-auto mt-2.5 max-w-xl text-sm leading-relaxed text-balance text-slate-600">
					Inspect suspicious archives, check true magic bytes, detect Zip-Slip or zip bombs, analyze
					Shannon entropy, extract strings, and browse multi-gigabyte binaries directly in browser
					memory.
				</p>
			{/if}
		</div>
		{#if activeFile}
			<p class="text-[11px] font-medium text-slate-500">
				100% browser-side · Read-only sandbox analysis
			</p>
		{/if}
	</header>

	{#if !activeFile}
		<!-- Empty State -->
		<section
			aria-label="Upload file to inspect"
			class="mx-auto max-w-3xl rounded-3xl border-2 border-dashed px-6 py-12 text-center shadow-xs transition sm:px-10 sm:py-14 {isDragging
				? 'border-indigo-500 bg-indigo-50/80 ring-4 ring-indigo-500/10'
				: 'border-slate-300 bg-white'}"
		>
			<div
				class="mx-auto mb-5 flex h-16 w-16 items-center justify-center rounded-2xl bg-indigo-50 font-mono text-xl font-bold text-indigo-600 ring-1 ring-inset ring-indigo-600/15"
			>
				0x
			</div>

			<h2 class="text-lg font-bold text-slate-900">
				{isDragging ? 'Release to inspect file' : 'Drop any file or archive here'}
			</h2>
			<p class="mt-1.5 text-sm text-slate-500">
				Analyzed strictly read-only in browser memory — zero uploads, zero auto-extraction.
			</p>

			<div class="mt-6 flex flex-wrap items-center justify-center gap-2.5">
				<button
					type="button"
					onclick={() => fileInputEl?.click()}
					class="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-700"
				>
					Choose File
				</button>

				<button
					type="button"
					onclick={() => startInspect(buildDemoSuspiciousZip())}
					class="cursor-pointer rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-700 shadow-xs transition hover:bg-slate-50"
				>
					Try Sample Audit ZIP
				</button>

				<button
					type="button"
					onclick={() => startInspect(buildDemoZkencFile())}
					class="cursor-pointer rounded-xl border border-indigo-200 bg-indigo-50 px-4 py-2.5 text-sm font-semibold text-indigo-700 transition hover:bg-indigo-100"
				>
					Try Sample .zkenc
				</button>
			</div>

			<label class="mt-5 inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600">
				<input
					type="checkbox"
					bind:checked={computeHashesOption}
					class="h-3.5 w-3.5 rounded text-indigo-600 accent-indigo-600"
				/>
				<span>Compute SHA-256 &amp; SHA-1 hashes (auto-skipped above 256 MiB)</span>
			</label>

			<div class="mt-6 flex flex-wrap items-center justify-center gap-1.5">
				{#each FORMAT_CHIPS as fmt (fmt)}
					<span class="rounded-md bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-500">
						{fmt}
					</span>
				{/each}
			</div>
		</section>

		<div class="mx-auto mt-8 grid max-w-4xl grid-cols-1 gap-3 sm:grid-cols-3">
			<div
				class="flex items-start gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs"
			>
				<span
					class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-indigo-50 text-xs font-bold text-indigo-700"
				>
					1
				</span>
				<div>
					<p class="text-xs font-bold text-slate-900">Zero-Extract Inspection</p>
					<p class="mt-0.5 text-[11px] leading-relaxed text-slate-500">
						Reads ZIP Central Directory headers only — payloads are never decompressed
						automatically.
					</p>
				</div>
			</div>

			<div
				class="flex items-start gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs"
			>
				<span
					class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-indigo-50 text-xs font-bold text-indigo-700"
				>
					2
				</span>
				<div>
					<p class="text-xs font-bold text-slate-900">Sliced Virtual Hex Grid</p>
					<p class="mt-0.5 text-[11px] leading-relaxed text-slate-500">
						Uses 4 KiB <code>File.slice()</code> paging so even huge binaries stay light on RAM.
					</p>
				</div>
			</div>

			<div
				class="flex items-start gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs"
			>
				<span
					class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-indigo-50 text-xs font-bold text-indigo-700"
				>
					3
				</span>
				<div>
					<p class="text-xs font-bold text-slate-900">Pluggable Parsers &amp; Rules</p>
					<p class="mt-0.5 text-[11px] leading-relaxed text-slate-500">
						Built-in PE, ELF, WASM, SQLite, PNG, and <code>.zkenc</code> header inspection.
					</p>
				</div>
			</div>
		</div>
	{:else}
		<div class="space-y-4">
			<!-- Active file summary bar -->
			<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
				<div class="flex flex-wrap items-start justify-between gap-4">
					<div class="min-w-0 flex-1">
						<div class="flex flex-wrap items-center gap-2">
							<h2 class="truncate text-base font-bold text-slate-900" title={activeFile.name}>
								{activeFile.name}
							</h2>
							{#if summaryMeta}
								<span
									class="rounded-full px-2.5 py-0.5 text-[11px] font-semibold {summaryMeta.badgeClass}"
								>
									{summaryMeta.label}
								</span>
							{/if}
						</div>
						<p class="mt-1 text-xs text-slate-500 tabular-nums">
							{formatBytes(activeFile.size)} ({activeFile.size.toLocaleString()} bytes)
							{#if report?.detectedSignatures.length}
								· <span class="font-semibold text-slate-700">
									{report.detectedSignatures[0].signature.name}
								</span>
							{:else if report}
								· <span>Unknown binary signature</span>
							{/if}
						</p>
					</div>

					<div class="flex flex-wrap items-center gap-2">
						{#if report}
							<button
								type="button"
								onclick={() => report && exportReportAsJson(report)}
								class="cursor-pointer rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50"
							>
								Export JSON
							</button>
							<button
								type="button"
								onclick={() => report && exportReportAsMarkdown(report)}
								class="cursor-pointer rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50"
							>
								Export MD
							</button>
						{/if}
						<button
							type="button"
							onclick={() => fileInputEl?.click()}
							class="cursor-pointer rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700"
						>
							Open Another
						</button>
						<button
							type="button"
							onclick={resetWorkspace}
							class="cursor-pointer rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold text-slate-600 transition hover:border-red-200 hover:bg-red-50 hover:text-red-700"
						>
							Close
						</button>
					</div>
				</div>

				{#if isBusy}
					<div class="mt-3">
						<div class="mb-1 flex items-center justify-between text-[11px] text-slate-600">
							<span>{progressStage || 'Processing in Web Worker...'}</span>
							<span class="font-mono tabular-nums">{progressPercent}%</span>
						</div>
						<div class="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
							<div
								class="h-full bg-indigo-600 transition-all duration-150"
								style="width: {progressPercent}%;"
							></div>
						</div>
					</div>
				{/if}

				{#if errorMessage}
					<div
						role="alert"
						class="mt-3 flex items-start justify-between gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800"
					>
						<span>{errorMessage}</span>
						<button
							type="button"
							onclick={() => (errorMessage = '')}
							class="shrink-0 cursor-pointer font-semibold text-red-600 hover:text-red-900"
						>
							Dismiss
						</button>
					</div>
				{/if}
			</section>

			<!-- Navigation mode bar -->
			<div
				class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white px-4 py-3 shadow-xs"
			>
				<div class="inline-flex flex-wrap rounded-xl bg-slate-100 p-1">
					{#each workspaceTabs as tab (tab.key)}
						<button
							type="button"
							onclick={() => (activeTab = tab.key)}
							class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition {activeTab ===
							tab.key
								? 'bg-white text-slate-900 shadow-xs'
								: 'text-slate-600 hover:text-slate-900'}"
						>
							<span>{tab.label}</span>
							{#if tab.count !== null}
								<span
									class="rounded-full px-1.5 py-0.5 text-[10px] font-bold tabular-nums {activeTab ===
									tab.key
										? 'bg-indigo-600 text-white'
										: 'bg-slate-200/80 text-slate-700'}"
								>
									{tab.count}
								</span>
							{/if}
						</button>
					{/each}
				</div>

				<p class="hidden text-[11px] text-slate-500 sm:block">
					All parsing runs locally in a Web Worker
				</p>
			</div>

			{#if activeTab === 'overview'}
				{#if !report}
					<div
						class="rounded-2xl border border-slate-200 bg-white p-10 text-center text-xs text-slate-500 shadow-xs"
					>
						Inspecting file safely in Web Worker...
					</div>
				{:else}
					<div class="space-y-4">
						<!-- KPI summary cards -->
						<div class="grid grid-cols-2 gap-3 lg:grid-cols-4">
							<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
								<div class="text-[11px] font-semibold text-slate-500">Risk Summary</div>
								<div class="mt-1 flex items-center gap-2">
									{#if summary && summaryMeta}
										<span class="h-2.5 w-2.5 rounded-full {summaryMeta.dotClass}"></span>
										<span class="text-lg font-bold text-slate-900">{summaryMeta.label}</span>
									{/if}
								</div>
								{#if summary}
									<p class="mt-1 text-[11px] text-slate-500 tabular-nums">
										{summary.critical} crit · {summary.high} high · {summary.medium} med · {summary.info}
										info
									</p>
								{/if}
							</div>

							<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
								<div class="text-[11px] font-semibold text-slate-500">Magic Signature</div>
								<div class="mt-1 truncate text-sm font-bold text-slate-900">
									{report.detectedSignatures[0]?.signature.category.toUpperCase() ?? 'UNKNOWN'}
								</div>
								<p class="mt-1 truncate font-mono text-[11px] text-slate-500">
									{report.detectedSignatures[0]?.hexPattern ?? 'No matching signature'}
								</p>
							</div>

							<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
								<div class="text-[11px] font-semibold text-slate-500">Shannon Entropy</div>
								<div class="mt-1 text-lg font-bold text-slate-900 tabular-nums">
									{displayEntropy !== null ? `${displayEntropy.toFixed(2)} / 8.00` : '—'}
								</div>
								{#if entropyClass}
									<p class="mt-1 text-[11px] font-medium {entropyClass.textClass}">
										{entropyClass.label}
									</p>
								{/if}
							</div>

							<div class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
								<div class="text-[11px] font-semibold text-slate-500">Archive Entries</div>
								<div class="mt-1 text-lg font-bold text-slate-900 tabular-nums">
									{report.isZipLike ? report.archiveEntries.length.toLocaleString() : 'N/A'}
								</div>
								<p class="mt-1 text-[11px] text-slate-500 tabular-nums">
									{report.isZipLike
										? `${formatBytes(report.totalUncompressedSize)} uncompressed`
										: 'Not a ZIP container'}
								</p>
							</div>
						</div>

						<!-- Entropy Map -->
						<EntropyBar
							blocks={entropyBlocks}
							fileSize={activeFile.size}
							overall={displayEntropy}
							isComputing={isComputingEntropy}
							onCompute={startEntropyScan}
							onJumpOffset={jumpToOffset}
						/>

						<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
							<!-- Findings -->
							<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
								<h2 class="mb-3 text-xs font-bold tracking-wide text-slate-600 uppercase">
									Security Findings ({report.findings.length})
								</h2>
								{#if findingsView.length === 0}
									<div
										class="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 text-xs text-emerald-800"
									>
										No heuristic anomalies detected in header signatures, archive metadata, or
										entropy. Always exercise caution with untrusted files.
									</div>
								{:else}
									<ul class="space-y-2.5">
										{#each findingsView as item (item.finding.id)}
											<li class="rounded-xl border p-3.5 {item.meta.borderClass}">
												<div class="flex flex-wrap items-start justify-between gap-2">
													<div class="flex items-center gap-2">
														<span
															class="rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase {item
																.meta.badgeClass}"
														>
															{item.meta.label}
														</span>
														<span class="text-xs font-bold text-slate-900">
															{item.finding.title}
														</span>
													</div>
													{#if item.finding.offset !== undefined}
														<button
															type="button"
															onclick={() => jumpToOffset(item.finding.offset ?? 0)}
															class="cursor-pointer rounded-lg bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 ring-1 ring-slate-200 transition hover:bg-indigo-50"
														>
															0x{formatHexOffset(item.finding.offset, 4)}
														</button>
													{/if}
												</div>
												<p class="mt-1.5 text-xs leading-relaxed text-slate-700">
													{item.finding.description}
												</p>
											</li>
										{/each}
									</ul>
								{/if}
							</section>

							<!-- Hashes & Signatures -->
							<div class="space-y-4">
								<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
									<h2 class="mb-3 text-xs font-bold tracking-wide text-slate-600 uppercase">
										Cryptographic Hashes
									</h2>
									{#if report.hashes}
										<div class="space-y-2.5 text-xs">
											<div>
												<div class="mb-1 flex items-center justify-between">
													<span class="font-semibold text-slate-500">SHA-256</span>
													<button
														type="button"
														onclick={() =>
															report?.hashes && void copyText(report.hashes.sha256, 'SHA-256')}
														class="cursor-pointer text-[11px] font-semibold text-indigo-600 hover:underline"
													>
														Copy
													</button>
												</div>
												<code
													class="block rounded-xl border border-slate-100 bg-slate-50/80 p-2.5 font-mono text-[11px] break-all text-slate-800"
												>
													{report.hashes.sha256}
												</code>
											</div>
											<div>
												<div class="mb-1 flex items-center justify-between">
													<span class="font-semibold text-slate-500">SHA-1</span>
													<button
														type="button"
														onclick={() =>
															report?.hashes && void copyText(report.hashes.sha1, 'SHA-1')}
														class="cursor-pointer text-[11px] font-semibold text-indigo-600 hover:underline"
													>
														Copy
													</button>
												</div>
												<code
													class="block rounded-xl border border-slate-100 bg-slate-50/80 p-2.5 font-mono text-[11px] break-all text-slate-800"
												>
													{report.hashes.sha1}
												</code>
											</div>
										</div>
									{:else}
										<p class="text-xs text-slate-500">
											Hashes disabled or skipped (files over 256 MiB are skipped to protect browser
											memory).
										</p>
									{/if}
								</section>

								<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
									<h2 class="mb-3 text-xs font-bold tracking-wide text-slate-600 uppercase">
										Detected Magic Bytes
									</h2>
									{#if report.detectedSignatures.length === 0}
										<p class="text-xs text-slate-500">
											No known magic signature matched in the first 512 bytes (may be plain text,
											CSV, or raw data).
										</p>
									{:else}
										<ul class="space-y-2">
											{#each report.detectedSignatures as m (`${m.signature.id}-${m.offset}`)}
												<li class="rounded-xl border border-slate-100 bg-slate-50/80 p-3 text-xs">
													<div class="flex items-center justify-between gap-2">
														<span class="font-bold text-slate-900">{m.signature.name}</span>
														<button
															type="button"
															onclick={() => jumpToOffset(m.offset)}
															class="cursor-pointer font-mono text-[11px] font-semibold text-indigo-600 hover:underline"
														>
															@ 0x{formatHexOffset(m.offset, 2)}
														</button>
													</div>
													<div class="mt-1 flex flex-wrap gap-2 font-mono text-[11px] text-slate-500">
														<span>{m.hexPattern}</span>
														<span>· {m.signature.mime}</span>
													</div>
													{#if m.signature.description}
														<p class="mt-1 text-[11px] text-slate-600">{m.signature.description}</p>
													{/if}
												</li>
											{/each}
										</ul>
									{/if}
								</section>
							</div>
						</div>

						<!-- Parsed format header sections (ZKENC, PE, ELF, WASM, SQLite, PNG) -->
						{#if report.headerSections.length > 0}
							<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
								{#each report.headerSections as section (section.id)}
									<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
										<h3 class="text-sm font-bold text-slate-900">{section.title}</h3>
										{#if section.subtitle}
											<p class="mt-0.5 text-xs text-slate-500">{section.subtitle}</p>
										{/if}
										<dl class="mt-3 divide-y divide-slate-100 text-xs">
											{#each section.fields as field (`${section.id}-${field.label}`)}
												<div class="flex items-center justify-between gap-3 py-1.5">
													<dt class="text-slate-500">{field.label}</dt>
													<dd class="flex items-center gap-2 text-right font-mono text-slate-900">
														<span class="break-all">{field.value}</span>
														{#if field.offset !== undefined}
															<button
																type="button"
																onclick={() => jumpToOffset(field.offset ?? 0)}
																class="shrink-0 cursor-pointer text-[10px] font-semibold text-indigo-600 hover:underline"
															>
																0x{formatHexOffset(field.offset, 2)}
															</button>
														{/if}
													</dd>
												</div>
											{/each}
										</dl>
									</section>
								{/each}
							</div>
						{/if}
					</div>
				{/if}
			{:else if activeTab === 'hex'}
				<div class="space-y-4">
					<EntropyBar
						blocks={entropyBlocks}
						fileSize={activeFile.size}
						overall={displayEntropy}
						isComputing={isComputingEntropy}
						onCompute={startEntropyScan}
						onJumpOffset={jumpToOffset}
					/>

					<!-- Binary Search Bar -->
					<form
						onsubmit={runBinarySearch}
						class="flex flex-wrap items-center gap-2 rounded-2xl border border-slate-200 bg-white p-3 shadow-xs"
					>
						<div class="inline-flex rounded-xl bg-slate-100 p-1 text-xs font-semibold">
							<button
								type="button"
								onclick={() => (searchMode = 'hex')}
								class="cursor-pointer rounded-lg px-2.5 py-1 transition {searchMode === 'hex'
									? 'bg-white text-slate-900 shadow-xs'
									: 'text-slate-600 hover:text-slate-900'}"
							>
								Hex
							</button>
							<button
								type="button"
								onclick={() => (searchMode = 'text')}
								class="cursor-pointer rounded-lg px-2.5 py-1 transition {searchMode === 'text'
									? 'bg-white text-slate-900 shadow-xs'
									: 'text-slate-600 hover:text-slate-900'}"
							>
								UTF-8
							</button>
						</div>

						<input
							type="text"
							bind:value={searchQuery}
							placeholder={searchMode === 'hex' ? '50 4B ?? 04 or 4D5A' : 'Search text bytes...'}
							class="min-w-50 flex-1 rounded-xl border border-slate-300 bg-slate-50/70 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none"
						/>

						<button
							type="submit"
							disabled={isSearching}
							class="cursor-pointer rounded-xl bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-40"
						>
							{isSearching ? 'Searching...' : 'Find'}
						</button>

						{#if searchMatches.length > 0}
							<div class="flex items-center gap-1.5 text-xs text-slate-600">
								<button
									type="button"
									onclick={() => stepMatch(-1)}
									class="cursor-pointer rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 hover:bg-slate-50"
								>
									Prev
								</button>
								<span class="font-mono text-[11px] font-semibold tabular-nums">
									{activeMatchIndex + 1}/{searchMatches.length}{searchTruncated ? '+' : ''}
								</span>
								<button
									type="button"
									onclick={() => stepMatch(1)}
									class="cursor-pointer rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 hover:bg-slate-50"
								>
									Next
								</button>
							</div>
						{/if}

						{#if searchError}
							<span class="text-xs font-medium text-red-600">{searchError}</span>
						{/if}
					</form>

					<div class="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_290px]">
						<HexViewer
							file={activeFile}
							{selectedOffset}
							jumpRequest={hexJumpRequest}
							{searchMatches}
							{activeMatchOffset}
							patternLength={searchPatternLen}
							{bookmarks}
							onSelectOffset={handleSelectOffset}
							onRequestRange={requestRange}
						/>
						<ByteInspector
							fileSize={activeFile.size}
							{selectedOffset}
							bytes={selectedBytes}
							{bookmarks}
							onAddBookmark={handleAddBookmark}
							onRemoveBookmark={handleRemoveBookmark}
							onJumpOffset={jumpToOffset}
						/>
					</div>
				</div>
			{:else if activeTab === 'archive'}
				{#if report?.isZipLike}
					<ArchiveTree
						entries={report.archiveEntries}
						totalUncompressedSize={report.totalUncompressedSize}
						onJumpOffset={jumpToOffset}
						onRequestExtract={(entry: ArchiveEntry) => {
							pendingExtractEntry = entry;
						}}
					/>
				{:else}
					<div
						class="rounded-2xl border border-slate-200 bg-white p-10 text-center text-xs text-slate-500 shadow-xs"
					>
						No ZIP Central Directory found in this file. Switch to <strong>Hex Inspector</strong> or
						<strong>Strings</strong> to examine raw binary contents.
					</div>
				{/if}
			{:else if activeTab === 'strings'}
				<StringsPanel
					strings={extractedStrings}
					truncated={stringsTruncated}
					hasRun={stringsHasRun}
					isScanning={isExtractingStrings}
					onExtract={startStringsScan}
					onJumpOffset={jumpToOffset}
				/>
			{/if}
		</div>
	{/if}
</div>

<!-- Opt-in Safe Single-Entry Extract Modal -->
{#if pendingExtractEntry}
	<div class="fixed inset-0 z-50 flex items-center justify-center p-4">
		<button
			type="button"
			tabindex="-1"
			aria-label="Cancel extraction"
			onclick={() => (pendingExtractEntry = null)}
			class="fixed inset-0 cursor-default bg-slate-900/50 backdrop-blur-sm"
		></button>

		<div
			role="dialog"
			aria-modal="true"
			aria-labelledby="extract-modal-title"
			class="relative z-10 w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-xl"
		>
			<h2 id="extract-modal-title" class="text-base font-bold text-slate-900">
				Confirm Single-Entry Extraction
			</h2>
			<p class="mt-2 text-xs leading-relaxed text-slate-600">
				SafeHex will decompress only this entry inside the sandbox Web Worker (100 MiB safety cap +
				CRC-32 check) and download it under a flattened, sanitized filename.
			</p>

			<div
				class="mt-3 rounded-xl border border-slate-200 bg-slate-50/80 p-3 font-mono text-xs text-slate-800"
			>
				<div class="font-semibold break-all">{pendingExtractEntry.name}</div>
				<div class="mt-1 text-[11px] text-slate-500">
					Save as: <strong>{pendingExtractSanitized}</strong> · {formatBytes(
						pendingExtractEntry.uncompressedSize
					)}
				</div>
			</div>

			{#if pendingExtractEntry.risks.length > 0}
				<div class="mt-3 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-800">
					<strong>Warning:</strong> This entry was flagged as
					<span class="font-bold uppercase">{pendingExtractEntry.risks.join(', ')}</span>. Only
					extract if you intend to analyze it in an isolated environment.
				</div>
			{/if}

			<div class="mt-5 flex justify-end gap-2">
				<button
					type="button"
					onclick={() => (pendingExtractEntry = null)}
					class="cursor-pointer rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
				>
					Cancel
				</button>
				<button
					type="button"
					onclick={confirmSafeExtract}
					class="cursor-pointer rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-indigo-700"
				>
					Extract &amp; Download
				</button>
			</div>
		</div>
	</div>
{/if}

<!-- Navigation Guard Modal -->
{#if pendingNavUrl}
	<div class="fixed inset-0 z-50 flex items-center justify-center p-4">
		<button
			type="button"
			tabindex="-1"
			aria-label="Cancel navigation"
			onclick={() => (pendingNavUrl = null)}
			class="fixed inset-0 cursor-default bg-slate-900/50 backdrop-blur-sm"
		></button>

		<div
			role="dialog"
			aria-modal="true"
			aria-labelledby="leave-modal-title"
			class="relative z-10 w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-xl"
		>
			<h2 id="leave-modal-title" class="text-base font-bold text-slate-900">
				Leave SafeHex and clear workspace?
			</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-slate-600">
				Leaving this page will clear the currently loaded file, entropy scan, bookmarks, and
				inspection report from browser memory.
			</p>
			<div class="mt-5 flex justify-end gap-2">
				<button
					type="button"
					onclick={() => (pendingNavUrl = null)}
					class="cursor-pointer rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
				>
					Stay Here
				</button>
				<button
					type="button"
					onclick={() => void confirmLeave()}
					class="cursor-pointer rounded-xl bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-700"
				>
					Leave &amp; Clear
				</button>
			</div>
		</div>
	</div>
{/if}

<!-- Floating Toast -->
{#if toastMessage}
	<div
		role="status"
		aria-live="polite"
		class="fixed right-4 bottom-4 z-40 flex max-w-sm items-center gap-3 rounded-xl border border-emerald-200 bg-white px-4 py-3 text-xs font-medium text-slate-800 shadow-lg ring-1 ring-slate-900/5"
	>
		<span
			class="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-100 text-[11px] font-bold text-emerald-700"
		>
			✓
		</span>
		<span class="flex-1 leading-snug">{toastMessage}</span>
		<button
			type="button"
			onclick={dismissToast}
			aria-label="Dismiss notification"
			class="shrink-0 cursor-pointer text-slate-400 hover:text-slate-700"
		>
			✕
		</button>
	</div>
{/if}
