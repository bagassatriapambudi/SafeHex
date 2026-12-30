<script lang="ts">
	import type { YaraRuleDef, YaraScanSummary } from '../types/inspector';
	import { downloadBlob, formatBytes, formatHexOffset, severityMeta } from '../utils/format';
	import {
		DEFAULT_YARA_RULES,
		formatYaraRulesJson,
		validateYaraRulesJson
	} from '../utils/yaraLite';

	interface Props {
		fileSize: number;
		summary: YaraScanSummary | null;
		isScanning: boolean;
		onRun: (rules: YaraRuleDef[], maxScanBytes: number) => void;
		onJumpOffset: (offset: number, length?: number, label?: string) => void;
	}

	let { fileSize, summary, isScanning, onRun, onJumpOffset }: Props = $props();

	let rulesJson = $state(formatYaraRulesJson(DEFAULT_YARA_RULES));
	let jsonError = $state('');
	let maxScanBytes = $state(32 * 1024 * 1024);
	let showMatchedOnly = $state(true);
	let showEditor = $state(false);
	let importInputEl = $state<HTMLInputElement | null>(null);

	let resultsView = $derived(
		summary
			? summary.results
					.filter((r) => !showMatchedOnly || r.matched)
					.map((result) => ({
						result,
						meta: severityMeta(result.severity)
					}))
			: []
	);

	function handleRun() {
		const check = validateYaraRulesJson(rulesJson);
		if (check.error !== null) {
			jsonError = check.error;
			showEditor = true;
			return;
		}
		jsonError = '';
		onRun(check.rules, maxScanBytes);
	}

	function handleResetDefault() {
		rulesJson = formatYaraRulesJson(DEFAULT_YARA_RULES);
		jsonError = '';
	}

	function handleExportRules() {
		const check = validateYaraRulesJson(rulesJson);
		if (check.error !== null) {
			jsonError = check.error;
			return;
		}
		jsonError = '';
		downloadBlob(
			new Blob([formatYaraRulesJson(check.rules)], { type: 'application/json' }),
			'safehex-yara-lite-rules.json'
		);
	}

	async function handleImportFile(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		if (file.size > 1024 * 1024) {
			jsonError = 'Rule pack exceeds 1 MiB safety limit.';
			showEditor = true;
			return;
		}
		const text = await file.text();
		const check = validateYaraRulesJson(text);
		if (check.error !== null) {
			jsonError = check.error;
			rulesJson = text;
			showEditor = true;
			return;
		}
		rulesJson = formatYaraRulesJson(check.rules);
		jsonError = '';
	}
</script>

<input
	bind:this={importInputEl}
	type="file"
	accept=".json,application/json"
	onchange={(e) => void handleImportFile(e)}
	class="hidden"
/>

<div class="space-y-4">
	<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
		<div class="flex flex-wrap items-start justify-between gap-3">
			<div>
				<h2 class="text-sm font-bold text-slate-900">YARA-lite Custom Pattern Rules (Offline)</h2>
				<p class="mt-0.5 text-xs text-slate-500">
					Declarative JSON rules matching literal hex wildcards (<code class="font-mono">??</code>),
					ASCII/UTF-16LE strings, entropy, and size — zero regex eval or ReDoS risk. Starter rules
					are triage examples only.
				</p>
			</div>

			<div class="flex flex-wrap items-center gap-2">
				<button
					type="button"
					onclick={() => (showEditor = !showEditor)}
					class="cursor-pointer rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
				>
					{showEditor ? 'Hide JSON Editor' : 'Edit Rules JSON'}
				</button>
				<button
					type="button"
					onclick={() => importInputEl?.click()}
					class="cursor-pointer rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
				>
					Import .json
				</button>
				<button
					type="button"
					onclick={handleExportRules}
					class="cursor-pointer rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
				>
					Export .json
				</button>
			</div>
		</div>

		{#if showEditor}
			<div class="mt-3 space-y-2">
				<textarea
					bind:value={rulesJson}
					rows="14"
					spellcheck="false"
					aria-label="YARA-lite JSON rules"
					class="w-full rounded-xl border border-slate-300 bg-slate-50 p-3 font-mono text-[11px] leading-relaxed text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none"
				></textarea>
				<div class="flex justify-end">
					<button
						type="button"
						onclick={handleResetDefault}
						class="cursor-pointer text-[11px] font-semibold text-slate-500 hover:text-slate-800 hover:underline"
					>
						Reset to Starter Pack
					</button>
				</div>
			</div>
		{/if}

		{#if jsonError}
			<div
				role="alert"
				class="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2 text-xs text-red-800"
			>
				{jsonError}
			</div>
		{/if}

		<div class="mt-3 flex flex-wrap items-center justify-between gap-2">
			<div class="flex flex-wrap items-center gap-2">
				<label for="yara-cap-select" class="text-xs font-medium text-slate-600">Scan limit:</label>
				<select
					id="yara-cap-select"
					bind:value={maxScanBytes}
					class="rounded-xl border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-indigo-500 focus:outline-none"
				>
					<option value={8 * 1024 * 1024}>First 8 MiB</option>
					<option value={32 * 1024 * 1024}>First 32 MiB</option>
					<option value={128 * 1024 * 1024}>First 128 MiB</option>
					<option value={0}>Full file ({formatBytes(fileSize)})</option>
				</select>

				{#if summary}
					<label
						class="ml-2 inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-600"
					>
						<input
							type="checkbox"
							bind:checked={showMatchedOnly}
							class="h-3.5 w-3.5 rounded accent-indigo-600"
						/>
						<span>Show matched only</span>
					</label>
				{/if}
			</div>

			<button
				type="button"
				disabled={isScanning}
				onclick={handleRun}
				class="cursor-pointer rounded-xl bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-40"
			>
				{isScanning ? 'Scanning...' : 'Run Rules'}
			</button>
		</div>
	</section>

	{#if summary}
		<section class="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
			<div class="mb-3 flex flex-wrap items-center justify-between gap-2">
				<h3 class="text-xs font-bold tracking-wide text-slate-600 uppercase">
					Results ({summary.matchedRules} matched / {summary.totalRules} enabled rules)
				</h3>
				<span class="text-[11px] text-slate-500 tabular-nums">
					Scanned {formatBytes(summary.scannedBytes)}{summary.truncated ? ' (capped)' : ''}
					{#if summary.entropyUsed !== null}
						· Entropy {summary.entropyUsed.toFixed(2)}
					{/if}
				</span>
			</div>

			{#if resultsView.length === 0}
				<div
					class="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 text-xs text-emerald-800"
				>
					No enabled rules matched this file.
				</div>
			{:else}
				<ul class="space-y-2.5">
					{#each resultsView as item (item.result.ruleId)}
						<li
							class="rounded-xl border p-3.5 {item.result.matched
								? item.meta.borderClass
								: 'border-slate-200 bg-slate-50/60'}"
						>
							<div class="flex flex-wrap items-start justify-between gap-2">
								<div class="flex flex-wrap items-center gap-2">
									<span
										class="rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase {item.result
											.matched
											? item.meta.badgeClass
											: 'bg-slate-200 text-slate-600'}"
									>
										{item.result.matched ? item.meta.label : 'No match'}
									</span>
									<span class="text-xs font-bold text-slate-900">{item.result.ruleName}</span>
								</div>
								<span class="font-mono text-[10px] text-slate-500">{item.result.ruleId}</span>
							</div>

							<p class="mt-1 text-xs text-slate-700">{item.result.reason}</p>
							{#if item.result.description}
								<p class="mt-0.5 text-[11px] text-slate-500">{item.result.description}</p>
							{/if}

							{#if item.result.patternHits.length > 0}
								<div class="mt-2.5 space-y-1.5">
									{#each item.result.patternHits as hit (hit.patternId)}
										<div class="flex flex-wrap items-center gap-1.5 text-[11px]">
											<span
												class="rounded bg-white px-1.5 py-0.5 font-mono font-semibold text-slate-700 ring-1 ring-slate-200"
											>
												{hit.patternId} ({hit.type}, {hit.matchCount}×)
											</span>
											{#each hit.offsets as off (off)}
												<button
													type="button"
													onclick={() =>
														onJumpOffset(
															off,
															hit.length,
															`${item.result.ruleName}: ${hit.patternId}`
														)}
													class="cursor-pointer rounded bg-white px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 ring-1 ring-slate-200 hover:bg-indigo-50"
												>
													0x{formatHexOffset(off, 4)}
												</button>
											{/each}
										</div>
									{/each}
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	{/if}
</div>
