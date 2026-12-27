<script lang="ts">
	import type { EntropyBlock } from '../types/inspector';
	import { classifyEntropy } from '../utils/entropy';
	import { formatBytes, formatHexOffset } from '../utils/format';

	interface Props {
		blocks: EntropyBlock[];
		fileSize: number;
		overall: number | null;
		isComputing?: boolean;
		onJumpOffset: (offset: number) => void;
		onCompute?: () => void;
	}

	let { blocks, fileSize, overall, isComputing = false, onJumpOffset, onCompute }: Props = $props();

	let canvasEl = $state<HTMLCanvasElement | null>(null);
	let hoveredIndex = $state<number | null>(null);
	let containerWidth = $state(600);

	const HEIGHT = 48;

	let activeBlock = $derived(
		hoveredIndex !== null && blocks[hoveredIndex] ? blocks[hoveredIndex] : null
	);
	let activeInfo = $derived(activeBlock ? classifyEntropy(activeBlock.entropy) : null);
	let overallInfo = $derived(overall !== null ? classifyEntropy(overall) : null);

	$effect(() => {
		const el = canvasEl;
		if (!el) return;
		const parent = el.parentElement;
		if (!parent) return;

		const observer = new ResizeObserver((entries) => {
			for (const entry of entries) {
				containerWidth = Math.max(120, Math.floor(entry.contentRect.width));
			}
		});
		observer.observe(parent);
		return () => observer.disconnect();
	});

	$effect(() => {
		const el = canvasEl;
		if (!el) return;
		const width = containerWidth;
		const dpr = window.devicePixelRatio || 1;
		el.width = Math.floor(width * dpr);
		el.height = Math.floor(HEIGHT * dpr);

		const ctx = el.getContext('2d');
		if (!ctx) return;
		ctx.scale(dpr, dpr);
		ctx.clearRect(0, 0, width, HEIGHT);

		ctx.fillStyle = '#f1f5f9';
		ctx.fillRect(0, 0, width, HEIGHT);

		if (blocks.length === 0) return;

		const barWidth = width / blocks.length;
		for (let i = 0; i < blocks.length; i++) {
			const block = blocks[i];
			const cls = classifyEntropy(block.entropy);
			const h = Math.max(4, (block.entropy / 8) * (HEIGHT - 4));
			const x = i * barWidth;
			const w = Math.max(1, barWidth + 0.4);

			ctx.fillStyle = cls.barColor;
			ctx.fillRect(x, HEIGHT - h, w, h);

			if (hoveredIndex === i) {
				ctx.fillStyle = 'rgba(15, 23, 42, 0.25)';
				ctx.fillRect(x, 0, Math.max(2, w), HEIGHT);
			}
		}

		// Subtle reference line at 7.4 bits/byte (compressed / encrypted threshold)
		const refY = HEIGHT - (7.4 / 8) * (HEIGHT - 4);
		ctx.strokeStyle = 'rgba(15, 23, 42, 0.35)';
		ctx.setLineDash([4, 3]);
		ctx.beginPath();
		ctx.moveTo(0, refY);
		ctx.lineTo(width, refY);
		ctx.stroke();
		ctx.setLineDash([]);
	});

	function indexFromClientX(clientX: number): number | null {
		if (!canvasEl || blocks.length === 0) return null;
		const rect = canvasEl.getBoundingClientRect();
		const ratio = (clientX - rect.left) / Math.max(1, rect.width);
		return Math.max(0, Math.min(blocks.length - 1, Math.floor(ratio * blocks.length)));
	}

	function handleMove(event: MouseEvent) {
		hoveredIndex = indexFromClientX(event.clientX);
	}

	function handleClick(event: MouseEvent) {
		const idx = indexFromClientX(event.clientX);
		if (idx !== null && blocks[idx]) {
			onJumpOffset(blocks[idx].offset);
		}
	}

	function handleKeydown(event: KeyboardEvent) {
		if (blocks.length === 0) return;
		const cur = hoveredIndex ?? 0;
		if (event.key === 'ArrowRight') {
			event.preventDefault();
			hoveredIndex = Math.min(blocks.length - 1, cur + 1);
		} else if (event.key === 'ArrowLeft') {
			event.preventDefault();
			hoveredIndex = Math.max(0, cur - 1);
		} else if (event.key === 'Enter' || event.key === ' ') {
			event.preventDefault();
			const target = blocks[hoveredIndex ?? 0];
			if (target) onJumpOffset(target.offset);
		}
	}
</script>

<div class="rounded-xl border border-slate-200 bg-white p-3">
	<div class="mb-2 flex flex-wrap items-center justify-between gap-2">
		<div class="flex flex-wrap items-center gap-2 text-xs">
			<span class="font-semibold text-slate-900">Shannon Entropy Map</span>
			{#if overall !== null && overallInfo}
				<span
					class="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-medium {overallInfo.textClass}"
				>
					{overall.toFixed(2)} / 8.00 · {overallInfo.label}
				</span>
			{/if}
			{#if fileSize > 64 * 1024 * 1024 && blocks.length > 0}
				<span class="text-[11px] text-slate-400">(Sampled across large file)</span>
			{/if}
		</div>

		{#if blocks.length === 0 && onCompute}
			<button
				type="button"
				onclick={onCompute}
				disabled={isComputing}
				class="rounded-lg bg-slate-900 px-2.5 py-1 text-xs font-medium text-white transition hover:bg-slate-800 disabled:opacity-50"
			>
				{isComputing ? 'Scanning...' : 'Scan Full Entropy Map'}
			</button>
		{:else if activeBlock && activeInfo}
			<span class="font-mono text-[11px] text-slate-600">
				0x{formatHexOffset(activeBlock.offset)} ({formatBytes(activeBlock.size)}) ·
				<strong class={activeInfo.textClass}>{activeBlock.entropy.toFixed(2)}</strong> bits/B
			</span>
		{:else if blocks.length > 0}
			<span class="text-[11px] text-slate-400">Click any bar to jump to offset</span>
		{/if}
	</div>

	{#if blocks.length > 0}
		<div class="w-full overflow-hidden rounded-lg border border-slate-200">
			<canvas
				bind:this={canvasEl}
				style="height: {HEIGHT}px; width: 100%;"
				class="block cursor-crosshair focus:outline-2 focus:outline-indigo-500"
				tabindex="0"
				role="slider"
				aria-label="Shannon entropy map, click or use arrows to inspect blocks"
				aria-valuemin={0}
				aria-valuemax={Math.max(0, blocks.length - 1)}
				aria-valuenow={hoveredIndex ?? 0}
				onmousemove={handleMove}
				onmouseleave={() => (hoveredIndex = null)}
				onclick={handleClick}
				onkeydown={handleKeydown}
			></canvas>
		</div>

		<div class="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500">
			<span class="inline-flex items-center gap-1.5">
				<span class="h-2.5 w-2.5 rounded-xs bg-sky-400"></span> &lt; 3.5 Sparse
			</span>
			<span class="inline-flex items-center gap-1.5">
				<span class="h-2.5 w-2.5 rounded-xs bg-emerald-500"></span> 3.5–6.0 Text / Structured
			</span>
			<span class="inline-flex items-center gap-1.5">
				<span class="h-2.5 w-2.5 rounded-xs bg-amber-500"></span> 6.0–7.4 Dense / Code
			</span>
			<span class="inline-flex items-center gap-1.5">
				<span class="h-2.5 w-2.5 rounded-xs bg-red-500"></span> ≥ 7.4 Compressed / Encrypted
			</span>
		</div>
	{:else}
		<div
			class="flex h-12 items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500"
		>
			{isComputing
				? 'Calculating block entropy...'
				: 'Run entropy scan to visualize packed or encrypted regions.'}
		</div>
	{/if}
</div>
