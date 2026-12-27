<script lang="ts">
	import type { HexBookmark } from '../types/inspector';
	import { formatHexOffset } from '../utils/format';

	interface Props {
		fileSize: number;
		selectedOffset: number;
		bytes: Uint8Array<ArrayBuffer> | null;
		bookmarks: HexBookmark[];
		onAddBookmark: (offset: number, label: string, color: string) => void;
		onRemoveBookmark: (id: string) => void;
		onJumpOffset: (offset: number) => void;
	}

	let {
		fileSize,
		selectedOffset,
		bytes,
		bookmarks,
		onAddBookmark,
		onRemoveBookmark,
		onJumpOffset
	}: Props = $props();

	let littleEndian = $state(true);
	let bookmarkLabel = $state('');
	let bookmarkColor = $state('#6366f1');

	const COLOR_SWATCHES = ['#6366f1', '#ef4444', '#f59e0b', '#10b981', '#0ea5e9'];

	let decoded = $derived.by(() => {
		if (!bytes || bytes.length === 0) return null;
		const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
		const u8 = view.getUint8(0);
		const asciiChar =
			u8 >= 0x20 && u8 <= 0x7e
				? `'${String.fromCharCode(u8)}'`
				: u8 === 0
					? '\\0'
					: 'Non-printable';

		return {
			hex: `0x${u8.toString(16).toUpperCase().padStart(2, '0')}`,
			bin: u8.toString(2).padStart(8, '0'),
			ascii: asciiChar,
			u8: `${u8}`,
			i8: `${view.getInt8(0)}`,
			u16: bytes.length >= 2 ? `${view.getUint16(0, littleEndian)}` : '—',
			i16: bytes.length >= 2 ? `${view.getInt16(0, littleEndian)}` : '—',
			u32: bytes.length >= 4 ? `${view.getUint32(0, littleEndian)}` : '—',
			i32: bytes.length >= 4 ? `${view.getInt32(0, littleEndian)}` : '—',
			f32: bytes.length >= 4 ? formatFloat(view.getFloat32(0, littleEndian)) : '—',
			u64: bytes.length >= 8 ? view.getBigUint64(0, littleEndian).toString() : '—',
			f64: bytes.length >= 8 ? formatFloat(view.getFloat64(0, littleEndian)) : '—'
		};
	});

	function formatFloat(val: number): string {
		if (Number.isNaN(val)) return 'NaN';
		if (!Number.isFinite(val)) return val > 0 ? '+Infinity' : '-Infinity';
		const abs = Math.abs(val);
		if (abs > 0 && (abs < 1e-4 || abs >= 1e6)) return val.toExponential(4);
		return Number(val.toPrecision(6)).toString();
	}

	function handleSaveBookmark(event: SubmitEvent) {
		event.preventDefault();
		const label = bookmarkLabel.trim() || `Offset 0x${formatHexOffset(selectedOffset, 4)}`;
		onAddBookmark(selectedOffset, label, bookmarkColor);
		bookmarkLabel = '';
	}
</script>

<div class="flex flex-col gap-4">
	<div class="rounded-xl border border-slate-200 bg-white p-4">
		<div class="mb-3 flex items-center justify-between gap-2">
			<div>
				<h3 class="text-sm font-semibold text-slate-900">Byte Inspector</h3>
				<p class="font-mono text-xs text-slate-500">
					Offset 0x{formatHexOffset(selectedOffset)} ({selectedOffset.toLocaleString()})
				</p>
			</div>

			<div
				class="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px] font-medium"
			>
				<button
					type="button"
					onclick={() => (littleEndian = true)}
					class="rounded-md px-2 py-1 transition {littleEndian
						? 'bg-slate-900 text-white'
						: 'text-slate-600 hover:text-slate-900'}"
				>
					LE
				</button>
				<button
					type="button"
					onclick={() => (littleEndian = false)}
					class="rounded-md px-2 py-1 transition {!littleEndian
						? 'bg-slate-900 text-white'
						: 'text-slate-600 hover:text-slate-900'}"
				>
					BE
				</button>
			</div>
		</div>

		{#if decoded && fileSize > 0}
			<dl class="divide-y divide-slate-100 text-xs">
				{#each [['Hex / ASCII', `${decoded.hex} (${decoded.ascii})`], ['Binary', decoded.bin], ['uint8 / int8', `${decoded.u8} / ${decoded.i8}`], ['uint16', decoded.u16], ['int16', decoded.i16], ['uint32', decoded.u32], ['int32', decoded.i32], ['float32', decoded.f32], ['uint64', decoded.u64], ['float64', decoded.f64]] as [label, value] (label)}
					<div class="flex items-center justify-between gap-3 py-1.5">
						<dt class="shrink-0 text-slate-500">{label}</dt>
						<dd class="truncate font-mono text-slate-900" title={value}>{value}</dd>
					</div>
				{/each}
			</dl>
		{:else}
			<p class="py-4 text-center text-xs text-slate-400">
				Select a byte in the hex view to inspect values.
			</p>
		{/if}
	</div>

	<div class="rounded-xl border border-slate-200 bg-white p-4">
		<h3 class="mb-2 text-sm font-semibold text-slate-900">
			Bookmarks
			<span class="ml-1 text-xs font-normal text-slate-400">({bookmarks.length})</span>
		</h3>

		<form onsubmit={handleSaveBookmark} class="mb-3 space-y-2">
			<input
				type="text"
				bind:value={bookmarkLabel}
				placeholder="Label offset 0x{formatHexOffset(selectedOffset, 4)}..."
				maxlength={60}
				class="w-full rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none"
			/>
			<div class="flex items-center justify-between gap-2">
				<div class="flex items-center gap-1.5">
					{#each COLOR_SWATCHES as swatch (swatch)}
						<button
							type="button"
							aria-label="Pick bookmark color {swatch}"
							onclick={() => (bookmarkColor = swatch)}
							style="background-color: {swatch};"
							class="h-4 w-4 rounded-full transition {bookmarkColor === swatch
								? 'ring-2 ring-slate-900 ring-offset-1'
								: 'opacity-70 hover:opacity-100'}"
						></button>
					{/each}
				</div>
				<button
					type="submit"
					disabled={fileSize === 0}
					class="rounded-lg bg-slate-900 px-2.5 py-1 text-xs font-medium text-white transition hover:bg-slate-800 disabled:opacity-50"
				>
					+ Bookmark
				</button>
			</div>
		</form>

		{#if bookmarks.length === 0}
			<p class="py-2 text-center text-[11px] text-slate-400">No bookmarks saved for this file.</p>
		{:else}
			<ul class="max-h-56 divide-y divide-slate-100 overflow-y-auto">
				{#each bookmarks as bm (bm.id)}
					<li class="flex items-center justify-between gap-2 py-1.5">
						<button
							type="button"
							onclick={() => onJumpOffset(bm.offset)}
							class="flex min-w-0 flex-1 items-center gap-2 text-left hover:text-indigo-600"
						>
							<span class="h-2.5 w-2.5 shrink-0 rounded-full" style="background-color: {bm.color};"
							></span>
							<span class="min-w-0 flex-1">
								<span class="block truncate text-xs font-medium text-slate-800">{bm.label}</span>
								<span class="font-mono text-[10px] text-slate-400">
									0x{formatHexOffset(bm.offset)}
								</span>
							</span>
						</button>
						<button
							type="button"
							aria-label="Remove bookmark {bm.label}"
							onclick={() => onRemoveBookmark(bm.id)}
							class="rounded p-1 text-xs text-slate-400 hover:bg-red-50 hover:text-red-600"
						>
							✕
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</div>
