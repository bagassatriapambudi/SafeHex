export interface EntropyClassification {
	level: 'low' | 'normal' | 'high' | 'encrypted';
	label: string;
	barColor: string;
	textClass: string;
}

/** Computes Shannon entropy (0..8 bits/byte) from a 256-bin histogram. */
export function calculateEntropyFromCounts(counts: Uint32Array, totalBytes: number): number {
	if (totalBytes <= 0) return 0;

	let entropy = 0;
	for (let i = 0; i < 256; i++) {
		const count = counts[i];
		if (count === 0) continue;
		const p = count / totalBytes;
		entropy -= p * Math.log2(p);
	}

	if (entropy < 0) return 0;
	if (entropy > 8) return 8;
	return entropy;
}

/** Computes Shannon entropy (0..8 bits/byte) directly over a byte slice. */
export function calculateShannonEntropy(bytes: Uint8Array): number {
	if (bytes.length === 0) return 0;

	const counts = new Uint32Array(256);
	for (let i = 0; i < bytes.length; i++) {
		counts[bytes[i]]++;
	}

	return calculateEntropyFromCounts(counts, bytes.length);
}

/** Maps an entropy value to a human-readable category and heatmap color. */
export function classifyEntropy(entropy: number): EntropyClassification {
	if (entropy < 3.5) {
		return {
			level: 'low',
			label: 'Uniform / Sparse',
			barColor: '#38bdf8', // sky-400
			textClass: 'text-sky-700'
		};
	}
	if (entropy < 6.0) {
		return {
			level: 'normal',
			label: 'Plain Text / Structured',
			barColor: '#10b981', // emerald-500
			textClass: 'text-emerald-700'
		};
	}
	if (entropy < 7.4) {
		return {
			level: 'high',
			label: 'Dense / Code / Media',
			barColor: '#f59e0b', // amber-500
			textClass: 'text-amber-700'
		};
	}
	return {
		level: 'encrypted',
		label: 'Compressed / Encrypted / Packed',
		barColor: '#ef4444', // red-500
		textClass: 'text-red-700'
	};
}
