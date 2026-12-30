import type { FileHashes } from '../types/inspector';

const CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB constant RAM window

function generatePrimes(count: number): number[] {
	const primes: number[] = [];
	let candidate = 2;
	while (primes.length < count) {
		let isPrime = true;
		const limit = Math.floor(Math.sqrt(candidate));
		for (let i = 0; i < primes.length && primes[i] <= limit; i++) {
			if (candidate % primes[i] === 0) {
				isPrime = false;
				break;
			}
		}
		if (isPrime) primes.push(candidate);
		candidate++;
	}
	return primes;
}

const PRIMES_64 = generatePrimes(64);
const SHA256_INIT = new Uint32Array(8);
const SHA256_K = new Uint32Array(64);

for (let i = 0; i < 8; i++) {
	const root = Math.sqrt(PRIMES_64[i]);
	SHA256_INIT[i] = Math.floor((root - Math.floor(root)) * 0x100000000) >>> 0;
}
for (let i = 0; i < 64; i++) {
	const root = Math.cbrt(PRIMES_64[i]);
	SHA256_K[i] = Math.floor((root - Math.floor(root)) * 0x100000000) >>> 0;
}

function wordsToHex(words: Uint32Array): string {
	let out = '';
	for (let i = 0; i < words.length; i++) {
		out += (words[i] >>> 0).toString(16).padStart(8, '0');
	}
	return out;
}

function writeBitLengthBE(target: Uint8Array, totalBytes: number) {
	// totalBytes * 8 split into big-endian uint64 (safe up to 2^53 - 1 bytes)
	const high = Math.floor(totalBytes / 0x20000000) >>> 0;
	const low = (totalBytes << 3) >>> 0;
	target[56] = (high >>> 24) & 0xff;
	target[57] = (high >>> 16) & 0xff;
	target[58] = (high >>> 8) & 0xff;
	target[59] = high & 0xff;
	target[60] = (low >>> 24) & 0xff;
	target[61] = (low >>> 16) & 0xff;
	target[62] = (low >>> 8) & 0xff;
	target[63] = low & 0xff;
}

export class StreamingSha256 {
	private readonly state = new Uint32Array(SHA256_INIT);
	private readonly w = new Uint32Array(64);
	private readonly buf = new Uint8Array(64);
	private bufLen = 0;
	private totalBytes = 0;

	update(chunk: Uint8Array) {
		this.totalBytes += chunk.length;
		let offset = 0;

		if (this.bufLen > 0) {
			const need = 64 - this.bufLen;
			if (chunk.length < need) {
				this.buf.set(chunk, this.bufLen);
				this.bufLen += chunk.length;
				return;
			}
			this.buf.set(chunk.subarray(0, need), this.bufLen);
			this.compress(this.buf, 0);
			this.bufLen = 0;
			offset = need;
		}

		while (offset + 64 <= chunk.length) {
			this.compress(chunk, offset);
			offset += 64;
		}

		if (offset < chunk.length) {
			this.buf.set(chunk.subarray(offset), 0);
			this.bufLen = chunk.length - offset;
		}
	}

	digestHex(): string {
		const pad = new Uint8Array(this.buf);
		let len = this.bufLen;
		pad[len++] = 0x80;

		if (len > 56) {
			pad.fill(0, len, 64);
			this.compress(pad, 0);
			pad.fill(0, 0, 56);
		} else {
			pad.fill(0, len, 56);
		}

		writeBitLengthBE(pad, this.totalBytes);
		this.compress(pad, 0);
		return wordsToHex(this.state);
	}

	private compress(block: Uint8Array, offset: number) {
		const w = this.w;
		for (let i = 0; i < 16; i++) {
			const o = offset + i * 4;
			w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
		}
		for (let i = 16; i < 64; i++) {
			const x15 = w[i - 15];
			const x2 = w[i - 2];
			const s0 = ((x15 >>> 7) | (x15 << 25)) ^ ((x15 >>> 18) | (x15 << 14)) ^ (x15 >>> 3);
			const s1 = ((x2 >>> 17) | (x2 << 15)) ^ ((x2 >>> 19) | (x2 << 13)) ^ (x2 >>> 10);
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
		}

		let a = this.state[0];
		let b = this.state[1];
		let c = this.state[2];
		let d = this.state[3];
		let e = this.state[4];
		let f = this.state[5];
		let g = this.state[6];
		let h = this.state[7];

		for (let i = 0; i < 64; i++) {
			const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			const ch = (e & f) ^ (~e & g);
			const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
			const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const temp2 = (s0 + maj) >>> 0;

			h = g;
			g = f;
			f = e;
			e = (d + temp1) >>> 0;
			d = c;
			c = b;
			b = a;
			a = (temp1 + temp2) >>> 0;
		}

		this.state[0] = (this.state[0] + a) >>> 0;
		this.state[1] = (this.state[1] + b) >>> 0;
		this.state[2] = (this.state[2] + c) >>> 0;
		this.state[3] = (this.state[3] + d) >>> 0;
		this.state[4] = (this.state[4] + e) >>> 0;
		this.state[5] = (this.state[5] + f) >>> 0;
		this.state[6] = (this.state[6] + g) >>> 0;
		this.state[7] = (this.state[7] + h) >>> 0;
	}
}

export class StreamingSha1 {
	private readonly state = new Uint32Array([
		0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0
	]);
	private readonly w = new Uint32Array(80);
	private readonly buf = new Uint8Array(64);
	private bufLen = 0;
	private totalBytes = 0;

	update(chunk: Uint8Array) {
		this.totalBytes += chunk.length;
		let offset = 0;

		if (this.bufLen > 0) {
			const need = 64 - this.bufLen;
			if (chunk.length < need) {
				this.buf.set(chunk, this.bufLen);
				this.bufLen += chunk.length;
				return;
			}
			this.buf.set(chunk.subarray(0, need), this.bufLen);
			this.compress(this.buf, 0);
			this.bufLen = 0;
			offset = need;
		}

		while (offset + 64 <= chunk.length) {
			this.compress(chunk, offset);
			offset += 64;
		}

		if (offset < chunk.length) {
			this.buf.set(chunk.subarray(offset), 0);
			this.bufLen = chunk.length - offset;
		}
	}

	digestHex(): string {
		const pad = new Uint8Array(this.buf);
		let len = this.bufLen;
		pad[len++] = 0x80;

		if (len > 56) {
			pad.fill(0, len, 64);
			this.compress(pad, 0);
			pad.fill(0, 0, 56);
		} else {
			pad.fill(0, len, 56);
		}

		writeBitLengthBE(pad, this.totalBytes);
		this.compress(pad, 0);
		return wordsToHex(this.state);
	}

	private compress(block: Uint8Array, offset: number) {
		const w = this.w;
		for (let i = 0; i < 16; i++) {
			const o = offset + i * 4;
			w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
		}
		for (let i = 16; i < 80; i++) {
			const t = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
			w[i] = ((t << 1) | (t >>> 31)) >>> 0;
		}

		let a = this.state[0];
		let b = this.state[1];
		let c = this.state[2];
		let d = this.state[3];
		let e = this.state[4];

		for (let i = 0; i < 80; i++) {
			let f: number;
			let k: number;
			if (i < 20) {
				f = (b & c) | (~b & d);
				k = 0x5a827999;
			} else if (i < 40) {
				f = b ^ c ^ d;
				k = 0x6ed9eba1;
			} else if (i < 60) {
				f = (b & c) | (b & d) | (c & d);
				k = 0x8f1bbcdc;
			} else {
				f = b ^ c ^ d;
				k = 0xca62c1d6;
			}

			const temp = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) >>> 0;
			e = d;
			d = c;
			c = ((b << 30) | (b >>> 2)) >>> 0;
			b = a;
			a = temp;
		}

		this.state[0] = (this.state[0] + a) >>> 0;
		this.state[1] = (this.state[1] + b) >>> 0;
		this.state[2] = (this.state[2] + c) >>> 0;
		this.state[3] = (this.state[3] + d) >>> 0;
		this.state[4] = (this.state[4] + e) >>> 0;
	}
}

/** Computes SHA-256 and SHA-1 incrementally using constant-memory File.slice() chunks. */
export async function computeStreamingHashes(
	file: File,
	onProgress?: (fraction: number) => void
): Promise<FileHashes> {
	const sha256 = new StreamingSha256();
	const sha1 = new StreamingSha1();
	const total = file.size;

	if (total === 0) {
		onProgress?.(1);
		return {
			sha256: sha256.digestHex(),
			sha1: sha1.digestHex(),
			mode: 'streaming'
		};
	}

	let pos = 0;
	let lastReported = -1;

	while (pos < total) {
		const end = Math.min(total, pos + CHUNK_BYTES);
		const buf = await file.slice(pos, end).arrayBuffer();
		const bytes = new Uint8Array(buf);
		sha256.update(bytes);
		sha1.update(bytes);
		pos = end;

		const pct = Math.floor((pos / total) * 20); // emit every 5%
		if (pct !== lastReported || pos >= total) {
			lastReported = pct;
			onProgress?.(pos / total);
		}
	}

	return {
		sha256: sha256.digestHex(),
		sha1: sha1.digestHex(),
		mode: 'streaming'
	};
}
