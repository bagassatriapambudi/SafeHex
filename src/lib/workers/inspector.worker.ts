import type {
	ArchiveEntry,
	BinaryDiffReport,
	DiffRegion,
	EntropyBlock,
	ExternalReference,
	ExtractedString,
	FileHashes,
	InspectionReport,
	WorkerCommand,
	WorkerResponse,
	YaraPatternHit,
	YaraRuleDef,
	YaraRuleResult
} from '../types/inspector';
import { computeStreamingHashes } from '../utils/streamingHash';
import { compileYaraRules, foldAsciiLower } from '../utils/yaraLite';
import { calculateEntropyFromCounts } from '../utils/entropy';
import { parseFormatDetails } from '../utils/headerParsers';
import { attachEntryRisks, runRiskAnalysis, sanitizeEntryFileName } from '../utils/riskRules';
import { detectSignatures, getFileExtension, HEADER_SCAN_BYTES } from '../utils/signatures';

interface WorkerScopeLike {
	postMessage: (message: WorkerResponse, transfer?: Transferable[]) => void;
	onmessage: ((event: MessageEvent<WorkerCommand>) => void) | null;
}

const workerScope = self as unknown as WorkerScopeLike;

const WEBCRYPTO_FAST_HASH_BYTES = 64 * 1024 * 1024; // Hardware Web Crypto up to 64 MiB; streaming above
const MAX_DIFF_REGIONS = 500;
const DIFF_SAMPLE_BYTES = 16;
const YARA_MAX_OFFSETS_PER_PATTERN = 10;
const YARA_MAX_HITS_PER_PATTERN = 1000;
const MAX_CD_READ_BYTES = 64 * 1024 * 1024; // 64 MiB cap for ZIP Central Directory
const MAX_ARCHIVE_ENTRIES = 50_000;
const MAX_ENTROPY_FULL_BYTES = 64 * 1024 * 1024; // Sample evenly above 64 MiB for responsiveness
const MAX_EXTRACT_BYTES = 100 * 1024 * 1024; // 100 MiB safety ceiling per extracted entry
const MAX_STRING_LENGTH = 512;
const MAX_RELS_FILES = 32;
const MAX_RELS_ENTRY_BYTES = 256 * 1024; // 256 KiB safety cap per .rels XML
const MAX_EXTERNAL_REFS = 100;

const ZIP_LIKE_EXTS = new Set([
	'zip',
	'jar',
	'war',
	'aar',
	'apk',
	'ipa',
	'xpi',
	'whl',
	'docx',
	'docm',
	'xlsx',
	'xlsm',
	'pptx',
	'pptm',
	'epub',
	'odt',
	'ods',
	'odp',
	'cbz'
]);

const URL_RE = /\bhttps?:\/\/[^\s"'<>]+/i;
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/;
const WIN_PATH_RE = /[a-zA-Z]:\\(?:[^\\/:*?"<>|\r\n]+\\?)+/;
const UNIX_PATH_RE =
	/(?:^|\s)\/(?:etc|usr|bin|sbin|var|tmp|home|root|opt|proc|dev|lib)\/[^\s"'<>]*/;
const REL_TAG_RE = /<Relationship\b([^>]*)\/?>/gi;
const ATTR_MODE_RE = /\bTargetMode\s*=\s*(['"])\s*external\s*\1/i;
const ATTR_TARGET_RE = /\bTarget\s*=\s*(['"])([^'"]*)\1/i;
const ATTR_TYPE_RE = /\bType\s*=\s*(['"])([^'"]*)\1/i;

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
	let c = i;
	for (let k = 0; k < 8; k++) {
		c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
	}
	CRC32_TABLE[i] = c >>> 0;
}

function computeCrc32(bytes: Uint8Array): number {
	let crc = 0xffffffff;
	for (let i = 0; i < bytes.length; i++) {
		crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
	}
	return (crc ^ 0xffffffff) >>> 0;
}

function post(message: WorkerResponse, transfer?: Transferable[]) {
	if (transfer && transfer.length > 0) {
		workerScope.postMessage(message, transfer);
	} else {
		workerScope.postMessage(message);
	}
}

function emitProgress(requestId: string, stage: string, percent: number) {
	post({
		type: 'PROGRESS',
		requestId,
		stage,
		percent: Math.max(0, Math.min(100, Math.round(percent)))
	});
}

async function readSlice(
	file: File,
	offset: number,
	length: number
): Promise<Uint8Array<ArrayBuffer>> {
	const start = Math.max(0, Math.floor(offset));
	const end = Math.min(file.size, start + Math.max(0, Math.floor(length)));
	const buf = await file.slice(start, end).arrayBuffer();
	return new Uint8Array(buf);
}

function bufferToHex(buf: ArrayBuffer): string {
	const view = new Uint8Array(buf);
	let hex = '';
	for (let i = 0; i < view.length; i++) {
		hex += view[i].toString(16).padStart(2, '0');
	}
	return hex;
}

async function computeFileHashes(
	file: File,
	onProgress?: (fraction: number) => void
): Promise<FileHashes> {
	if (file.size <= WEBCRYPTO_FAST_HASH_BYTES) {
		const buf = await file.arrayBuffer();
		const [sha256Buf, sha1Buf] = await Promise.all([
			crypto.subtle.digest('SHA-256', buf),
			crypto.subtle.digest('SHA-1', buf)
		]);
		onProgress?.(1);
		return {
			sha256: bufferToHex(sha256Buf),
			sha1: bufferToHex(sha1Buf),
			mode: 'webcrypto'
		};
	}

	return computeStreamingHashes(file, onProgress);
}

/** Fast approximate Shannon entropy over up to 1 MiB for immediate risk screening. */
async function sampleOverallEntropy(file: File): Promise<number | null> {
	if (file.size === 0) return 0;

	const counts = new Uint32Array(256);
	let totalBytes = 0;

	if (file.size <= 1024 * 1024) {
		const bytes = await readSlice(file, 0, file.size);
		for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
		totalBytes = bytes.length;
	} else {
		const sampleCount = 4;
		const sampleSize = 256 * 1024;
		const maxStart = Math.max(0, file.size - sampleSize);
		for (let s = 0; s < sampleCount; s++) {
			const offset = Math.floor((maxStart * s) / (sampleCount - 1));
			const chunk = await readSlice(file, offset, sampleSize);
			for (let i = 0; i < chunk.length; i++) counts[chunk[i]]++;
			totalBytes += chunk.length;
		}
	}

	return calculateEntropyFromCounts(counts, totalBytes);
}

function parseDosDateTime(modDate: number, modTime: number): string {
	const year = 1980 + ((modDate >> 9) & 0x7f);
	const month = (modDate >> 5) & 0x0f;
	const day = modDate & 0x1f;
	if (month < 1 || month > 12 || day < 1 || day > 31) return '—';

	const hour = (modTime >> 11) & 0x1f;
	const min = (modTime >> 5) & 0x3f;
	const sec = (modTime & 0x1f) * 2;
	const pad = (n: number) => n.toString().padStart(2, '0');

	return `${year}-${pad(month)}-${pad(day)} ${pad(hour)}:${pad(min)}:${pad(sec)}`;
}

/** Reads ZIP Central Directory metadata strictly without decompressing any payload. */
async function parseZipArchive(file: File): Promise<{
	isZipLike: boolean;
	entries: ArchiveEntry[];
	totalUncompressedSize: number;
	eocdOffset: number | null;
}> {
	if (file.size < 22) {
		return { isZipLike: false, entries: [], totalUncompressedSize: 0, eocdOffset: null };
	}

	const tailLength = Math.min(file.size, 65535 + 22);
	const tailOffset = file.size - tailLength;
	const tail = await readSlice(file, tailOffset, tailLength);
	const tailView = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
	// Scan backwards for exact EOCD signature (0x06054b50) matching comment length
	let eocdPos = -1;
	for (let i = tail.length - 22; i >= 0; i--) {
		if (tailView.getUint32(i, true) === 0x06054b50) {
			const commentLen = tailView.getUint16(i + 20, true);
			if (i + 22 + commentLen === tail.length) {
				eocdPos = i;
				break;
			}
		}
	}

	if (eocdPos === -1) {
		return { isZipLike: false, entries: [], totalUncompressedSize: 0, eocdOffset: null };
	}

	let totalEntries = tailView.getUint16(eocdPos + 10, true);
	let cdSize = tailView.getUint32(eocdPos + 12, true);
	let cdOffset = tailView.getUint32(eocdPos + 16, true);
	const eocdAbsOffset = tailOffset + eocdPos;

	// Resolve ZIP64 End of Central Directory record when standard 32-bit/16-bit fields saturate
	if (
		(totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) &&
		eocdAbsOffset >= 20
	) {
		const locator = await readSlice(file, eocdAbsOffset - 20, 20);
		const locView = new DataView(locator.buffer, locator.byteOffset, locator.byteLength);
		if (locView.getUint32(0, true) === 0x07064b50) {
			const z64Offset = Number(locView.getBigUint64(8, true));
			if (Number.isSafeInteger(z64Offset) && z64Offset >= 0 && z64Offset + 56 <= file.size) {
				const z64Bytes = await readSlice(file, z64Offset, 56);
				const z64View = new DataView(z64Bytes.buffer, z64Bytes.byteOffset, z64Bytes.byteLength);
				if (z64View.getUint32(0, true) === 0x06064b50) {
					totalEntries = Number(z64View.getBigUint64(32, true));
					cdSize = Number(z64View.getBigUint64(40, true));
					cdOffset = Number(z64View.getBigUint64(48, true));
				}
			}
		}
	}

	if (totalEntries === 0) {
		return { isZipLike: true, entries: [], totalUncompressedSize: 0, eocdOffset: eocdAbsOffset };
	}

	if (
		!Number.isSafeInteger(cdOffset) ||
		!Number.isSafeInteger(cdSize) ||
		cdOffset < 0 ||
		cdOffset >= file.size ||
		cdSize <= 0
	) {
		return { isZipLike: false, entries: [], totalUncompressedSize: 0, eocdOffset: null };
	}

	const readLen = Math.min(cdSize, MAX_CD_READ_BYTES, file.size - cdOffset);
	const cdBytes = await readSlice(file, cdOffset, readLen);
	const cdView = new DataView(cdBytes.buffer, cdBytes.byteOffset, cdBytes.byteLength);
	const decoder = new TextDecoder('utf-8', { fatal: false });

	const entries: ArchiveEntry[] = [];
	const entryCap = Math.min(totalEntries, MAX_ARCHIVE_ENTRIES);
	let pos = 0;
	let totalUncompressedSize = 0;

	while (pos + 46 <= cdBytes.length && entries.length < entryCap) {
		if (cdView.getUint32(pos, true) !== 0x02014b50) break;

		const flags = cdView.getUint16(pos + 8, true);
		const method = cdView.getUint16(pos + 10, true);
		const modTime = cdView.getUint16(pos + 12, true);
		const modDate = cdView.getUint16(pos + 14, true);
		const crc32 = cdView.getUint32(pos + 16, true);
		let compressedSize = cdView.getUint32(pos + 20, true);
		let uncompressedSize = cdView.getUint32(pos + 24, true);
		const nameLen = cdView.getUint16(pos + 28, true);
		const extraLen = cdView.getUint16(pos + 30, true);
		const commentLen = cdView.getUint16(pos + 32, true);
		let localHeaderOffset = cdView.getUint32(pos + 42, true);

		const recordEnd = pos + 46 + nameLen + extraLen + commentLen;
		if (recordEnd > cdBytes.length) break;

		const nameBytes = cdBytes.subarray(pos + 46, pos + 46 + nameLen);
		const name = decoder.decode(nameBytes);

		// Parse ZIP64 Extended Information extra field (0x0001) when needed
		if (
			extraLen > 0 &&
			(uncompressedSize === 0xffffffff ||
				compressedSize === 0xffffffff ||
				localHeaderOffset === 0xffffffff)
		) {
			let exPos = pos + 46 + nameLen;
			const exEnd = exPos + extraLen;
			while (exPos + 4 <= exEnd) {
				const headerId = cdView.getUint16(exPos, true);
				const dataSize = cdView.getUint16(exPos + 2, true);
				const fieldStart = exPos + 4;
				const fieldEnd = fieldStart + dataSize;
				if (fieldEnd > exEnd) break;

				if (headerId === 0x0001) {
					let cur = fieldStart;
					if (uncompressedSize === 0xffffffff && cur + 8 <= fieldEnd) {
						uncompressedSize = Number(cdView.getBigUint64(cur, true));
						cur += 8;
					}
					if (compressedSize === 0xffffffff && cur + 8 <= fieldEnd) {
						compressedSize = Number(cdView.getBigUint64(cur, true));
						cur += 8;
					}
					if (localHeaderOffset === 0xffffffff && cur + 8 <= fieldEnd) {
						localHeaderOffset = Number(cdView.getBigUint64(cur, true));
					}
					break;
				}
				exPos = fieldEnd;
			}
		}

		const isDirectory = name.endsWith('/') || name.endsWith('\\');
		const compressionRatio = isDirectory
			? 0
			: compressedSize > 0
				? uncompressedSize / compressedSize
				: uncompressedSize > 0
					? uncompressedSize
					: 1;

		if (!isDirectory) {
			totalUncompressedSize += uncompressedSize;
		}

		entries.push({
			index: entries.length,
			name,
			isDirectory,
			compressedSize,
			uncompressedSize,
			crc32,
			method,
			encrypted: (flags & 0x01) !== 0,
			localHeaderOffset,
			lastModified: parseDosDateTime(modDate, modTime),
			compressionRatio,
			risks: []
		});

		pos = recordEnd;
	}

	return {
		isZipLike: entries.length > 0,
		entries,
		totalUncompressedSize,
		eocdOffset: entries.length > 0 ? eocdAbsOffset : null
	};
}

async function handleInspectFile(requestId: string, file: File, computeHashes: boolean) {
	emitProgress(requestId, 'Scanning magic bytes...', 10);
	const header = await readSlice(file, 0, HEADER_SCAN_BYTES);
	const detectedSignatures = detectSignatures(header);
	const extension = getFileExtension(file.name);

	emitProgress(requestId, 'Parsing format headers...', 25);
	const { sections: headerSections, signals: formatSignals } = await parseFormatDetails(
		file,
		header,
		detectedSignatures
	);

	const hasZipSig = detectedSignatures.some((m) =>
		['zip', 'zip-empty', 'zip-spanned'].includes(m.signature.id)
	);

	let isZipLike = false;
	let archiveEntries: ArchiveEntry[] = [];
	let totalUncompressedSize = 0;
	let externalRefs: ExternalReference[] = [];
	let isPolyglotZip = false;
	let polyglotZipOffset: number | undefined;

	if (file.size >= 22) {
		emitProgress(requestId, 'Scanning archive directory & polyglot trailer...', 45);
		const parsed = await parseZipArchive(file);
		isZipLike = parsed.isZipLike;
		archiveEntries = parsed.entries;
		totalUncompressedSize = parsed.totalUncompressedSize;
		if (isZipLike) {
			externalRefs = await parseOfficeExternalRels(file, archiveEntries);
			if (!hasZipSig && !ZIP_LIKE_EXTS.has(extension)) {
				isPolyglotZip = true;
				let minOff = Infinity;
				for (const entry of archiveEntries) {
					if (entry.localHeaderOffset >= 0 && entry.localHeaderOffset < minOff) {
						minOff = entry.localHeaderOffset;
					}
				}
				polyglotZipOffset = Number.isFinite(minOff) ? minOff : (parsed.eocdOffset ?? undefined);
			}
		}
	}

	emitProgress(requestId, 'Sampling entropy...', 62);
	const overallEntropy = await sampleOverallEntropy(file);

	let hashes: FileHashes | null = null;
	if (computeHashes) {
		const label =
			file.size > WEBCRYPTO_FAST_HASH_BYTES
				? 'Streaming SHA-256 & SHA-1 hashes...'
				: 'Computing SHA-256 & SHA-1 hashes...';
		emitProgress(requestId, label, 70);
		hashes = await computeFileHashes(file, (fraction) => {
			emitProgress(requestId, label, 70 + fraction * 20);
		});
	}

	emitProgress(requestId, 'Running security heuristics...', 92);
	const findings = runRiskAnalysis({
		fileName: file.name,
		fileSize: file.size,
		extension,
		detectedSignatures,
		archiveEntries,
		isZipLike,
		totalUncompressedSize,
		overallEntropy,
		externalRefs,
		formatSignals,
		isPolyglotZip,
		polyglotZipOffset
	});

	const flaggedEntries = attachEntryRisks(archiveEntries, findings);

	const report: InspectionReport = {
		fileName: file.name,
		fileSize: file.size,
		extension,
		detectedSignatures,
		headerSections,
		hashes,
		archiveEntries: flaggedEntries,
		isZipLike,
		totalUncompressedSize,
		findings,
		overallEntropy,
		externalRefs,
		formatSignals,
		isPolyglotZip,
		polyglotZipOffset,
		inspectedAt: new Date().toISOString()
	};

	emitProgress(requestId, 'Done', 100);
	post({ type: 'INSPECT_DONE', requestId, report });
}

async function handleReadRange(requestId: string, file: File, offset: number, length: number) {
	const bytes = await readSlice(file, offset, length);
	post({ type: 'RANGE_DONE', requestId, offset: Math.max(0, Math.floor(offset)), bytes }, [
		bytes.buffer
	]);
}

async function handleComputeEntropy(requestId: string, file: File, maxBlocks: number) {
	if (file.size === 0) {
		post({ type: 'ENTROPY_DONE', requestId, blocks: [], overall: 0 });
		return;
	}

	const blockCount = Math.max(1, Math.min(Math.max(1, maxBlocks), Math.ceil(file.size / 256)));
	const blockSize = Math.ceil(file.size / blockCount);
	const fullScan = file.size <= MAX_ENTROPY_FULL_BYTES;
	const perBlockSampleCap = 256 * 1024;
	const subChunkSize = 4 * 1024 * 1024;

	const overallCounts = new Uint32Array(256);
	let overallTotal = 0;
	const blocks: EntropyBlock[] = [];
	let lastPercent = -1;

	for (let b = 0; b < blockCount; b++) {
		const start = b * blockSize;
		if (start >= file.size) break;
		const actualSize = Math.min(blockSize, file.size - start);

		const blockCounts = new Uint32Array(256);
		let blockTotal = 0;

		if (fullScan || actualSize <= perBlockSampleCap) {
			let cur = start;
			const end = start + actualSize;
			while (cur < end) {
				const chunk = await readSlice(file, cur, Math.min(subChunkSize, end - cur));
				for (let i = 0; i < chunk.length; i++) {
					const val = chunk[i];
					blockCounts[val]++;
					overallCounts[val]++;
				}
				blockTotal += chunk.length;
				overallTotal += chunk.length;
				cur += chunk.length;
			}
		} else {
			// Sample start of each block proportionally when scanning very large files (>64 MiB)
			const chunk = await readSlice(file, start, perBlockSampleCap);
			for (let i = 0; i < chunk.length; i++) {
				const val = chunk[i];
				blockCounts[val]++;
				overallCounts[val]++;
			}
			blockTotal = chunk.length;
			overallTotal += chunk.length;
		}

		blocks.push({
			offset: start,
			size: actualSize,
			entropy: calculateEntropyFromCounts(blockCounts, blockTotal)
		});

		const percent = Math.round(((b + 1) / blockCount) * 100);
		if (percent !== lastPercent && (percent % 5 === 0 || b === blockCount - 1)) {
			lastPercent = percent;
			emitProgress(requestId, 'Calculating Shannon entropy...', percent);
		}
	}

	const overall = calculateEntropyFromCounts(overallCounts, overallTotal);
	post({ type: 'ENTROPY_DONE', requestId, blocks, overall });
}

function classifyStringTag(value: string): ExtractedString['tag'] {
	if (URL_RE.test(value)) return 'url';
	if (EMAIL_RE.test(value)) return 'email';
	if (WIN_PATH_RE.test(value) || UNIX_PATH_RE.test(value)) return 'path';
	if (IPV4_RE.test(value)) return 'ip';
	return undefined;
}

async function handleExtractStrings(
	requestId: string,
	file: File,
	minLength: number,
	maxBytes: number,
	maxResults: number
) {
	const safeMinLen = Math.max(3, Math.min(64, Math.floor(minLength || 4)));
	const scanLimit = Math.min(file.size, Math.max(1024, Math.floor(maxBytes || 8 * 1024 * 1024)));
	const resultCap = Math.max(10, Math.min(20_000, Math.floor(maxResults || 2000)));
	const chunkSize = 2 * 1024 * 1024;

	const results: ExtractedString[] = [];
	let truncated = scanLimit < file.size;

	let asciiStart = -1;
	let asciiLen = 0;
	let asciiBuf = '';

	interface Utf16Scanner {
		start: number;
		len: number;
		buf: string;
	}
	const utf16Even: Utf16Scanner = { start: -1, len: 0, buf: '' };
	const utf16Odd: Utf16Scanner = { start: -1, len: 0, buf: '' };

	let hasPrevByte = false;
	let prevByte = 0;

	const pushResult = (
		offset: number,
		length: number,
		encoding: 'ascii' | 'utf16le',
		value: string
	) => {
		if (results.length >= resultCap) {
			truncated = true;
			return;
		}
		results.push({
			offset,
			length,
			encoding,
			value,
			tag: classifyStringTag(value)
		});
	};

	const flushAscii = () => {
		if (asciiLen >= safeMinLen) {
			pushResult(asciiStart, asciiLen, 'ascii', asciiBuf);
		}
		asciiStart = -1;
		asciiLen = 0;
		asciiBuf = '';
	};

	const flushUtf16 = (scanner: Utf16Scanner) => {
		if (scanner.len >= safeMinLen) {
			pushResult(scanner.start, scanner.len * 2, 'utf16le', scanner.buf);
		}
		scanner.start = -1;
		scanner.len = 0;
		scanner.buf = '';
	};

	let offset = 0;
	let lastPercent = -1;

	while (offset < scanLimit && results.length < resultCap) {
		const readLen = Math.min(chunkSize, scanLimit - offset);
		const chunk = await readSlice(file, offset, readLen);
		if (chunk.length === 0) break;

		for (let i = 0; i < chunk.length; i++) {
			const abs = offset + i;
			const b = chunk[i];

			// ASCII printable run (caps stored text at MAX_STRING_LENGTH without splitting into bogus entries)
			if (b >= 0x20 && b <= 0x7e) {
				if (asciiStart === -1) asciiStart = abs;
				asciiLen++;
				if (asciiBuf.length < MAX_STRING_LENGTH) {
					asciiBuf += String.fromCharCode(b);
				}
			} else if (asciiStart !== -1) {
				flushAscii();
			}

			// UTF-16LE printable runs across both even and odd alignments (cross-chunk safe)
			if (hasPrevByte) {
				const pairStart = abs - 1;
				const isPrintableUtf16 = b === 0x00 && prevByte >= 0x20 && prevByte <= 0x7e;
				const scanner = (pairStart & 1) === 0 ? utf16Even : utf16Odd;
				if (isPrintableUtf16) {
					if (scanner.start === -1) scanner.start = pairStart;
					scanner.len++;
					if (scanner.buf.length < MAX_STRING_LENGTH) {
						scanner.buf += String.fromCharCode(prevByte);
					}
				} else if (scanner.start !== -1) {
					flushUtf16(scanner);
				}
			}

			prevByte = b;
			hasPrevByte = true;
		}

		offset += chunk.length;
		const percent = Math.round((offset / Math.max(1, scanLimit)) * 100);
		if (percent !== lastPercent && (percent % 10 === 0 || offset >= scanLimit)) {
			lastPercent = percent;
			emitProgress(requestId, 'Extracting ASCII & UTF-16LE strings...', percent);
		}
	}

	flushAscii();
	flushUtf16(utf16Even);
	flushUtf16(utf16Odd);
	results.sort((a, b) => a.offset - b.offset || a.encoding.localeCompare(b.encoding));

	post({ type: 'STRINGS_DONE', requestId, strings: results, truncated });
}

async function handleSearchHex(
	requestId: string,
	file: File,
	pattern: (number | null)[],
	maxMatches: number
) {
	if (pattern.length === 0 || file.size < pattern.length) {
		post({ type: 'SEARCH_DONE', requestId, matches: [], truncated: false });
		return;
	}

	const chunkSize = 4 * 1024 * 1024;
	const overlap = pattern.length - 1;
	const matchCap = Math.max(1, Math.min(5000, Math.floor(maxMatches || 200)));
	const matches: number[] = [];
	let truncated = false;
	let pos = 0;
	let lastPercent = -1;

	while (pos < file.size && !truncated) {
		const readLen = Math.min(chunkSize + overlap, file.size - pos);
		const chunk = await readSlice(file, pos, readLen);
		const stepLimit = Math.min(chunkSize, chunk.length);

		for (let i = 0; i < stepLimit; i++) {
			if (i + pattern.length > chunk.length) break;

			let matched = true;
			for (let j = 0; j < pattern.length; j++) {
				const expected = pattern[j];
				if (expected !== null && chunk[i + j] !== expected) {
					matched = false;
					break;
				}
			}

			if (matched) {
				matches.push(pos + i);
				if (matches.length >= matchCap) {
					truncated = true;
					break;
				}
			}
		}

		pos += chunkSize;
		const percent = Math.round((Math.min(pos, file.size) / file.size) * 100);
		if (percent !== lastPercent && (percent % 10 === 0 || pos >= file.size)) {
			lastPercent = percent;
			emitProgress(requestId, 'Searching binary pattern...', percent);
		}
	}

	post({ type: 'SEARCH_DONE', requestId, matches, truncated });
}

async function inflateRawSafe(
	compressed: Uint8Array<ArrayBuffer>,
	maxOutputBytes: number
): Promise<Uint8Array<ArrayBuffer>> {
	if (typeof DecompressionStream === 'undefined') {
		throw new Error('This browser does not support DecompressionStream("deflate-raw").');
	}

	const ds = new DecompressionStream('deflate-raw');
	const writer = ds.writable.getWriter();
	const reader = ds.readable.getReader();

	let writeError: unknown = null;
	const writePromise = writer
		.write(compressed)
		.then(() => writer.close())
		.catch((err: unknown) => {
			writeError = err;
			return reader.cancel().catch(() => {});
		});

	const chunks: Uint8Array[] = [];
	let totalLen = 0;

	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;

			totalLen += value.byteLength;
			if (totalLen > maxOutputBytes) {
				await reader.cancel('Output exceeded safety limit').catch(() => {});
				await writer.abort('Output exceeded safety limit').catch(() => {});
				await writePromise;
				throw new Error(
					`Extraction aborted: payload exceeded the ${Math.round(maxOutputBytes / (1024 * 1024))} MiB safety limit (possible zip bomb).`
				);
			}
			chunks.push(value);
		}
	} catch (err) {
		await writer.abort().catch(() => {});
		await writePromise;
		throw err;
	}

	await writePromise;
	if (writeError) {
		throw writeError instanceof Error ? writeError : new Error('Failed to decompress ZIP entry.');
	}

	const output = new Uint8Array(totalLen);
	let offset = 0;
	for (const chunk of chunks) {
		output.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return output;
}

async function handleExtractEntry(requestId: string, file: File, entry: ArchiveEntry) {
	emitProgress(requestId, 'Extracting & verifying entry in sandbox...', 40);
	const output = await readZipEntryBytes(file, entry, MAX_EXTRACT_BYTES);
	emitProgress(requestId, 'Done', 100);
	post(
		{
			type: 'EXTRACT_DONE',
			requestId,
			fileName: sanitizeEntryFileName(entry.name),
			bytes: output
		},
		[output.buffer]
	);
}

function decodeXmlEntities(input: string): string {
	return input.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (full, ent: string) => {
		if (ent === 'amp') return '&';
		if (ent === 'lt') return '<';
		if (ent === 'gt') return '>';
		if (ent === 'quot') return '"';
		if (ent === 'apos') return "'";
		if (ent.startsWith('#x')) {
			const code = parseInt(ent.slice(2), 16);
			return Number.isFinite(code) ? String.fromCodePoint(code) : full;
		}
		if (ent.startsWith('#')) {
			const code = parseInt(ent.slice(1), 10);
			return Number.isFinite(code) ? String.fromCodePoint(code) : full;
		}
		return full;
	});
}

async function readZipEntryBytes(
	file: File,
	entry: ArchiveEntry,
	maxBytes: number
): Promise<Uint8Array<ArrayBuffer>> {
	if (entry.isDirectory) {
		throw new Error('Cannot extract a directory entry.');
	}
	if (entry.encrypted) {
		throw new Error('Encrypted entry cannot be extracted. SafeHex never cracks passwords.');
	}
	if (entry.uncompressedSize > maxBytes || entry.compressedSize > maxBytes) {
		throw new Error(
			`Entry exceeds the ${Math.max(1, Math.round(maxBytes / (1024 * 1024)))} MiB safety limit.`
		);
	}
	if (entry.localHeaderOffset < 0 || entry.localHeaderOffset + 30 > file.size) {
		throw new Error('Invalid local file header offset inside archive.');
	}

	const localHeader = await readSlice(file, entry.localHeaderOffset, 30);
	const localView = new DataView(
		localHeader.buffer,
		localHeader.byteOffset,
		localHeader.byteLength
	);
	if (localView.getUint32(0, true) !== 0x04034b50) {
		throw new Error('Local ZIP header signature mismatch (corrupted archive).');
	}

	const localNameLen = localView.getUint16(26, true);
	const localExtraLen = localView.getUint16(28, true);
	const dataOffset = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
	if (dataOffset + entry.compressedSize > file.size) {
		throw new Error('Compressed entry payload extends past end of file.');
	}

	const compressed = await readSlice(file, dataOffset, entry.compressedSize);
	let output: Uint8Array<ArrayBuffer>;
	if (entry.method === 0) {
		output = compressed;
	} else if (entry.method === 8) {
		output = await inflateRawSafe(compressed, maxBytes);
	} else {
		throw new Error(
			`Unsupported ZIP compression method (${entry.method}). Only Store (0) and Deflate (8) are supported.`
		);
	}

	const actualCrc = computeCrc32(output);
	if (actualCrc !== entry.crc32 >>> 0) {
		throw new Error(
			`CRC-32 mismatch (expected 0x${(entry.crc32 >>> 0).toString(16).toUpperCase()}, got 0x${actualCrc.toString(16).toUpperCase()}). File may be corrupted.`
		);
	}

	return output;
}

/** Bounded static scan of Office/OpenXML `_rels/*.rels` entries for TargetMode="External". */
async function parseOfficeExternalRels(
	file: File,
	entries: ArchiveEntry[]
): Promise<ExternalReference[]> {
	const relEntries = entries
		.filter((e) => {
			if (e.isDirectory || e.encrypted) return false;
			if (e.method !== 0 && e.method !== 8) return false;
			if (e.compressedSize > MAX_RELS_ENTRY_BYTES || e.uncompressedSize > MAX_RELS_ENTRY_BYTES) {
				return false;
			}
			return /(?:^|\/)_rels\/[^/]+\.rels$/i.test(e.name);
		})
		.slice(0, MAX_RELS_FILES);

	if (relEntries.length === 0) return [];

	const decoder = new TextDecoder('utf-8', { fatal: false });
	const refs: ExternalReference[] = [];

	for (const entry of relEntries) {
		if (refs.length >= MAX_EXTERNAL_REFS) break;
		try {
			const bytes = await readZipEntryBytes(file, entry, MAX_RELS_ENTRY_BYTES);
			const xml = decoder.decode(bytes);
			REL_TAG_RE.lastIndex = 0;
			let match: RegExpExecArray | null;
			while ((match = REL_TAG_RE.exec(xml)) !== null) {
				const attrs = match[1];
				if (!ATTR_MODE_RE.test(attrs)) continue;
				const targetMatch = ATTR_TARGET_RE.exec(attrs);
				if (!targetMatch) continue;
				const typeMatch = ATTR_TYPE_RE.exec(attrs);
				const rawType = typeMatch ? decodeXmlEntities(typeMatch[2]) : undefined;
				refs.push({
					entryPath: entry.name,
					offset: entry.localHeaderOffset,
					target: decodeXmlEntities(targetMatch[2]),
					relType: rawType ? rawType.split('/').pop() : undefined
				});
				if (refs.length >= MAX_EXTERNAL_REFS) break;
			}
		} catch {
			// Skip malformed or corrupted .rels entries without aborting file inspection
		}
	}

	return refs;
}

async function handleCompareFiles(
	requestId: string,
	fileA: File,
	fileB: File,
	maxScanBytes: number
) {
	const commonLength = Math.min(fileA.size, fileB.size);
	const maxLength = Math.max(fileA.size, fileB.size);
	const scanCap = maxScanBytes > 0 ? Math.min(maxLength, Math.floor(maxScanBytes)) : maxLength;
	const scanTruncated = scanCap < maxLength;
	const chunkSize = 2 * 1024 * 1024;

	const regions: DiffRegion[] = [];
	let totalRegionsDetected = 0;
	let regionsTruncated = false;
	let differingBytes = 0;
	let identicalPrefixBytes = -1;

	let openRegion: DiffRegion | null = null;

	const flushRegion = () => {
		if (!openRegion) return;
		totalRegionsDetected++;
		if (regions.length < MAX_DIFF_REGIONS) {
			regions.push(openRegion);
		} else {
			regionsTruncated = true;
		}
		openRegion = null;
	};

	let pos = 0;
	let lastPercent = -1;

	while (pos < scanCap) {
		const readLen = Math.min(chunkSize, scanCap - pos);
		const [chunkA, chunkB] = await Promise.all([
			pos < fileA.size ? readSlice(fileA, pos, readLen) : Promise.resolve(new Uint8Array(0)),
			pos < fileB.size ? readSlice(fileB, pos, readLen) : Promise.resolve(new Uint8Array(0))
		]);

		for (let i = 0; i < readLen; i++) {
			const abs = pos + i;
			const hasA = i < chunkA.length;
			const hasB = i < chunkB.length;
			const bA = hasA ? chunkA[i] : -1;
			const bB = hasB ? chunkB[i] : -1;

			if (hasA && hasB && bA === bB) {
				flushRegion();
				continue;
			}

			if (identicalPrefixBytes === -1) identicalPrefixBytes = abs;
			differingBytes++;

			const kind: DiffRegion['kind'] = hasA && hasB ? 'modified' : hasB ? 'added-b' : 'only-a';

			if (openRegion && openRegion.kind === kind) {
				openRegion.length++;
				if (hasA && openRegion.sampleA.length < DIFF_SAMPLE_BYTES) openRegion.sampleA.push(bA);
				if (hasB && openRegion.sampleB.length < DIFF_SAMPLE_BYTES) openRegion.sampleB.push(bB);
				if (openRegion.length > DIFF_SAMPLE_BYTES) openRegion.truncated = true;
			} else {
				flushRegion();
				openRegion = {
					offset: abs,
					length: 1,
					kind,
					sampleA: hasA ? [bA] : [],
					sampleB: hasB ? [bB] : [],
					truncated: false
				};
			}
		}

		pos += readLen;
		const pct = scanCap > 0 ? Math.round((pos / scanCap) * 100) : 100;
		if (pct !== lastPercent && (pct % 5 === 0 || pos >= scanCap)) {
			lastPercent = pct;
			emitProgress(requestId, 'Comparing files byte-by-byte...', pct);
		}
	}

	flushRegion();

	const report: BinaryDiffReport = {
		fileAName: fileA.name,
		fileASize: fileA.size,
		fileBName: fileB.name,
		fileBSize: fileB.size,
		commonLength,
		maxLength,
		comparedBytes: scanCap,
		differingBytes,
		sizeDiff: fileB.size - fileA.size,
		identicalPrefixBytes: identicalPrefixBytes === -1 ? scanCap : identicalPrefixBytes,
		scanTruncated,
		regions,
		totalRegionsDetected,
		regionsTruncated
	};

	post({ type: 'DIFF_DONE', requestId, report });
}

async function handleRunYaraRules(
	requestId: string,
	file: File,
	rules: YaraRuleDef[],
	overallEntropy: number | null,
	maxScanBytes: number
) {
	const compiled = compileYaraRules(rules);
	const ext = getFileExtension(file.name);
	const entropyUsed = overallEntropy !== null ? overallEntropy : await sampleOverallEntropy(file);

	// Track per-rule metadata eligibility & pattern match accumulators
	interface PatternTracker {
		ruleIdx: number;
		patternId: string;
		type: YaraPatternHit['type'];
		bytes: (number | null)[];
		nocaseAscii: boolean;
		matchCount: number;
		offsets: number[];
	}

	const ruleGuardReasons: (string | null)[] = compiled.map(({ rule }) => {
		if (rule.extensions && rule.extensions.length > 0 && !rule.extensions.includes(ext)) {
			return `Extension .${ext || '(none)'} not in [${rule.extensions.join(', ')}]`;
		}
		if (rule.minSize !== undefined && file.size < rule.minSize) {
			return `Size ${file.size.toLocaleString()} B < min ${rule.minSize.toLocaleString()} B`;
		}
		if (rule.maxSize !== undefined && file.size > rule.maxSize) {
			return `Size ${file.size.toLocaleString()} B > max ${rule.maxSize.toLocaleString()} B`;
		}
		if (rule.minEntropy !== undefined && (entropyUsed === null || entropyUsed < rule.minEntropy)) {
			return `Entropy ${entropyUsed !== null ? entropyUsed.toFixed(2) : '—'} < min ${rule.minEntropy.toFixed(2)}`;
		}
		if (rule.maxEntropy !== undefined && (entropyUsed === null || entropyUsed > rule.maxEntropy)) {
			return `Entropy ${entropyUsed !== null ? entropyUsed.toFixed(2) : '—'} > max ${rule.maxEntropy.toFixed(2)}`;
		}
		return null;
	});

	const trackers: PatternTracker[] = [];
	let maxPatternLen = 0;

	for (let rIdx = 0; rIdx < compiled.length; rIdx++) {
		if (ruleGuardReasons[rIdx] !== null) continue;
		for (const p of compiled[rIdx].patterns) {
			if (p.bytes.length > maxPatternLen) maxPatternLen = p.bytes.length;
			trackers.push({
				ruleIdx: rIdx,
				patternId: p.patternId,
				type: p.type,
				bytes: p.bytes,
				nocaseAscii: p.nocaseAscii,
				matchCount: 0,
				offsets: []
			});
		}
	}

	const scanLimit = maxScanBytes > 0 ? Math.min(file.size, Math.floor(maxScanBytes)) : file.size;
	const truncated = trackers.length > 0 && scanLimit < file.size;

	if (trackers.length > 0 && scanLimit > 0) {
		const chunkSize = 4 * 1024 * 1024;
		const overlap = Math.max(0, maxPatternLen - 1);
		let pos = 0;
		let lastPercent = -1;

		while (pos < scanLimit) {
			const readLen = Math.min(chunkSize + overlap, file.size - pos);
			const chunk = await readSlice(file, pos, readLen);
			const stepLimit = Math.min(chunkSize, scanLimit - pos, chunk.length);

			for (let t = 0; t < trackers.length; t++) {
				const tr = trackers[t];
				if (tr.matchCount >= YARA_MAX_HITS_PER_PATTERN) continue;
				const pat = tr.bytes;
				const patLen = pat.length;
				if (patLen === 0 || patLen > chunk.length) continue;

				const first = pat[0];
				const nocase = tr.nocaseAscii;
				const isUtf16 = tr.type === 'utf16le';

				for (let i = 0; i < stepLimit; i++) {
					if (i + patLen > chunk.length) break;

					if (first !== null) {
						const b0 = chunk[i];
						const cmp0 = nocase && (!isUtf16 || chunk[i + 1] === 0x00) ? foldAsciiLower(b0) : b0;
						if (cmp0 !== first) continue;
					}

					let matched = true;
					for (let j = 1; j < patLen; j++) {
						const expected = pat[j];
						if (expected === null) continue;
						const actual = chunk[i + j];
						const foldThis = nocase && (!isUtf16 || ((j & 1) === 0 && chunk[i + j + 1] === 0x00));
						const cmp = foldThis ? foldAsciiLower(actual) : actual;
						if (cmp !== expected) {
							matched = false;
							break;
						}
					}

					if (matched) {
						tr.matchCount++;
						if (tr.offsets.length < YARA_MAX_OFFSETS_PER_PATTERN) {
							tr.offsets.push(pos + i);
						}
						if (tr.matchCount >= YARA_MAX_HITS_PER_PATTERN) break;
					}
				}
			}

			pos += chunkSize;
			const pct = Math.round((Math.min(pos, scanLimit) / scanLimit) * 100);
			if (pct !== lastPercent && (pct % 10 === 0 || pos >= scanLimit)) {
				lastPercent = pct;
				emitProgress(requestId, 'Evaluating YARA-lite rules...', pct);
			}
		}
	}

	const hitsByRule = new Map<number, YaraPatternHit[]>();
	for (const tr of trackers) {
		if (tr.matchCount === 0) continue;
		const hit: YaraPatternHit = {
			patternId: tr.patternId,
			type: tr.type,
			matchCount: tr.matchCount,
			offsets: tr.offsets,
			length: tr.bytes.length
		};
		const list = hitsByRule.get(tr.ruleIdx);
		if (list) list.push(hit);
		else hitsByRule.set(tr.ruleIdx, [hit]);
	}

	const results: YaraRuleResult[] = [];
	let matchedRules = 0;

	for (let rIdx = 0; rIdx < compiled.length; rIdx++) {
		const { rule, patterns } = compiled[rIdx];
		const failReason = ruleGuardReasons[rIdx];
		const patternHits = hitsByRule.get(rIdx) ?? [];

		let matched: boolean;
		let reason: string;

		if (failReason !== null) {
			matched = false;
			reason = failReason;
		} else if (patterns.length === 0) {
			matched = true;
			reason = 'Matched metadata / entropy guards';
		} else {
			const distinctMatched = patternHits.length;
			const cond = rule.condition ?? 'all';
			if (cond === 'all') {
				matched = distinctMatched === patterns.length;
				reason = `Matched ${distinctMatched}/${patterns.length} patterns (condition: all)`;
			} else if (cond === 'any') {
				matched = distinctMatched >= 1;
				reason = `Matched ${distinctMatched}/${patterns.length} patterns (condition: any)`;
			} else {
				const need = Math.min(cond, patterns.length);
				matched = distinctMatched >= need;
				reason = `Matched ${distinctMatched}/${patterns.length} patterns (condition: ≥ ${need})`;
			}
		}

		if (matched) matchedRules++;
		results.push({
			ruleId: rule.id,
			ruleName: rule.name,
			description: rule.description,
			severity: rule.severity,
			matched,
			reason,
			patternHits
		});
	}

	const severityWeight: Record<YaraRuleResult['severity'], number> = {
		critical: 4,
		high: 3,
		medium: 2,
		info: 1
	};
	results.sort(
		(a, b) =>
			Number(b.matched) - Number(a.matched) ||
			severityWeight[b.severity] - severityWeight[a.severity] ||
			a.ruleName.localeCompare(b.ruleName)
	);

	post({
		type: 'YARA_DONE',
		requestId,
		summary: {
			totalRules: compiled.length,
			matchedRules,
			scannedBytes: trackers.length > 0 ? scanLimit : 0,
			truncated,
			entropyUsed,
			results
		}
	});
}

workerScope.onmessage = (event: MessageEvent<WorkerCommand>) => {
	const msg = event.data;

	const run = async () => {
		switch (msg.type) {
			case 'INSPECT_FILE':
				await handleInspectFile(msg.requestId, msg.file, msg.computeHashes);
				break;
			case 'READ_RANGE':
				await handleReadRange(msg.requestId, msg.file, msg.offset, msg.length);
				break;
			case 'COMPUTE_ENTROPY':
				await handleComputeEntropy(msg.requestId, msg.file, msg.maxBlocks);
				break;
			case 'EXTRACT_STRINGS':
				await handleExtractStrings(
					msg.requestId,
					msg.file,
					msg.minLength,
					msg.maxBytes,
					msg.maxResults
				);
				break;
			case 'SEARCH_HEX':
				await handleSearchHex(msg.requestId, msg.file, msg.pattern, msg.maxMatches);
				break;
			case 'EXTRACT_ENTRY':
				await handleExtractEntry(msg.requestId, msg.file, msg.entry);
				break;
			case 'COMPARE_FILES':
				await handleCompareFiles(msg.requestId, msg.fileA, msg.fileB, msg.maxScanBytes);
				break;
			case 'RUN_YARA_RULES':
				await handleRunYaraRules(
					msg.requestId,
					msg.file,
					msg.rules,
					msg.overallEntropy,
					msg.maxScanBytes
				);
				break;
		}
	};

	run().catch((err: unknown) => {
		post({
			type: 'ERROR',
			requestId: msg.requestId,
			message: err instanceof Error ? err.message : 'Unexpected worker error.'
		});
	});
};
