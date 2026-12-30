import type {
	FormatSignals,
	HeaderField,
	HeaderSection,
	JpegSignals,
	PdfKeywordHit,
	PdfSignals,
	PeSectionInfo,
	PeSignals,
	RiskSeverity,
	SignatureMatch
} from '../types/inspector';
import { calculateEntropyFromCounts } from './entropy';
import { detectSignatures } from './signatures';

export interface HeaderParseResult {
	sections: HeaderSection[];
	signals?: FormatSignals;
}

export interface HeaderParser {
	id: string;
	match: (header: Uint8Array, matches: SignatureMatch[]) => boolean;
	parse: (
		file: File,
		header: Uint8Array
	) => HeaderSection[] | HeaderParseResult | Promise<HeaderSection[] | HeaderParseResult>;
}

const PE_MAX_SECTIONS = 96;
const PE_MAX_SECTION_SAMPLE_BYTES = 2 * 1024 * 1024;
const PE_MAX_TOTAL_SAMPLE_BYTES = 16 * 1024 * 1024;
const PE_MAX_OVERLAY_SAMPLE_BYTES = 1024 * 1024;

const PDF_MAX_SCAN_BYTES = 16 * 1024 * 1024;
const PDF_CHUNK_BYTES = 2 * 1024 * 1024;
const PDF_OVERLAP_BYTES = 64;

const JPEG_MAX_FULL_EOI_BYTES = 16 * 1024 * 1024;
const JPEG_TAIL_EOI_BYTES = 1024 * 1024;
const JPEG_MAX_APP1_BYTES = 512 * 1024;

const PE_PACKER_HINTS: Record<string, string> = {
	upx0: 'UPX',
	upx1: 'UPX',
	upx2: 'UPX',
	'.aspack': 'ASPack',
	'.adata': 'ASPack',
	'.vmp0': 'VMProtect',
	'.vmp1': 'VMProtect',
	'.vmp2': 'VMProtect',
	'.themida': 'Themida',
	'.winlice': 'WinLicense',
	'.mpress1': 'MPRESS',
	'.mpress2': 'MPRESS',
	'.petite': 'Petite',
	'.packed': 'Generic Packer',
	pec1: 'PECompact',
	pec2: 'PECompact',
	'.enigma1': 'Enigma Protector',
	'.enigma2': 'Enigma Protector',
	'.nsp0': 'NsPack',
	'.nsp1': 'NsPack',
	mew: 'MEW',
	'.rlpack': 'RLPack'
};

const PDF_KEYWORD_SPECS: { keyword: string; severity: RiskSeverity; re: RegExp }[] = [
	{ keyword: '/Launch', severity: 'critical', re: /\/Launch(?![A-Za-z0-9_])/g },
	{ keyword: '/JavaScript', severity: 'high', re: /\/JavaScript(?![A-Za-z0-9_])/g },
	{ keyword: '/JS', severity: 'high', re: /\/JS(?![A-Za-z0-9_])/g },
	{ keyword: '/OpenAction', severity: 'high', re: /\/OpenAction(?![A-Za-z0-9_])/g },
	{ keyword: '/AA', severity: 'medium', re: /\/AA(?![A-Za-z0-9_])/g },
	{ keyword: '/EmbeddedFiles', severity: 'medium', re: /\/EmbeddedFiles(?![A-Za-z0-9_])/g },
	{ keyword: '/EmbeddedFile', severity: 'medium', re: /\/EmbeddedFile(?![A-Za-z0-9_])/g },
	{ keyword: '/SubmitForm', severity: 'medium', re: /\/SubmitForm(?![A-Za-z0-9_])/g },
	{ keyword: '/XFA', severity: 'medium', re: /\/XFA(?![A-Za-z0-9_])/g },
	{ keyword: '/RichMedia', severity: 'medium', re: /\/RichMedia(?![A-Za-z0-9_])/g },
	{ keyword: '/URI', severity: 'info', re: /\/URI(?![A-Za-z0-9_])/g },
	{ keyword: '/AcroForm', severity: 'info', re: /\/AcroForm(?![A-Za-z0-9_])/g },
	{ keyword: '/ObjStm', severity: 'info', re: /\/ObjStm(?![A-Za-z0-9_])/g },
	{ keyword: '/Encrypt', severity: 'info', re: /\/Encrypt(?![A-Za-z0-9_])/g }
];

function bytesToHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
		.join(' ');
}

function formatByteUnit(bytes: number): string {
	if (bytes >= 1024 * 1024)
		return `${(bytes / (1024 * 1024)).toFixed(2)} MiB (${bytes.toLocaleString()} B)`;
	if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB (${bytes.toLocaleString()} B)`;
	return `${bytes.toLocaleString()} B`;
}

function formatUnixTimestamp(sec: number): string {
	if (sec === 0) return '0 (Not set)';
	const d = new Date(sec * 1000);
	if (Number.isNaN(d.getTime())) return `0x${sec.toString(16).toUpperCase()}`;
	return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function readAsciiClean(bytes: Uint8Array, stopAtNull = true): string {
	let out = '';
	for (let i = 0; i < bytes.length; i++) {
		const b = bytes[i];
		if (stopAtNull && b === 0) break;
		out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
	}
	return out.trim();
}

function entropyOfSlice(bytes: Uint8Array): number {
	const counts = new Uint32Array(256);
	for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
	return calculateEntropyFromCounts(counts, bytes.length);
}

async function readSlice(
	file: File,
	offset: number,
	length: number
): Promise<Uint8Array<ArrayBuffer>> {
	const start = Math.max(0, Math.floor(offset));
	const end = Math.min(file.size, start + Math.max(0, Math.floor(length)));
	if (end <= start) return new Uint8Array(new ArrayBuffer(0));
	const buf = await file.slice(start, end).arrayBuffer();
	return new Uint8Array(buf);
}

/** Read-only parser for ZK File Encryptor (.zkenc v1) 44-byte public header. */
const zkencParser: HeaderParser = {
	id: 'zkenc',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'zkenc'),
	parse: (_file, header) => {
		if (header.length < 44) return [];
		const view = new DataView(header.buffer, header.byteOffset, header.byteLength);

		const version = view.getUint8(5);
		const kdfId = view.getUint8(6);
		const cipherId = view.getUint8(7);
		const iterations = view.getUint32(8, false);
		const chunkSize = view.getUint32(12, false);
		const salt = header.slice(16, 32);
		const noncePrefix = header.slice(32, 40);
		const metaLen = view.getUint32(40, false);

		const kdfLabel =
			kdfId === 1 ? 'PBKDF2-SHA256 (0x01)' : `Unknown (0x${kdfId.toString(16).padStart(2, '0')})`;
		const cipherLabel =
			cipherId === 1
				? 'AES-256-GCM (0x01)'
				: `Unknown (0x${cipherId.toString(16).padStart(2, '0')})`;

		const fields: HeaderField[] = [
			{ label: 'Format Version', value: `v${version}`, offset: 5, length: 1 },
			{ label: 'Key Derivation (KDF)', value: kdfLabel, offset: 6, length: 1 },
			{ label: 'Cipher Suite', value: cipherLabel, offset: 7, length: 1 },
			{ label: 'PBKDF2 Iterations', value: iterations.toLocaleString(), offset: 8, length: 4 },
			{ label: 'Plaintext Chunk Size', value: formatByteUnit(chunkSize), offset: 12, length: 4 },
			{ label: 'Salt (16 bytes)', value: bytesToHex(salt), offset: 16, length: 16 },
			{ label: 'Nonce Prefix (8 bytes)', value: bytesToHex(noncePrefix), offset: 32, length: 8 },
			{ label: 'Sealed Metadata Length', value: formatByteUnit(metaLen), offset: 40, length: 4 }
		];

		return [
			{
				id: 'zkenc-v1',
				title: 'ZK File Encryptor Header (.zkenc)',
				subtitle: 'Public 44-byte header inspected read-only; encrypted metadata stays sealed.',
				fields
			}
		];
	}
};

/** Read-only parser for Windows MZ/PE COFF headers, optional header, section table & overlay. */
const peParser: HeaderParser = {
	id: 'pe',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'pe'),
	parse: async (file, header): Promise<HeaderParseResult> => {
		if (header.length < 64) return { sections: [] };
		const dosView = new DataView(header.buffer, header.byteOffset, header.byteLength);
		const peOffset = dosView.getUint32(0x3c, true);

		if (peOffset < 0x40 || peOffset + 24 > file.size) {
			return {
				sections: [
					{
						id: 'mz-stub',
						title: 'DOS / MZ Header',
						fields: [
							{
								label: 'PE Header Pointer (e_lfanew)',
								value: `0x${peOffset.toString(16).toUpperCase()}`,
								offset: 0x3c,
								length: 4
							}
						]
					}
				]
			};
		}

		const peHeadLen = Math.min(24 + 256, file.size - peOffset);
		const peBytes = await readSlice(file, peOffset, peHeadLen);
		if (peBytes.length < 24) return { sections: [] };

		const isPe =
			peBytes[0] === 0x50 && peBytes[1] === 0x45 && peBytes[2] === 0x00 && peBytes[3] === 0x00;
		if (!isPe) {
			return {
				sections: [
					{
						id: 'mz-stub',
						title: 'DOS / MZ Executable Stub',
						subtitle: 'Valid PE signature ("PE\\0\\0") not found at e_lfanew.',
						fields: [
							{
								label: 'e_lfanew Offset',
								value: `0x${peOffset.toString(16).toUpperCase()}`,
								offset: 0x3c,
								length: 4
							}
						]
					}
				]
			};
		}

		const peView = new DataView(peBytes.buffer, peBytes.byteOffset, peBytes.byteLength);
		const machine = peView.getUint16(4, true);
		const sectionCount = peView.getUint16(6, true);
		const timestamp = peView.getUint32(8, true);
		const optHeaderSize = peView.getUint16(20, true);
		const characteristics = peView.getUint16(22, true);

		const machineMap: Record<number, string> = {
			0x014c: 'x86 (i386)',
			0x8664: 'x86-64 (AMD64)',
			0x01c0: 'ARM',
			0x01c4: 'ARMv7 Thumb-2',
			0xaa64: 'ARM64 (AArch64)'
		};

		const subsystemMap: Record<number, string> = {
			1: 'Native',
			2: 'Windows GUI',
			3: 'Windows CUI (Console)',
			7: 'POSIX CUI',
			9: 'Windows CE GUI',
			10: 'EFI Application',
			14: 'Xbox'
		};

		const optStart = 24;
		let optMagic = 0;
		let is64Bit = false;
		let formatLabel = 'PE';
		let entryPointRva: number | null = null;
		let sizeOfImage: number | null = null;
		let sizeOfHeaders = 0;
		let subsystem: number | null = null;
		let dllChars = 0;
		let isDotNet = false;
		let hasAuthenticode = false;
		let certTableOffset: number | undefined;
		let certTableSize: number | undefined;
		let hasExport = false;
		let hasImport = false;
		let hasResource = false;

		if (optHeaderSize >= 2 && peBytes.length >= optStart + 2) {
			optMagic = peView.getUint16(optStart, true);
			if (optMagic === 0x010b) {
				formatLabel = 'PE32 (32-bit)';
				is64Bit = false;
			} else if (optMagic === 0x020b) {
				formatLabel = 'PE32+ (64-bit)';
				is64Bit = true;
			}
		}

		const isKnownOpt = optMagic === 0x010b || optMagic === 0x020b;
		if (isKnownOpt && optHeaderSize >= 72 && peBytes.length >= optStart + 72) {
			entryPointRva = peView.getUint32(optStart + 16, true);
			sizeOfImage = peView.getUint32(optStart + 56, true);
			sizeOfHeaders = peView.getUint32(optStart + 60, true);
			subsystem = peView.getUint16(optStart + 68, true);
			dllChars = peView.getUint16(optStart + 70, true);

			const rvaCountPos = optStart + (is64Bit ? 108 : 92);
			const dirStart = rvaCountPos + 4;
			if (optHeaderSize >= dirStart - optStart && peBytes.length >= dirStart) {
				const numDirs = Math.min(16, peView.getUint32(rvaCountPos, true));
				const readDir = (index: number): { rva: number; size: number } | null => {
					const pos = dirStart + index * 8;
					if (index >= numDirs || pos + 8 > peBytes.length || pos + 8 > optStart + optHeaderSize) {
						return null;
					}
					return { rva: peView.getUint32(pos, true), size: peView.getUint32(pos + 4, true) };
				};

				const expDir = readDir(0);
				const impDir = readDir(1);
				const resDir = readDir(2);
				const secDir = readDir(4);
				const clrDir = readDir(14);

				hasExport = Boolean(expDir && expDir.rva > 0 && expDir.size > 0);
				hasImport = Boolean(impDir && impDir.rva > 0 && impDir.size > 0);
				hasResource = Boolean(resDir && resDir.rva > 0 && resDir.size > 0);
				isDotNet = Boolean(clrDir && clrDir.rva > 0 && clrDir.size > 0);
				if (secDir && secDir.rva > 0 && secDir.size > 0) {
					hasAuthenticode = true;
					certTableOffset = secDir.rva; // PE spec: Security directory uses raw file offset
					certTableSize = secDir.size;
				}
			}
		}

		const flags: string[] = [];
		if ((characteristics & 0x0002) !== 0) flags.push('Executable');
		if ((characteristics & 0x2000) !== 0) flags.push('DLL');
		if ((characteristics & 0x1000) !== 0) flags.push('System');

		const mitigations: string[] = [];
		if ((dllChars & 0x0040) !== 0) mitigations.push('ASLR');
		if ((dllChars & 0x0020) !== 0) mitigations.push('HighEntropyVA');
		if ((dllChars & 0x0100) !== 0) mitigations.push('DEP/NX');
		if ((dllChars & 0x4000) !== 0) mitigations.push('CFG');
		if ((dllChars & 0x0400) !== 0) mitigations.push('NoSEH');

		const dirsPresent: string[] = [];
		if (hasExport) dirsPresent.push('Exports');
		if (hasImport) dirsPresent.push('Imports');
		if (hasResource) dirsPresent.push('Resources');
		if (isDotNet) dirsPresent.push('CLR/.NET');
		if (hasAuthenticode) dirsPresent.push('Authenticode');

		const coffFields: HeaderField[] = [
			{
				label: 'PE Signature Offset',
				value: `0x${peOffset.toString(16).toUpperCase()}`,
				offset: peOffset,
				length: 4
			},
			{ label: 'Image Format', value: formatLabel, offset: peOffset + optStart, length: 2 },
			{
				label: 'Target Architecture',
				value: machineMap[machine] ?? `0x${machine.toString(16).toUpperCase()}`,
				offset: peOffset + 4,
				length: 2
			},
			{ label: 'Section Count', value: `${sectionCount}`, offset: peOffset + 6, length: 2 },
			{
				label: 'Compile Timestamp',
				value: formatUnixTimestamp(timestamp),
				offset: peOffset + 8,
				length: 4
			},
			{
				label: 'Characteristics',
				value: `${flags.length > 0 ? flags.join(', ') : 'Other'} (0x${characteristics.toString(16).toUpperCase()})`,
				offset: peOffset + 22,
				length: 2
			}
		];

		if (entryPointRva !== null) {
			coffFields.push({
				label: 'Entry Point (RVA)',
				value: `0x${entryPointRva.toString(16).toUpperCase().padStart(8, '0')}`,
				offset: peOffset + optStart + 16,
				length: 4
			});
		}
		if (sizeOfImage !== null) {
			coffFields.push({
				label: 'Size of Image',
				value: formatByteUnit(sizeOfImage),
				offset: peOffset + optStart + 56,
				length: 4
			});
		}
		if (subsystem !== null) {
			coffFields.push({
				label: 'Subsystem',
				value: subsystemMap[subsystem] ?? `Subsystem ${subsystem}`,
				offset: peOffset + optStart + 68,
				length: 2
			});
		}
		if (isKnownOpt && optHeaderSize >= 72) {
			coffFields.push({
				label: 'Hardening Flags',
				value: mitigations.length > 0 ? mitigations.join(', ') : 'None declared',
				offset: peOffset + optStart + 70,
				length: 2
			});
		}
		if (dirsPresent.length > 0) {
			coffFields.push({
				label: 'Data Directories',
				value: dirsPresent.join(', ')
			});
		}
		if (hasAuthenticode && certTableOffset !== undefined && certTableSize !== undefined) {
			coffFields.push({
				label: 'Authenticode Table',
				value: `${formatByteUnit(certTableSize)} (not verified)`,
				offset: certTableOffset,
				length: certTableSize
			});
		}

		// Parse section table safely
		const secTableOffset = peOffset + 24 + optHeaderSize;
		const parsedSectionCount = Math.min(sectionCount, PE_MAX_SECTIONS);
		const secTableBytesLen = parsedSectionCount * 40;
		const sectionInfos: PeSectionInfo[] = [];
		const sectionFields: HeaderField[] = [];
		let maxRawEnd = Math.min(
			file.size,
			sizeOfHeaders > 0 ? sizeOfHeaders : secTableOffset + secTableBytesLen
		);
		let totalSampled = 0;

		if (parsedSectionCount > 0 && secTableOffset + secTableBytesLen <= file.size) {
			const secBytes = await readSlice(file, secTableOffset, secTableBytesLen);
			const secView = new DataView(secBytes.buffer, secBytes.byteOffset, secBytes.byteLength);

			for (let i = 0; i < parsedSectionCount; i++) {
				const base = i * 40;
				if (base + 40 > secBytes.length) break;

				const rawName = readAsciiClean(secBytes.subarray(base, base + 8));
				const name = rawName || `(unnamed-${i})`;
				const virtualSize = secView.getUint32(base + 8, true);
				const virtualAddress = secView.getUint32(base + 12, true);
				const rawSize = secView.getUint32(base + 16, true);
				const rawOffset = secView.getUint32(base + 20, true);
				const secChars = secView.getUint32(base + 36, true);

				const secFlags: string[] = [];
				if ((secChars & 0x40000000) !== 0) secFlags.push('R');
				if ((secChars & 0x80000000) !== 0) secFlags.push('W');
				if ((secChars & 0x20000000) !== 0) secFlags.push('X');
				const isRwx = (secChars & 0x20000000) !== 0 && (secChars & 0x80000000) !== 0;

				let entropy: number | null = null;
				let sampled = false;
				if (rawSize > 0 && rawOffset > 0 && rawOffset < file.size) {
					const avail = Math.min(rawSize, file.size - rawOffset);
					const budgetLeft = Math.max(0, PE_MAX_TOTAL_SAMPLE_BYTES - totalSampled);
					if (budgetLeft > 0) {
						const toRead = Math.min(avail, PE_MAX_SECTION_SAMPLE_BYTES, budgetLeft);
						const data = await readSlice(file, rawOffset, toRead);
						if (data.length > 0) {
							entropy = entropyOfSlice(data);
							sampled = toRead < avail;
							totalSampled += data.length;
						}
					}
					const secEnd = Math.min(file.size, rawOffset + rawSize);
					if (secEnd > maxRawEnd) maxRawEnd = secEnd;
				}

				const packerHint = PE_PACKER_HINTS[name.toLowerCase()];
				sectionInfos.push({
					name,
					virtualAddress,
					virtualSize,
					rawOffset,
					rawSize,
					characteristics: secChars,
					flags: secFlags,
					isRwx,
					entropy,
					sampled,
					packerHint
				});

				const permText = secFlags.length > 0 ? secFlags.join('') : '---';
				const entText = entropy !== null ? `H=${entropy.toFixed(2)}${sampled ? '*' : ''}` : 'H=—';
				const tags = [isRwx ? 'RWX' : '', packerHint ? `packer:${packerHint}` : '']
					.filter(Boolean)
					.join(' · ');

				sectionFields.push({
					label: `${name} [${permText}]`,
					value: `${formatByteUnit(rawSize)} · ${entText}${tags ? ` · ${tags}` : ''}`,
					offset: rawSize > 0 && rawOffset < file.size ? rawOffset : secTableOffset + base,
					length:
						rawSize > 0 && rawOffset < file.size ? Math.min(rawSize, file.size - rawOffset) : 40
				});
			}
		}

		// Overlay detection (ignore clean EOF Authenticode certificate table)
		let overlayOffset: number | null = null;
		let overlaySize = 0;
		let overlayEntropy: number | null = null;
		if (maxRawEnd < file.size) {
			const isCleanCertOnly =
				hasAuthenticode &&
				certTableOffset !== undefined &&
				certTableSize !== undefined &&
				certTableOffset === maxRawEnd &&
				certTableOffset + certTableSize >= file.size;

			if (!isCleanCertOnly) {
				overlayOffset = maxRawEnd;
				overlaySize = file.size - maxRawEnd;
				const ovSample = await readSlice(
					file,
					overlayOffset,
					Math.min(overlaySize, PE_MAX_OVERLAY_SAMPLE_BYTES)
				);
				if (ovSample.length > 0) overlayEntropy = entropyOfSlice(ovSample);

				coffFields.push({
					label: 'Trailing Overlay',
					value: `${formatByteUnit(overlaySize)}${overlayEntropy !== null ? ` · H=${overlayEntropy.toFixed(2)}` : ''}`,
					offset: overlayOffset,
					length: overlaySize
				});
			}
		}

		const sections: HeaderSection[] = [
			{
				id: 'pe-coff',
				title: 'Windows PE / COFF Header',
				subtitle: 'Static executable metadata parsed safely without loading or running code.',
				fields: coffFields
			}
		];

		if (sectionFields.length > 0) {
			const truncatedNote =
				sectionCount > PE_MAX_SECTIONS
					? ` (showing first ${PE_MAX_SECTIONS} of ${sectionCount})`
					: '';
			sections.push({
				id: 'pe-sections',
				title: `PE Section Table (${sectionInfos.length})`,
				subtitle: `Permissions, raw sizes, and per-section Shannon entropy (* = sampled up to 2 MiB)${truncatedNote}.`,
				fields: sectionFields
			});
		}

		const peSignals: PeSignals = {
			isPe: true,
			is64Bit,
			isDll: (characteristics & 0x2000) !== 0,
			isDotNet,
			hasAuthenticode,
			certTableOffset,
			certTableSize,
			overlayOffset,
			overlaySize,
			overlayEntropy,
			sections: sectionInfos
		};

		return { sections, signals: { pe: peSignals } };
	}
};

/** Read-only parser for Linux / Android ELF headers. */
const elfParser: HeaderParser = {
	id: 'elf',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'elf'),
	parse: (_file, header) => {
		if (header.length < 20) return [];
		const eiClass = header[4];
		const eiData = header[5];
		const isLE = eiData === 1;
		const view = new DataView(header.buffer, header.byteOffset, header.byteLength);

		const eType = view.getUint16(16, isLE);
		const eMachine = view.getUint16(18, isLE);

		const typeMap: Record<number, string> = {
			1: 'Relocatable (ET_REL)',
			2: 'Executable (ET_EXEC)',
			3: 'Shared Object / PIE (ET_DYN)',
			4: 'Core Dump (ET_CORE)'
		};
		const machineMap: Record<number, string> = {
			0x03: 'x86 (386)',
			0x28: 'ARM',
			0x3e: 'x86-64 (AMD64)',
			0xb7: 'ARM64 (AArch64)',
			0xf3: 'RISC-V'
		};

		return [
			{
				id: 'elf-header',
				title: 'ELF Binary Header',
				fields: [
					{
						label: 'Word Size',
						value:
							eiClass === 2
								? '64-bit (ELF64)'
								: eiClass === 1
									? '32-bit (ELF32)'
									: `Unknown (${eiClass})`,
						offset: 4,
						length: 1
					},
					{
						label: 'Byte Order',
						value:
							eiData === 1 ? 'Little-Endian' : eiData === 2 ? 'Big-Endian' : `Unknown (${eiData})`,
						offset: 5,
						length: 1
					},
					{
						label: 'Object Type',
						value: typeMap[eType] ?? `0x${eType.toString(16).toUpperCase()}`,
						offset: 16,
						length: 2
					},
					{
						label: 'Architecture',
						value: machineMap[eMachine] ?? `0x${eMachine.toString(16).toUpperCase()}`,
						offset: 18,
						length: 2
					}
				]
			}
		];
	}
};

/** Read-only parser for WebAssembly (.wasm) preamble. */
const wasmParser: HeaderParser = {
	id: 'wasm',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'wasm'),
	parse: (_file, header) => {
		if (header.length < 8) return [];
		const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
		const version = view.getUint32(4, true);

		return [
			{
				id: 'wasm-header',
				title: 'WebAssembly Binary Preamble',
				fields: [{ label: 'Module Version', value: `${version}`, offset: 4, length: 4 }]
			}
		];
	}
};

/** Read-only parser for SQLite 3 database header page. */
const sqliteParser: HeaderParser = {
	id: 'sqlite',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'sqlite'),
	parse: (_file, header) => {
		if (header.length < 68) return [];
		const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
		const rawPageSize = view.getUint16(16, false);
		const pageSize = rawPageSize === 1 ? 65536 : rawPageSize;
		const changeCounter = view.getUint32(24, false);
		const pageCount = view.getUint32(28, false);
		const encoding = view.getUint32(56, false);

		const encMap: Record<number, string> = {
			1: 'UTF-8',
			2: 'UTF-16le',
			3: 'UTF-16be'
		};

		return [
			{
				id: 'sqlite-header',
				title: 'SQLite 3 Database Header',
				fields: [
					{ label: 'Page Size', value: formatByteUnit(pageSize), offset: 16, length: 2 },
					{ label: 'Total Pages', value: pageCount.toLocaleString(), offset: 28, length: 4 },
					{
						label: 'File Change Counter',
						value: changeCounter.toLocaleString(),
						offset: 24,
						length: 4
					},
					{
						label: 'Text Encoding',
						value: encMap[encoding] ?? `Unknown (${encoding})`,
						offset: 56,
						length: 4
					}
				]
			}
		];
	}
};

/** Read-only parser for PNG IHDR chunk dimensions and bit depth. */
const pngParser: HeaderParser = {
	id: 'png',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'png'),
	parse: (_file, header) => {
		if (header.length < 29) return [];
		const isIhdr =
			header[12] === 0x49 && header[13] === 0x48 && header[14] === 0x44 && header[15] === 0x52;
		if (!isIhdr) return [];

		const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
		const width = view.getUint32(16, false);
		const height = view.getUint32(20, false);
		const bitDepth = header[24];
		const colorType = header[25];

		const colorMap: Record<number, string> = {
			0: 'Grayscale',
			2: 'RGB',
			3: 'Indexed Palette',
			4: 'Grayscale + Alpha',
			6: 'RGBA'
		};

		return [
			{
				id: 'png-ihdr',
				title: 'PNG Image Header (IHDR)',
				fields: [
					{
						label: 'Dimensions',
						value: `${width.toLocaleString()} × ${height.toLocaleString()} px`,
						offset: 16,
						length: 8
					},
					{ label: 'Bit Depth', value: `${bitDepth}-bit`, offset: 24, length: 1 },
					{
						label: 'Color Type',
						value: colorMap[colorType] ?? `Type ${colorType}`,
						offset: 25,
						length: 1
					}
				]
			}
		];
	}
};

/** Read-only static keyword & trailer scanner for PDF documents (never renders PDF). */
const pdfParser: HeaderParser = {
	id: 'pdf',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'pdf'),
	parse: async (file, header): Promise<HeaderParseResult> => {
		const headText = new TextDecoder('latin1').decode(header.subarray(0, 64));
		const verMatch = /%PDF-(\d+\.\d+)/.exec(headText);
		const version = verMatch ? verMatch[1] : null;

		const scanLimit = Math.min(file.size, PDF_MAX_SCAN_BYTES);
		const scanTruncated = file.size > PDF_MAX_SCAN_BYTES;
		const decoder = new TextDecoder('latin1');
		const hitsMap = new Map<string, PdfKeywordHit>();

		let pos = 0;
		while (pos < scanLimit) {
			const readLen = Math.min(PDF_CHUNK_BYTES, scanLimit - pos);
			const chunk = await readSlice(file, pos, readLen);
			if (chunk.length === 0) break;

			const text = decoder.decode(chunk);
			const isLast = pos + readLen >= scanLimit;
			const countLimit = isLast ? text.length : Math.max(0, text.length - PDF_OVERLAP_BYTES);

			for (const spec of PDF_KEYWORD_SPECS) {
				spec.re.lastIndex = 0;
				let m: RegExpExecArray | null;
				while ((m = spec.re.exec(text)) !== null) {
					if (m.index >= countLimit) break;
					const existing = hitsMap.get(spec.keyword);
					if (existing) {
						existing.count++;
					} else {
						hitsMap.set(spec.keyword, {
							keyword: spec.keyword,
							count: 1,
							firstOffset: pos + m.index,
							severity: spec.severity
						});
					}
				}
			}

			if (isLast) break;
			pos += readLen - PDF_OVERLAP_BYTES;
		}

		// Locate last %%EOF in tail (expand from 64 KiB to 1 MiB if needed)
		let eofOffset: number | null = null;
		let trailingBytes = 0;
		let trailingSignature: string | undefined;

		for (const tailCap of [64 * 1024, 1024 * 1024]) {
			const tailLen = Math.min(file.size, tailCap);
			const tailStart = file.size - tailLen;
			const tailBytes = await readSlice(file, tailStart, tailLen);
			const tailText = decoder.decode(tailBytes);
			const idx = tailText.lastIndexOf('%%EOF');
			if (idx !== -1) {
				eofOffset = tailStart + idx;
				let afterPos = eofOffset + 5;
				let localAfter = idx + 5;
				while (
					localAfter < tailBytes.length &&
					(tailBytes[localAfter] === 0x0a ||
						tailBytes[localAfter] === 0x0d ||
						tailBytes[localAfter] === 0x20 ||
						tailBytes[localAfter] === 0x09 ||
						tailBytes[localAfter] === 0x00)
				) {
					localAfter++;
					afterPos++;
				}
				trailingBytes = Math.max(0, file.size - afterPos);
				if (trailingBytes > 0) {
					const trailHead = await readSlice(file, afterPos, Math.min(512, trailingBytes));
					const trailMatches = detectSignatures(trailHead);
					if (trailMatches.length > 0) {
						trailingSignature = trailMatches[0].signature.name;
					}
				}
				break;
			}
			if (tailLen >= file.size) break;
		}

		const keywordHits = Array.from(hitsMap.values());
		const encrypted = hitsMap.has('/Encrypt');

		const fields: HeaderField[] = [
			{
				label: 'PDF Version',
				value: version ? `PDF ${version}` : 'Unknown',
				offset: 0,
				length: version ? 5 + version.length : 5
			},
			{
				label: 'Encrypted Dictionary',
				value: encrypted ? 'Yes (/Encrypt present)' : 'No',
				offset: hitsMap.get('/Encrypt')?.firstOffset,
				length: encrypted ? 8 : undefined
			},
			{
				label: 'EOF Marker (%%EOF)',
				value: eofOffset !== null ? 'Found' : 'Not found in final 1 MiB',
				offset: eofOffset ?? undefined,
				length: eofOffset !== null ? 5 : undefined
			}
		];

		if (trailingBytes > 0) {
			const trailOffset = eofOffset !== null ? file.size - trailingBytes : undefined;
			fields.push({
				label: 'Trailing Data After EOF',
				value: `${formatByteUnit(trailingBytes)}${trailingSignature ? ` (${trailingSignature})` : ''}`,
				offset: trailOffset,
				length: trailingBytes
			});
		}

		for (const hit of keywordHits) {
			fields.push({
				label: `Keyword ${hit.keyword}`,
				value: `${hit.count} occurrence${hit.count === 1 ? '' : 's'}`,
				offset: hit.firstOffset,
				length: hit.keyword.length
			});
		}

		const pdfSignals: PdfSignals = {
			version,
			encrypted,
			keywordHits,
			eofOffset,
			trailingBytes,
			trailingSignature,
			scanTruncated
		};

		return {
			sections: [
				{
					id: 'pdf-triage',
					title: 'PDF Static Triage',
					subtitle: `Keyword scan without rendering${scanTruncated ? ' (first 16 MiB scanned)' : ''}.`,
					fields
				}
			],
			signals: { pdf: pdfSignals }
		};
	}
};

function readTiffAscii(
	app1: Uint8Array,
	tiffStart: number,
	view: DataView,
	entryPos: number,
	count: number,
	isLE: boolean
): string | null {
	if (count <= 0 || count > 256) return null;
	const start = count <= 4 ? entryPos + 8 : tiffStart + view.getUint32(entryPos + 8, isLE);
	if (start < 0 || start + count > app1.length) return null;
	const text = readAsciiClean(app1.subarray(start, start + count));
	return text.length > 0 ? text : null;
}

function readGpsCoord(
	app1: Uint8Array,
	tiffStart: number,
	view: DataView,
	entryPos: number,
	isLE: boolean
): number | null {
	const relOffset = view.getUint32(entryPos + 8, isLE);
	const start = tiffStart + relOffset;
	if (start < 0 || start + 24 > app1.length) return null;

	const vals: number[] = [];
	for (let i = 0; i < 3; i++) {
		const num = view.getUint32(start + i * 8, isLE);
		const den = view.getUint32(start + i * 8 + 4, isLE);
		if (den === 0) return null;
		vals.push(num / den);
	}
	return vals[0] + vals[1] / 60 + vals[2] / 3600;
}

function parseExifPayload(app1: Uint8Array): {
	make: string | null;
	model: string | null;
	software: string | null;
	dateTime: string | null;
	orientation: number | null;
	hasGps: boolean;
	gpsCoords: string | null;
} {
	const empty = {
		make: null,
		model: null,
		software: null,
		dateTime: null,
		orientation: null,
		hasGps: false,
		gpsCoords: null
	};

	const tiffStart = 6; // After "Exif\0\0"
	if (app1.length < tiffStart + 8) return empty;

	const b0 = app1[tiffStart];
	const b1 = app1[tiffStart + 1];
	const isLE = b0 === 0x49 && b1 === 0x49;
	const isBE = b0 === 0x4d && b1 === 0x4d;
	if (!isLE && !isBE) return empty;

	const view = new DataView(app1.buffer, app1.byteOffset, app1.byteLength);
	if (view.getUint16(tiffStart + 2, isLE) !== 0x002a) return empty;

	const ifd0Offset = tiffStart + view.getUint32(tiffStart + 4, isLE);
	if (ifd0Offset + 2 > app1.length) return empty;

	const entryCount = Math.min(128, view.getUint16(ifd0Offset, isLE));
	let make: string | null = null;
	let model: string | null = null;
	let software: string | null = null;
	let dateTime: string | null = null;
	let orientation: number | null = null;
	let gpsIfdRel: number | null = null;

	for (let i = 0; i < entryCount; i++) {
		const ep = ifd0Offset + 2 + i * 12;
		if (ep + 12 > app1.length) break;

		const tag = view.getUint16(ep, isLE);
		const type = view.getUint16(ep + 2, isLE);
		const count = view.getUint32(ep + 4, isLE);

		if (tag === 0x010f && type === 2) make = readTiffAscii(app1, tiffStart, view, ep, count, isLE);
		else if (tag === 0x0110 && type === 2)
			model = readTiffAscii(app1, tiffStart, view, ep, count, isLE);
		else if (tag === 0x0131 && type === 2)
			software = readTiffAscii(app1, tiffStart, view, ep, count, isLE);
		else if (tag === 0x0132 && type === 2)
			dateTime = readTiffAscii(app1, tiffStart, view, ep, count, isLE);
		else if (tag === 0x0112 && type === 3) orientation = view.getUint16(ep + 8, isLE);
		else if (tag === 0x8825 && type === 4) gpsIfdRel = view.getUint32(ep + 8, isLE);
	}

	let hasGps = false;
	let gpsCoords: string | null = null;
	if (gpsIfdRel !== null) {
		const gpsStart = tiffStart + gpsIfdRel;
		if (gpsStart + 2 <= app1.length) {
			hasGps = true;
			const gpsCount = Math.min(64, view.getUint16(gpsStart, isLE));
			let latRef = 'N';
			let lonRef = 'E';
			let latVal: number | null = null;
			let lonVal: number | null = null;

			for (let i = 0; i < gpsCount; i++) {
				const gp = gpsStart + 2 + i * 12;
				if (gp + 12 > app1.length) break;
				const tag = view.getUint16(gp, isLE);
				const type = view.getUint16(gp + 2, isLE);
				const count = view.getUint32(gp + 4, isLE);

				if (tag === 0x0001 && type === 2) {
					latRef = readTiffAscii(app1, tiffStart, view, gp, count, isLE) ?? 'N';
				} else if (tag === 0x0002 && type === 5 && count === 3) {
					latVal = readGpsCoord(app1, tiffStart, view, gp, isLE);
				} else if (tag === 0x0003 && type === 2) {
					lonRef = readTiffAscii(app1, tiffStart, view, gp, count, isLE) ?? 'E';
				} else if (tag === 0x0004 && type === 5 && count === 3) {
					lonVal = readGpsCoord(app1, tiffStart, view, gp, isLE);
				}
			}

			if (
				latVal !== null &&
				lonVal !== null &&
				Number.isFinite(latVal) &&
				Number.isFinite(lonVal)
			) {
				const signedLat = latRef.toUpperCase().startsWith('S') ? -latVal : latVal;
				const signedLon = lonRef.toUpperCase().startsWith('W') ? -lonVal : lonVal;
				gpsCoords = `${signedLat.toFixed(5)}, ${signedLon.toFixed(5)}`;
			}
		}
	}

	return { make, model, software, dateTime, orientation, hasGps, gpsCoords };
}

/** Read-only parser for JPEG markers, EXIF/GPS metadata, and trailing bytes after EOI. */
const jpegParser: HeaderParser = {
	id: 'jpeg',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'jpeg'),
	parse: async (file): Promise<HeaderParseResult> => {
		let winStart = -1;
		let winBytes = new Uint8Array(new ArrayBuffer(0));
		const ensureWindow = async (offset: number, need: number) => {
			if (offset >= winStart && offset + need <= winStart + winBytes.length) return;
			winStart = offset;
			winBytes = await readSlice(file, offset, Math.max(64 * 1024, need));
		};
		const getByte = async (offset: number): Promise<number | null> => {
			if (offset < 0 || offset >= file.size) return null;
			await ensureWindow(offset, 1);
			const idx = offset - winStart;
			return idx < winBytes.length ? winBytes[idx] : null;
		};
		const getUint16BE = async (offset: number): Promise<number | null> => {
			if (offset < 0 || offset + 2 > file.size) return null;
			await ensureWindow(offset, 2);
			const idx = offset - winStart;
			return idx + 2 <= winBytes.length ? (winBytes[idx] << 8) | winBytes[idx + 1] : null;
		};

		let width: number | null = null;
		let height: number | null = null;
		let sofOffset: number | undefined;
		let hasExif = false;
		let exifOffset: number | null = null;
		let exifLength = 0;
		let exifInfo: ReturnType<typeof parseExifPayload> | null = null;
		let xmpOffset: number | undefined;
		let xmpLength = 0;
		let commentPreview: string | null = null;
		let commentOffset: number | undefined;
		let commentLength = 0;
		let sosOffset: number | null = null;
		let eoiOffset: number | null = null;

		let pos = 2; // Skip SOI (FF D8)
		for (let iter = 0; iter < 2000 && pos + 1 < file.size; iter++) {
			const markerPrefix = await getByte(pos);
			if (markerPrefix !== 0xff) break;

			let markerPos = pos + 1;
			let marker = await getByte(markerPos);
			while (marker === 0xff && markerPos + 1 < file.size) {
				markerPos++;
				marker = await getByte(markerPos);
			}
			if (marker === null || marker === 0x00) break;

			if (marker === 0xd9) {
				eoiOffset = markerPos - 1;
				break;
			}
			if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
				pos = markerPos + 1;
				continue;
			}

			const segLen = await getUint16BE(markerPos + 1);
			if (segLen === null || segLen < 2) break;

			const payloadOffset = markerPos + 3;
			const payloadLen = segLen - 2;
			const nextPos = markerPos + 1 + segLen;
			if (nextPos > file.size) break;

			const isSof =
				(marker >= 0xc0 && marker <= 0xc3) ||
				(marker >= 0xc5 && marker <= 0xc7) ||
				(marker >= 0xc9 && marker <= 0xcb) ||
				(marker >= 0xcd && marker <= 0xcf);

			if (isSof && payloadLen >= 5 && width === null) {
				height = await getUint16BE(payloadOffset + 1);
				width = await getUint16BE(payloadOffset + 3);
				sofOffset = payloadOffset + 1;
			} else if (marker === 0xe1 && payloadLen >= 6 && payloadLen <= JPEG_MAX_APP1_BYTES) {
				const seg = await readSlice(file, payloadOffset, payloadLen);
				const isExif =
					seg[0] === 0x45 &&
					seg[1] === 0x78 &&
					seg[2] === 0x69 &&
					seg[3] === 0x66 &&
					seg[4] === 0x00 &&
					seg[5] === 0x00;
				if (isExif && !hasExif) {
					hasExif = true;
					exifOffset = payloadOffset;
					exifLength = payloadLen;
					exifInfo = parseExifPayload(seg);
				} else if (payloadLen >= 29) {
					const prefix = readAsciiClean(seg.subarray(0, 29));
					if (prefix.startsWith('http://ns.adobe.com/xap/1.0/')) {
						xmpOffset = payloadOffset;
						xmpLength = payloadLen;
					}
				}
			} else if (marker === 0xfe && commentPreview === null && payloadLen > 0) {
				const comBytes = await readSlice(file, payloadOffset, Math.min(payloadLen, 120));
				commentPreview = readAsciiClean(comBytes, false);
				commentOffset = payloadOffset;
				commentLength = payloadLen;
			} else if (marker === 0xda) {
				sosOffset = nextPos;
				break;
			}

			pos = nextPos;
		}

		// Locate EOI (FF D9) after SOS
		let eoiScanMethod: JpegSignals['eoiScanMethod'] = 'not-found';
		if (eoiOffset !== null) {
			eoiScanMethod = 'full';
		} else if (sosOffset !== null) {
			if (file.size <= JPEG_MAX_FULL_EOI_BYTES) {
				eoiScanMethod = 'full';
				const chunkSize = 2 * 1024 * 1024;
				let cur = sosOffset;
				let prevWasFF = false;
				while (cur < file.size && eoiOffset === null) {
					const chunk = await readSlice(file, cur, Math.min(chunkSize, file.size - cur));
					if (chunk.length === 0) break;
					for (let i = 0; i < chunk.length; i++) {
						const b = chunk[i];
						if (prevWasFF) {
							if (b === 0xff) {
								continue;
							} else if (b === 0xd9) {
								eoiOffset = cur + i - 1;
								break;
							} else {
								prevWasFF = false;
							}
						} else if (b === 0xff) {
							prevWasFF = true;
						}
					}
					cur += chunk.length;
				}
			} else {
				eoiScanMethod = 'tail';
				const tailLen = Math.min(file.size - sosOffset, JPEG_TAIL_EOI_BYTES);
				const tailStart = file.size - tailLen;
				const tail = await readSlice(file, tailStart, tailLen);
				for (let i = tail.length - 2; i >= 0; i--) {
					if (tail[i] === 0xff && tail[i + 1] === 0xd9) {
						eoiOffset = tailStart + i;
						break;
					}
				}
			}
		}

		let trailingBytes = 0;
		let trailingSignature: string | undefined;
		if (eoiOffset !== null && eoiOffset + 2 < file.size) {
			trailingBytes = file.size - (eoiOffset + 2);
			const trailHead = await readSlice(file, eoiOffset + 2, Math.min(512, trailingBytes));
			const trailMatches = detectSignatures(trailHead);
			if (trailMatches.length > 0) trailingSignature = trailMatches[0].signature.name;
		}

		const camera =
			exifInfo && (exifInfo.make || exifInfo.model)
				? [exifInfo.make, exifInfo.model].filter(Boolean).join(' ')
				: null;

		const fields: HeaderField[] = [];
		if (width !== null && height !== null) {
			fields.push({
				label: 'Dimensions (SOF)',
				value: `${width.toLocaleString()} × ${height.toLocaleString()} px`,
				offset: sofOffset,
				length: 4
			});
		}
		fields.push({
			label: 'EXIF Metadata',
			value: hasExif ? `Present (${formatByteUnit(exifLength)})` : 'None',
			offset: exifOffset ?? undefined,
			length: hasExif ? exifLength : undefined
		});
		if (camera) {
			fields.push({ label: 'Camera', value: camera });
		}
		if (exifInfo?.software) {
			fields.push({ label: 'Software', value: exifInfo.software });
		}
		if (exifInfo?.dateTime) {
			fields.push({ label: 'EXIF Date/Time', value: exifInfo.dateTime });
		}
		if (exifInfo?.hasGps) {
			fields.push({
				label: 'GPS Location',
				value: exifInfo.gpsCoords ?? 'GPS IFD present (coordinates unreadable)',
				offset: exifOffset ?? undefined,
				length: exifLength
			});
		}
		if (xmpOffset !== undefined) {
			fields.push({
				label: 'XMP Metadata',
				value: `Present (${formatByteUnit(xmpLength)})`,
				offset: xmpOffset,
				length: xmpLength
			});
		}
		if (commentPreview) {
			fields.push({
				label: 'JPEG Comment (COM)',
				value: commentPreview.slice(0, 80),
				offset: commentOffset,
				length: commentLength
			});
		}
		fields.push({
			label: 'EOI Marker (FF D9)',
			value: eoiOffset !== null ? `Found (${eoiScanMethod})` : `Not found (${eoiScanMethod})`,
			offset: eoiOffset ?? undefined,
			length: eoiOffset !== null ? 2 : undefined
		});
		if (trailingBytes > 0 && eoiOffset !== null) {
			fields.push({
				label: 'Trailing Data After EOI',
				value: `${formatByteUnit(trailingBytes)}${trailingSignature ? ` (${trailingSignature})` : ''}`,
				offset: eoiOffset + 2,
				length: trailingBytes
			});
		}

		const jpegSignals: JpegSignals = {
			width,
			height,
			hasExif,
			exifOffset,
			exifLength,
			hasGps: Boolean(exifInfo?.hasGps),
			gpsCoords: exifInfo?.gpsCoords ?? null,
			software: exifInfo?.software ?? null,
			camera,
			eoiOffset,
			trailingBytes,
			trailingSignature,
			eoiScanMethod
		};

		return {
			sections: [
				{
					id: 'jpeg-meta',
					title: 'JPEG Structure & EXIF',
					subtitle: 'Marker table, EXIF/GPS tags, and trailing bytes after EOI.',
					fields
				}
			],
			signals: { jpeg: jpegSignals }
		};
	}
};

export const DEFAULT_HEADER_PARSERS: HeaderParser[] = [
	zkencParser,
	peParser,
	elfParser,
	wasmParser,
	sqliteParser,
	pngParser,
	pdfParser,
	jpegParser
];

export async function parseFormatDetails(
	file: File,
	header: Uint8Array,
	matches: SignatureMatch[],
	parsers: HeaderParser[] = DEFAULT_HEADER_PARSERS
): Promise<{ sections: HeaderSection[]; signals: FormatSignals }> {
	const sections: HeaderSection[] = [];
	const signals: FormatSignals = {};

	for (const parser of parsers) {
		if (!parser.match(header, matches)) continue;
		try {
			const res = await parser.parse(file, header);
			if (Array.isArray(res)) {
				sections.push(...res);
			} else {
				sections.push(...res.sections);
				if (res.signals?.pe) signals.pe = res.signals.pe;
				if (res.signals?.pdf) signals.pdf = res.signals.pdf;
				if (res.signals?.jpeg) signals.jpeg = res.signals.jpeg;
			}
		} catch {
			// Skip malformed format headers without aborting full inspection
		}
	}

	return { sections, signals };
}

export async function parseFormatHeaders(
	file: File,
	header: Uint8Array,
	matches: SignatureMatch[],
	parsers: HeaderParser[] = DEFAULT_HEADER_PARSERS
): Promise<HeaderSection[]> {
	const { sections } = await parseFormatDetails(file, header, matches, parsers);
	return sections;
}
