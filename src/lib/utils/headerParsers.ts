import type { HeaderField, HeaderSection, SignatureMatch } from '../types/inspector';

export interface HeaderParser {
	id: string;
	match: (header: Uint8Array, matches: SignatureMatch[]) => boolean;
	parse: (file: File, header: Uint8Array) => HeaderSection[] | Promise<HeaderSection[]>;
}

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
			{ label: 'Format Version', value: `v${version}`, offset: 5 },
			{ label: 'Key Derivation (KDF)', value: kdfLabel, offset: 6 },
			{ label: 'Cipher Suite', value: cipherLabel, offset: 7 },
			{ label: 'PBKDF2 Iterations', value: iterations.toLocaleString(), offset: 8 },
			{ label: 'Plaintext Chunk Size', value: formatByteUnit(chunkSize), offset: 12 },
			{ label: 'Salt (16 bytes)', value: bytesToHex(salt), offset: 16 },
			{ label: 'Nonce Prefix (8 bytes)', value: bytesToHex(noncePrefix), offset: 32 },
			{ label: 'Sealed Metadata Length', value: formatByteUnit(metaLen), offset: 40 }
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

/** Read-only parser for Windows MZ/PE COFF headers. */
const peParser: HeaderParser = {
	id: 'pe',
	match: (_header, matches) => matches.some((m) => m.signature.id === 'pe'),
	parse: async (file, header) => {
		if (header.length < 64) return [];
		const dosView = new DataView(header.buffer, header.byteOffset, header.byteLength);
		const peOffset = dosView.getUint32(0x3c, true);

		if (peOffset < 0x40 || peOffset + 24 > file.size) {
			return [
				{
					id: 'mz-stub',
					title: 'DOS / MZ Header',
					fields: [
						{
							label: 'PE Header Pointer (e_lfanew)',
							value: `0x${peOffset.toString(16).toUpperCase()}`,
							offset: 0x3c
						}
					]
				}
			];
		}

		const peBytes = await readSlice(file, peOffset, 26);
		if (peBytes.length < 24) return [];

		const isPe =
			peBytes[0] === 0x50 && peBytes[1] === 0x45 && peBytes[2] === 0x00 && peBytes[3] === 0x00;
		if (!isPe) {
			return [
				{
					id: 'mz-stub',
					title: 'DOS / MZ Executable Stub',
					subtitle: 'Valid PE signature ("PE\\0\\0") not found at e_lfanew.',
					fields: [
						{
							label: 'e_lfanew Offset',
							value: `0x${peOffset.toString(16).toUpperCase()}`,
							offset: 0x3c
						}
					]
				}
			];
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

		let formatLabel = 'PE';
		if (optHeaderSize >= 2 && peBytes.length >= 26) {
			const optMagic = peView.getUint16(24, true);
			if (optMagic === 0x010b) formatLabel = 'PE32 (32-bit)';
			else if (optMagic === 0x020b) formatLabel = 'PE32+ (64-bit)';
		}

		const flags: string[] = [];
		if ((characteristics & 0x0002) !== 0) flags.push('Executable');
		if ((characteristics & 0x2000) !== 0) flags.push('DLL');
		if ((characteristics & 0x1000) !== 0) flags.push('System');

		return [
			{
				id: 'pe-coff',
				title: 'Windows PE / COFF Header',
				subtitle: 'Basic executable metadata parsed safely without loading or running code.',
				fields: [
					{
						label: 'PE Signature Offset',
						value: `0x${peOffset.toString(16).toUpperCase()}`,
						offset: peOffset
					},
					{ label: 'Image Format', value: formatLabel, offset: peOffset + 24 },
					{
						label: 'Target Architecture',
						value: machineMap[machine] ?? `0x${machine.toString(16).toUpperCase()}`,
						offset: peOffset + 4
					},
					{ label: 'Section Count', value: `${sectionCount}`, offset: peOffset + 6 },
					{
						label: 'Compile Timestamp',
						value: formatUnixTimestamp(timestamp),
						offset: peOffset + 8
					},
					{
						label: 'Characteristics',
						value: `${flags.length > 0 ? flags.join(', ') : 'Other'} (0x${characteristics.toString(16).toUpperCase()})`,
						offset: peOffset + 22
					}
				]
			}
		];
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
						offset: 4
					},
					{
						label: 'Byte Order',
						value:
							eiData === 1 ? 'Little-Endian' : eiData === 2 ? 'Big-Endian' : `Unknown (${eiData})`,
						offset: 5
					},
					{
						label: 'Object Type',
						value: typeMap[eType] ?? `0x${eType.toString(16).toUpperCase()}`,
						offset: 16
					},
					{
						label: 'Architecture',
						value: machineMap[eMachine] ?? `0x${eMachine.toString(16).toUpperCase()}`,
						offset: 18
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
				fields: [{ label: 'Module Version', value: `${version}`, offset: 4 }]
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
					{ label: 'Page Size', value: formatByteUnit(pageSize), offset: 16 },
					{ label: 'Total Pages', value: pageCount.toLocaleString(), offset: 28 },
					{ label: 'File Change Counter', value: changeCounter.toLocaleString(), offset: 24 },
					{ label: 'Text Encoding', value: encMap[encoding] ?? `Unknown (${encoding})`, offset: 56 }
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
						offset: 16
					},
					{ label: 'Bit Depth', value: `${bitDepth}-bit`, offset: 24 },
					{ label: 'Color Type', value: colorMap[colorType] ?? `Type ${colorType}`, offset: 25 }
				]
			}
		];
	}
};

export const DEFAULT_HEADER_PARSERS: HeaderParser[] = [
	zkencParser,
	peParser,
	elfParser,
	wasmParser,
	sqliteParser,
	pngParser
];

export async function parseFormatHeaders(
	file: File,
	header: Uint8Array,
	matches: SignatureMatch[],
	parsers: HeaderParser[] = DEFAULT_HEADER_PARSERS
): Promise<HeaderSection[]> {
	const sections: HeaderSection[] = [];
	for (const parser of parsers) {
		if (!parser.match(header, matches)) continue;
		try {
			const parsed = await parser.parse(file, header);
			sections.push(...parsed);
		} catch {
			// Skip malformed format headers without aborting full inspection
		}
	}
	return sections;
}
