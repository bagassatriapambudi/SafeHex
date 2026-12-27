import type { FileSignature, SignatureMatch } from '../types/inspector';

/** Bytes to slice from start of file so offset-based signatures (e.g. TAR at 257) are covered. */
export const HEADER_SCAN_BYTES = 512;

export const FILE_SIGNATURES: FileSignature[] = [
	// Archives & Containers
	{
		id: 'zip',
		name: 'ZIP Archive (or JAR / APK / DOCX / XLSX)',
		category: 'archive',
		mime: 'application/zip',
		extensions: [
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
		],
		bytes: [0x50, 0x4b, 0x03, 0x04]
	},
	{
		id: 'zip-empty',
		name: 'Empty ZIP Archive',
		category: 'archive',
		mime: 'application/zip',
		extensions: ['zip'],
		bytes: [0x50, 0x4b, 0x05, 0x06]
	},
	{
		id: 'zip-spanned',
		name: 'Spanned ZIP Archive',
		category: 'archive',
		mime: 'application/zip',
		extensions: ['zip'],
		bytes: [0x50, 0x4b, 0x07, 0x08]
	},
	{
		id: '7z',
		name: '7-Zip Archive',
		category: 'archive',
		mime: 'application/x-7z-compressed',
		extensions: ['7z'],
		bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]
	},
	{
		id: 'rar5',
		name: 'RAR5 Archive',
		category: 'archive',
		mime: 'application/vnd.rar',
		extensions: ['rar'],
		bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00]
	},
	{
		id: 'rar4',
		name: 'RAR Archive',
		category: 'archive',
		mime: 'application/vnd.rar',
		extensions: ['rar'],
		bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00]
	},
	{
		id: 'gzip',
		name: 'GZIP Compressed Stream',
		category: 'archive',
		mime: 'application/gzip',
		extensions: ['gz', 'tgz'],
		bytes: [0x1f, 0x8b]
	},
	{
		id: 'bzip2',
		name: 'BZIP2 Compressed Stream',
		category: 'archive',
		mime: 'application/x-bzip2',
		extensions: ['bz2', 'tbz2'],
		bytes: [0x42, 0x5a, 0x68] // "BZh"
	},
	{
		id: 'xz',
		name: 'XZ Compressed Stream',
		category: 'archive',
		mime: 'application/x-xz',
		extensions: ['xz', 'txz'],
		bytes: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]
	},
	{
		id: 'tar',
		name: 'POSIX TAR Archive',
		category: 'archive',
		mime: 'application/x-tar',
		extensions: ['tar'],
		offset: 257,
		bytes: [0x75, 0x73, 0x74, 0x61, 0x72] // "ustar"
	},

	// Encrypted Containers (compatible with ZK File Encryptor .zkenc v1)
	{
		id: 'zkenc',
		name: 'ZK File Encryptor Container (.zkenc v1)',
		category: 'encrypted',
		mime: 'application/octet-stream',
		extensions: ['zkenc'],
		bytes: [0x5a, 0x4b, 0x45, 0x4e, 0x43], // "ZKENC"
		description:
			'Authenticated AES-256-GCM + PBKDF2-SHA256 container created with ZK File Encryptor.'
	},

	// Executables, Bytecode & Scripts
	{
		id: 'pe',
		name: 'Windows Executable / DLL (PE/MZ)',
		category: 'executable',
		mime: 'application/vnd.microsoft.portable-executable',
		extensions: ['exe', 'dll', 'sys', 'scr', 'msi', 'drv', 'ocx'],
		bytes: [0x4d, 0x5a] // "MZ"
	},
	{
		id: 'elf',
		name: 'Linux / Android Binary (ELF)',
		category: 'executable',
		mime: 'application/x-elf',
		extensions: ['elf', 'so', 'bin', 'o', 'out', ''],
		bytes: [0x7f, 0x45, 0x4c, 0x46] // "\x7FELF"
	},
	{
		id: 'macho-64-le',
		name: 'macOS Mach-O 64-bit Binary (LE)',
		category: 'executable',
		mime: 'application/x-mach-binary',
		extensions: ['dylib', 'bundle', 'o', ''],
		bytes: [0xcf, 0xfa, 0xed, 0xfe]
	},
	{
		id: 'macho-64-be',
		name: 'macOS Mach-O 64-bit Binary (BE)',
		category: 'executable',
		mime: 'application/x-mach-binary',
		extensions: ['dylib', 'bundle', 'o', ''],
		bytes: [0xfe, 0xed, 0xfa, 0xcf]
	},
	{
		id: 'java-class-or-fat-macho',
		name: 'Java Class Bytecode / Universal Mach-O Binary',
		category: 'executable',
		mime: 'application/java-vm',
		extensions: ['class', 'dylib', ''],
		bytes: [0xca, 0xfe, 0xba, 0xbe]
	},
	{
		id: 'wasm',
		name: 'WebAssembly Binary (.wasm)',
		category: 'executable',
		mime: 'application/wasm',
		extensions: ['wasm'],
		bytes: [0x00, 0x61, 0x73, 0x6d] // "\0asm"
	},
	{
		id: 'dex',
		name: 'Android Dalvik Executable (.dex)',
		category: 'executable',
		mime: 'application/vnd.android.dex',
		extensions: ['dex'],
		bytes: [0x64, 0x65, 0x78, 0x0a] // "dex\n"
	},
	{
		id: 'shebang',
		name: 'Unix Shebang Script (#!)',
		category: 'script',
		mime: 'text/x-script',
		extensions: ['sh', 'bash', 'zsh', 'py', 'pl', 'rb', 'js', 'mjs', 'cjs', ''],
		bytes: [0x23, 0x21] // "#!"
	},

	// Documents & Databases
	{
		id: 'pdf',
		name: 'PDF Document',
		category: 'document',
		mime: 'application/pdf',
		extensions: ['pdf'],
		bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] // "%PDF-"
	},
	{
		id: 'rtf',
		name: 'Rich Text Format (RTF)',
		category: 'document',
		mime: 'application/rtf',
		extensions: ['rtf'],
		bytes: [0x7b, 0x5c, 0x72, 0x74, 0x66] // "{\rtf"
	},
	{
		id: 'ole-cfb',
		name: 'OLE Compound File (Legacy Office / MSI)',
		category: 'document',
		mime: 'application/x-ole-storage',
		extensions: ['doc', 'xls', 'ppt', 'msi', 'msg', 'pub', 'vsd'],
		bytes: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]
	},
	{
		id: 'sqlite',
		name: 'SQLite 3 Database',
		category: 'database',
		mime: 'application/vnd.sqlite3',
		extensions: ['sqlite', 'sqlite3', 'db'],
		bytes: [
			0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00
		]
	},

	// Images
	{
		id: 'png',
		name: 'PNG Image',
		category: 'image',
		mime: 'image/png',
		extensions: ['png'],
		bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
	},
	{
		id: 'jpeg',
		name: 'JPEG Image',
		category: 'image',
		mime: 'image/jpeg',
		extensions: ['jpg', 'jpeg', 'jpe', 'jfif'],
		bytes: [0xff, 0xd8, 0xff]
	},
	{
		id: 'gif',
		name: 'GIF Image',
		category: 'image',
		mime: 'image/gif',
		extensions: ['gif'],
		bytes: [0x47, 0x49, 0x46, 0x38] // "GIF8"
	},
	{
		id: 'webp',
		name: 'WebP Image',
		category: 'image',
		mime: 'image/webp',
		extensions: ['webp'],
		bytes: [0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x57, 0x45, 0x42, 0x50] // RIFF....WEBP
	},
	{
		id: 'bmp',
		name: 'BMP Bitmap Image',
		category: 'image',
		mime: 'image/bmp',
		extensions: ['bmp'],
		bytes: [0x42, 0x4d] // "BM"
	},
	{
		id: 'ico',
		name: 'Windows Icon (.ico)',
		category: 'image',
		mime: 'image/x-icon',
		extensions: ['ico'],
		bytes: [0x00, 0x00, 0x01, 0x00]
	},
	{
		id: 'tiff-le',
		name: 'TIFF Image (Little-Endian)',
		category: 'image',
		mime: 'image/tiff',
		extensions: ['tif', 'tiff'],
		bytes: [0x49, 0x49, 0x2a, 0x00]
	},
	{
		id: 'tiff-be',
		name: 'TIFF Image (Big-Endian)',
		category: 'image',
		mime: 'image/tiff',
		extensions: ['tif', 'tiff'],
		bytes: [0x4d, 0x4d, 0x00, 0x2a]
	},

	// Media & ISO Base Media containers (MP4, MOV, HEIC, AVIF)
	{
		id: 'isobmff',
		name: 'ISO Base Media Container (MP4 / MOV / AVIF / HEIC)',
		category: 'media',
		mime: 'video/mp4',
		extensions: ['mp4', 'm4a', 'm4v', 'mov', '3gp', 'heic', 'heif', 'avif'],
		offset: 4,
		bytes: [0x66, 0x74, 0x79, 0x70] // "ftyp"
	},
	{
		id: 'webm-mkv',
		name: 'Matroska / WebM Container',
		category: 'media',
		mime: 'video/webm',
		extensions: ['webm', 'mkv'],
		bytes: [0x1a, 0x45, 0xdf, 0xa3]
	},
	{
		id: 'mp3-id3',
		name: 'MP3 Audio (ID3v2)',
		category: 'media',
		mime: 'audio/mpeg',
		extensions: ['mp3'],
		bytes: [0x49, 0x44, 0x33] // "ID3"
	},
	{
		id: 'flac',
		name: 'FLAC Lossless Audio',
		category: 'media',
		mime: 'audio/flac',
		extensions: ['flac'],
		bytes: [0x66, 0x4c, 0x61, 0x43] // "fLaC"
	},
	{
		id: 'ogg',
		name: 'Ogg Container',
		category: 'media',
		mime: 'audio/ogg',
		extensions: ['ogg', 'oga', 'ogv', 'opus'],
		bytes: [0x4f, 0x67, 0x67, 0x53] // "OggS"
	},
	{
		id: 'wav',
		name: 'WAV Audio',
		category: 'media',
		mime: 'audio/wav',
		extensions: ['wav'],
		bytes: [0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x57, 0x41, 0x56, 0x45] // RIFF....WAVE
	}
];

export function formatHexPattern(bytes: (number | null)[]): string {
	return bytes
		.map((b) => (b === null ? '??' : b.toString(16).toUpperCase().padStart(2, '0')))
		.join(' ');
}

export function getFileExtension(fileName: string): string {
	const base = fileName.split(/[\\/]/).pop() ?? fileName;
	const dot = base.lastIndexOf('.');
	if (dot <= 0 || dot === base.length - 1) return '';
	return base.slice(dot + 1).toLowerCase();
}

export function detectSignatures(header: Uint8Array): SignatureMatch[] {
	const matches: SignatureMatch[] = [];

	for (const sig of FILE_SIGNATURES) {
		const start = sig.offset ?? 0;
		if (start + sig.bytes.length > header.length) continue;

		let matched = true;
		for (let i = 0; i < sig.bytes.length; i++) {
			const expected = sig.bytes[i];
			if (expected !== null && header[start + i] !== expected) {
				matched = false;
				break;
			}
		}

		if (matched) {
			matches.push({
				signature: sig,
				offset: start,
				hexPattern: formatHexPattern(sig.bytes)
			});
		}
	}

	return matches;
}

/** Parses user hex search input like "50 4B ?? 04", "0x50,0x4B", or "504b0304". */
export function parseHexSearchQuery(query: string): (number | null)[] | null {
	const trimmed = query.trim();
	if (!trimmed) return null;

	// Delimited token form (supports "??" or "?" wildcard bytes)
	if (/[\s,-]/.test(trimmed)) {
		const parts = trimmed.split(/[\s,-]+/).filter(Boolean);
		const result: (number | null)[] = [];

		for (const raw of parts) {
			const token = raw.replace(/^0x/i, '');
			if (token === '??' || token === '?') {
				result.push(null);
			} else if (/^[0-9a-fA-F]{2}$/.test(token)) {
				result.push(parseInt(token, 16));
			} else {
				return null;
			}
		}

		return result.length > 0 ? result : null;
	}

	// Contiguous hex form (e.g. "504B??04" or "0x4D5A")
	const clean = trimmed.replace(/^0x/i, '');
	if (clean === '?') return [null];
	if (clean.length === 0 || clean.length % 2 !== 0) return null;

	const result: (number | null)[] = [];
	for (let i = 0; i < clean.length; i += 2) {
		const pair = clean.slice(i, i + 2);
		if (pair === '??') {
			result.push(null);
		} else if (/^[0-9a-fA-F]{2}$/.test(pair)) {
			result.push(parseInt(pair, 16));
		} else {
			return null;
		}
	}

	return result.length > 0 ? result : null;
}

/** Converts UTF-8 text search input into an exact byte pattern. */
export function textToSearchPattern(text: string): number[] | null {
	if (text.length === 0) return null;
	const encoded = new TextEncoder().encode(text);
	return encoded.length > 0 ? Array.from(encoded) : null;
}
