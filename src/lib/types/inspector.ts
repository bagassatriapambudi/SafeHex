export type RiskSeverity = 'critical' | 'high' | 'medium' | 'info';

export type FileCategory =
	| 'archive'
	| 'document'
	| 'executable'
	| 'image'
	| 'media'
	| 'database'
	| 'encrypted'
	| 'script'
	| 'unknown';

export interface FileSignature {
	id: string;
	name: string;
	category: FileCategory;
	mime: string;
	extensions: string[];
	/** Expected byte offset from start of file (default 0) */
	offset?: number;
	/** Byte pattern; null acts as a wildcard byte */
	bytes: (number | null)[];
	description?: string;
}

export interface SignatureMatch {
	signature: FileSignature;
	offset: number;
	hexPattern: string;
}

export interface RiskFinding {
	id: string;
	ruleId: string;
	severity: RiskSeverity;
	title: string;
	description: string;
	/** Optional related archive entry path */
	entryPath?: string;
	/** Optional byte offset to jump to in Hex Viewer */
	offset?: number;
}

export interface ArchiveEntry {
	index: number;
	name: string;
	isDirectory: boolean;
	compressedSize: number;
	uncompressedSize: number;
	crc32: number;
	method: number; // 0 = store, 8 = deflate, etc.
	encrypted: boolean;
	localHeaderOffset: number;
	lastModified: string;
	compressionRatio: number;
	risks: RiskSeverity[];
}

export interface EntropyBlock {
	offset: number;
	size: number;
	entropy: number; // 0..8 bits per byte
}

export interface ExtractedString {
	offset: number;
	length: number;
	encoding: 'ascii' | 'utf16le';
	value: string;
	tag?: 'url' | 'ip' | 'email' | 'path';
}

export interface HexBookmark {
	id: string;
	offset: number;
	label: string;
	color: string;
	note?: string;
}

export interface FileHashes {
	sha256: string;
	sha1: string;
}

export interface HeaderField {
	label: string;
	value: string;
	offset?: number;
}

/** Generic metadata section so future format parsers (PE, ELF, WASM, ZKENC) plug in cleanly. */
export interface HeaderSection {
	id: string;
	title: string;
	subtitle?: string;
	fields: HeaderField[];
}

export interface InspectionReport {
	fileName: string;
	fileSize: number;
	extension: string;
	detectedSignatures: SignatureMatch[];
	headerSections: HeaderSection[];
	hashes: FileHashes | null;
	archiveEntries: ArchiveEntry[];
	isZipLike: boolean;
	totalUncompressedSize: number;
	findings: RiskFinding[];
	overallEntropy: number | null;
	inspectedAt: string;
}

export type WorkerCommand =
	| { type: 'INSPECT_FILE'; requestId: string; file: File; computeHashes: boolean }
	| { type: 'READ_RANGE'; requestId: string; file: File; offset: number; length: number }
	| { type: 'COMPUTE_ENTROPY'; requestId: string; file: File; maxBlocks: number }
	| {
			type: 'EXTRACT_STRINGS';
			requestId: string;
			file: File;
			minLength: number;
			maxBytes: number;
			maxResults: number;
	  }
	| {
			type: 'SEARCH_HEX';
			requestId: string;
			file: File;
			pattern: (number | null)[];
			maxMatches: number;
	  }
	| {
			type: 'EXTRACT_ENTRY';
			requestId: string;
			file: File;
			entry: ArchiveEntry;
	  };

export type WorkerResponse =
	| { type: 'PROGRESS'; requestId: string; stage: string; percent: number }
	| { type: 'INSPECT_DONE'; requestId: string; report: InspectionReport }
	| { type: 'RANGE_DONE'; requestId: string; offset: number; bytes: Uint8Array<ArrayBuffer> }
	| { type: 'ENTROPY_DONE'; requestId: string; blocks: EntropyBlock[]; overall: number }
	| { type: 'STRINGS_DONE'; requestId: string; strings: ExtractedString[]; truncated: boolean }
	| { type: 'SEARCH_DONE'; requestId: string; matches: number[]; truncated: boolean }
	| {
			type: 'EXTRACT_DONE';
			requestId: string;
			fileName: string;
			bytes: Uint8Array<ArrayBuffer>;
	  }
	| { type: 'ERROR'; requestId: string; message: string };
