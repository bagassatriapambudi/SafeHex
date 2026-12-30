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
	/** Optional byte length to highlight in Hex Viewer */
	length?: number;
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
	mode?: 'webcrypto' | 'streaming';
}

export type DiffRegionKind = 'modified' | 'added-b' | 'only-a';

export interface DiffRegion {
	offset: number;
	length: number;
	kind: DiffRegionKind;
	sampleA: number[];
	sampleB: number[];
	truncated: boolean;
}

export interface BinaryDiffReport {
	fileAName: string;
	fileASize: number;
	fileBName: string;
	fileBSize: number;
	commonLength: number;
	maxLength: number;
	comparedBytes: number;
	differingBytes: number;
	sizeDiff: number;
	identicalPrefixBytes: number;
	scanTruncated: boolean;
	regions: DiffRegion[];
	totalRegionsDetected: number;
	regionsTruncated: boolean;
}

export interface YaraPatternDef {
	id: string;
	type: 'hex' | 'ascii' | 'utf16le';
	value: string;
	nocase?: boolean;
}

export interface YaraRuleDef {
	id: string;
	name: string;
	description?: string;
	severity: RiskSeverity;
	enabled?: boolean;
	/** 'all' (default), 'any', or minimum distinct pattern count */
	condition?: 'all' | 'any' | number;
	minSize?: number;
	maxSize?: number;
	minEntropy?: number;
	maxEntropy?: number;
	extensions?: string[];
	patterns?: YaraPatternDef[];
}

export interface YaraPatternHit {
	patternId: string;
	type: YaraPatternDef['type'];
	matchCount: number;
	/** First up to 10 byte offsets */
	offsets: number[];
	/** Matched byte length for HexViewer range highlight */
	length: number;
}

export interface YaraRuleResult {
	ruleId: string;
	ruleName: string;
	description?: string;
	severity: RiskSeverity;
	matched: boolean;
	reason: string;
	patternHits: YaraPatternHit[];
}

export interface YaraScanSummary {
	totalRules: number;
	matchedRules: number;
	scannedBytes: number;
	truncated: boolean;
	entropyUsed: number | null;
	results: YaraRuleResult[];
}

export interface HeaderField {
	label: string;
	value: string;
	offset?: number;
	/** Optional byte span length to highlight in Hex Viewer */
	length?: number;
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
	externalRefs?: ExternalReference[];
	formatSignals?: FormatSignals;
	isPolyglotZip?: boolean;
	polyglotZipOffset?: number;
}

export interface ExternalReference {
	entryPath: string;
	offset: number;
	target: string;
	relType?: string;
}

export interface ExportExtras {
	bookmarks?: HexBookmark[];
	entropyBlocks?: EntropyBlock[];
	entropyOverall?: number | null;
	extractedStrings?: ExtractedString[];
	stringsTruncated?: boolean;
	yaraSummary?: YaraScanSummary | null;
}

export interface HexHighlightRange {
	offset: number;
	length: number;
	label?: string;
}

export interface PeSectionInfo {
	name: string;
	virtualAddress: number;
	virtualSize: number;
	rawOffset: number;
	rawSize: number;
	characteristics: number;
	flags: string[];
	isRwx: boolean;
	entropy: number | null;
	sampled: boolean;
	packerHint?: string;
}

export interface PeSignals {
	isPe: boolean;
	is64Bit: boolean;
	isDll: boolean;
	isDotNet: boolean;
	hasAuthenticode: boolean;
	certTableOffset?: number;
	certTableSize?: number;
	overlayOffset: number | null;
	overlaySize: number;
	overlayEntropy: number | null;
	sections: PeSectionInfo[];
}

export interface PdfKeywordHit {
	keyword: string;
	count: number;
	firstOffset: number;
	severity: RiskSeverity;
}

export interface PdfSignals {
	version: string | null;
	encrypted: boolean;
	keywordHits: PdfKeywordHit[];
	eofOffset: number | null;
	trailingBytes: number;
	trailingSignature?: string;
	scanTruncated: boolean;
}

export interface JpegSignals {
	width: number | null;
	height: number | null;
	hasExif: boolean;
	exifOffset: number | null;
	exifLength: number;
	hasGps: boolean;
	gpsCoords: string | null;
	software: string | null;
	camera: string | null;
	eoiOffset: number | null;
	trailingBytes: number;
	trailingSignature?: string;
	eoiScanMethod: 'full' | 'tail' | 'not-found';
}

export interface FormatSignals {
	pe?: PeSignals;
	pdf?: PdfSignals;
	jpeg?: JpegSignals;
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
	  }
	| {
			type: 'COMPARE_FILES';
			requestId: string;
			fileA: File;
			fileB: File;
			/** 0 means compare full length */
			maxScanBytes: number;
	  }
	| {
			type: 'RUN_YARA_RULES';
			requestId: string;
			file: File;
			rules: YaraRuleDef[];
			overallEntropy: number | null;
			/** 0 means scan full file */
			maxScanBytes: number;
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
	| { type: 'ERROR'; requestId: string; message: string }
	| { type: 'DIFF_DONE'; requestId: string; report: BinaryDiffReport }
	| { type: 'YARA_DONE'; requestId: string; summary: YaraScanSummary };
