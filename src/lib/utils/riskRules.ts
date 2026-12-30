import type {
	ArchiveEntry,
	ExternalReference,
	FormatSignals,
	RiskFinding,
	RiskSeverity,
	SignatureMatch
} from '../types/inspector';
import { getFileExtension } from './signatures';

export interface RiskContext {
	fileName: string;
	fileSize: number;
	extension: string;
	detectedSignatures: SignatureMatch[];
	archiveEntries: ArchiveEntry[];
	isZipLike: boolean;
	totalUncompressedSize: number;
	overallEntropy: number | null;
	externalRefs?: ExternalReference[];
	formatSignals?: FormatSignals;
	isPolyglotZip?: boolean;
	polyglotZipOffset?: number;
}

export type RiskRule = (ctx: RiskContext, makeId: (ruleId: string) => string) => RiskFinding[];

const SEVERITY_RANK: Record<RiskSeverity, number> = {
	critical: 4,
	high: 3,
	medium: 2,
	info: 1
};

const CATEGORY_PRIORITY: Record<string, number> = {
	executable: 5,
	encrypted: 4,
	script: 3,
	archive: 2,
	document: 2,
	database: 1,
	image: 1,
	media: 1,
	unknown: 0
};

const DANGEROUS_EXEC_EXTS = new Set([
	'exe',
	'dll',
	'scr',
	'com',
	'pif',
	'bat',
	'cmd',
	'msi',
	'msp',
	'sys',
	'drv',
	'cpl',
	'hta',
	'lnk',
	'reg',
	'elf',
	'apk',
	'jar'
]);

const SCRIPT_EXTS = new Set([
	'ps1',
	'psm1',
	'vbs',
	'vbe',
	'js',
	'jse',
	'wsf',
	'wsh',
	'sh',
	'bash',
	'zsh',
	'py',
	'rb',
	'pl',
	'php'
]);

const MACRO_OFFICE_EXTS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm']);

const DECOY_EXTS = new Set([
	'pdf',
	'doc',
	'docx',
	'xls',
	'xlsx',
	'ppt',
	'pptx',
	'txt',
	'rtf',
	'csv',
	'jpg',
	'jpeg',
	'png',
	'gif',
	'webp',
	'bmp',
	'mp3',
	'mp4',
	'wav',
	'zip'
]);

const CODE_CONTAINER_EXTS = new Set(['jar', 'war', 'aar', 'apk', 'whl']);
const CODE_ARTIFACT_EXTS = new Set(['class', 'dex', 'so', 'dylib']);

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

const BIDI_CONTROL_RE = /[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g;
const BIDI_CRITICAL_RE = /[\u202A\u202B\u202D\u202E\u2066-\u2068]/;

/** Returns unique Unicode BiDi control characters found inside a filename/path. */
export function findBidiControlChars(value: string): string[] {
	const matches = value.match(BIDI_CONTROL_RE);
	return matches ? Array.from(new Set(matches)) : [];
}

/** Replaces invisible BiDi control chars with explicit [U+XXXX] markers for safe rendering. */
export function escapeBidiChars(value: string): string {
	return value.replace(
		BIDI_CONTROL_RE,
		(ch) => `[U+${ch.codePointAt(0)?.toString(16).toUpperCase().padStart(4, '0')}]`
	);
}

function tryDecodePercent(raw: string): string {
	let current = raw;
	for (let i = 0; i < 2; i++) {
		try {
			const next = decodeURIComponent(current);
			if (next === current) break;
			current = next;
		} catch {
			break;
		}
	}
	return current;
}

/** Detects Zip-Slip path traversal attempts (raw or percent-encoded) inside an archive entry name. */
export function isPathTraversal(entryPath: string): boolean {
	const candidates = [entryPath];
	const decoded = tryDecodePercent(entryPath);
	if (decoded !== entryPath) candidates.push(decoded);

	for (const candidate of candidates) {
		if (candidate.includes('\0')) return true;
		if (candidate.startsWith('/') || candidate.startsWith('\\')) return true;
		if (/^[a-zA-Z]:/.test(candidate)) return true;

		const segments = candidate.split(/[/\\]/);
		if (segments.some((seg) => seg === '..')) return true;
	}

	if (/%2e%2e/i.test(entryPath)) return true;
	return false;
}

/** Detects deceptive double extensions such as "invoice.pdf.exe". */
export function findDoubleExtension(fileName: string): { decoy: string; actual: string } | null {
	const base = fileName.split(/[/\\]/).pop() ?? fileName;
	const parts = base.toLowerCase().split('.').filter(Boolean);
	if (parts.length < 3) return null;

	const actual = parts[parts.length - 1];
	const decoy = parts[parts.length - 2];

	if (DECOY_EXTS.has(decoy) && (DANGEROUS_EXEC_EXTS.has(actual) || SCRIPT_EXTS.has(actual))) {
		return { decoy, actual };
	}

	return null;
}

/** Produces a safe flat filename for opt-in single-entry extraction. */
export function sanitizeEntryFileName(entryPath: string): string {
	const normalized = entryPath.replace(/\\/g, '/');
	const rawBase = normalized.split('/').pop() ?? 'extracted.bin';
	const cleaned = rawBase
		.replace(/[^\w.-]/g, '_')
		.replace(/^\.+/, '')
		.slice(0, 120);

	return cleaned.length > 0 ? cleaned : 'extracted.bin';
}

const ruleDoubleExtension: RiskRule = (ctx, makeId) => {
	const dbl = findDoubleExtension(ctx.fileName);
	if (!dbl) return [];

	return [
		{
			id: makeId('double-ext'),
			ruleId: 'double-ext',
			severity: 'critical',
			title: `Suspicious double extension (.${dbl.decoy}.${dbl.actual})`,
			description: `This filename looks like a .${dbl.decoy} file but actually ends with executable/script extension .${dbl.actual}.`
		}
	];
};

const ruleExtensionMismatch: RiskRule = (ctx, makeId) => {
	if (ctx.detectedSignatures.length === 0 || !ctx.extension) return [];

	const matchesExtension = ctx.detectedSignatures.some((m) =>
		m.signature.extensions.includes(ctx.extension)
	);
	if (matchesExtension) return [];

	const sorted = [...ctx.detectedSignatures].sort(
		(a, b) =>
			(CATEGORY_PRIORITY[b.signature.category] ?? 0) -
			(CATEGORY_PRIORITY[a.signature.category] ?? 0)
	);
	const primary = sorted[0];

	let severity: RiskSeverity = 'medium';
	if (primary.signature.category === 'executable' && DECOY_EXTS.has(ctx.extension)) {
		severity = 'critical';
	} else if (
		primary.signature.category === 'executable' ||
		primary.signature.category === 'script'
	) {
		severity = 'high';
	}

	return [
		{
			id: makeId('ext-mismatch'),
			ruleId: 'ext-mismatch',
			severity,
			title: `Extension mismatch: .${ctx.extension} contains ${primary.signature.name}`,
			description: `Magic bytes at offset 0x${primary.offset.toString(16).toUpperCase()} (${primary.hexPattern}) do not match the .${ctx.extension} extension.`,
			offset: primary.offset
		}
	];
};

const ruleZipSlip: RiskRule = (ctx, makeId) => {
	if (!ctx.isZipLike) return [];

	const findings: RiskFinding[] = [];
	const maxItems = 15;
	let totalHits = 0;

	for (const entry of ctx.archiveEntries) {
		if (!isPathTraversal(entry.name)) continue;
		totalHits++;
		if (findings.length < maxItems) {
			findings.push({
				id: makeId('zip-slip'),
				ruleId: 'zip-slip',
				severity: 'critical',
				title: 'Path traversal / Zip-Slip entry detected',
				description: `Entry "${entry.name}" could write files outside the destination folder when extracted by vulnerable tools.`,
				entryPath: entry.name,
				offset: entry.localHeaderOffset
			});
		}
	}

	if (totalHits > maxItems) {
		findings.push({
			id: makeId('zip-slip-more'),
			ruleId: 'zip-slip',
			severity: 'critical',
			title: `${totalHits - maxItems} additional Zip-Slip entries hidden`,
			description: 'Archive contains many path-traversal paths. Do not extract onto disk.'
		});
	}

	return findings;
};

const ruleZipBomb: RiskRule = (ctx, makeId) => {
	if (!ctx.isZipLike) return [];

	const findings: RiskFinding[] = [];
	const count = ctx.archiveEntries.length;

	if (count >= 10_000) {
		findings.push({
			id: makeId('zip-many-entries'),
			ruleId: 'zip-bomb',
			severity: 'high',
			title: `Extreme archive entry count (${count.toLocaleString()} entries)`,
			description: 'Large entry counts can exhaust memory or slow down extraction tools.'
		});
	} else if (count >= 2_000) {
		findings.push({
			id: makeId('zip-many-entries'),
			ruleId: 'zip-bomb',
			severity: 'medium',
			title: `High archive entry count (${count.toLocaleString()} entries)`,
			description:
				'This archive contains thousands of entries. Inspect selectively before extracting.'
		});
	}

	const ratioHits = ctx.archiveEntries.filter(
		(e) => !e.isDirectory && e.uncompressedSize >= MIB && e.compressionRatio >= 100
	);

	for (const entry of ratioHits.slice(0, 10)) {
		const isCritical = entry.compressionRatio >= 250 || entry.uncompressedSize >= 256 * MIB;
		findings.push({
			id: makeId('zip-ratio'),
			ruleId: 'zip-bomb',
			severity: isCritical ? 'critical' : 'high',
			title: `Extreme compression ratio (${entry.compressionRatio.toFixed(0)}:1)`,
			description: `"${entry.name}" claims ${(entry.uncompressedSize / MIB).toFixed(1)} MiB uncompressed from ${(entry.compressedSize / 1024).toFixed(1)} KiB compressed (possible zip bomb).`,
			entryPath: entry.name,
			offset: entry.localHeaderOffset
		});
	}

	if (ratioHits.length > 10) {
		findings.push({
			id: makeId('zip-ratio-more'),
			ruleId: 'zip-bomb',
			severity: 'critical',
			title: `${ratioHits.length - 10} more entries with extreme compression ratio`,
			description: 'Multiple high-ratio entries strongly indicate a zip bomb payload.'
		});
	}

	const overallRatio = ctx.fileSize > 0 ? ctx.totalUncompressedSize / ctx.fileSize : 0;
	if (ctx.totalUncompressedSize >= GIB && overallRatio >= 20) {
		findings.push({
			id: makeId('zip-total-size'),
			ruleId: 'zip-bomb',
			severity: 'critical',
			title: 'Potential zip bomb (massive total expansion)',
			description: `Declared total uncompressed size is ${(ctx.totalUncompressedSize / GIB).toFixed(2)} GiB (${overallRatio.toFixed(0)}:1 overall ratio).`
		});
	} else if (ctx.totalUncompressedSize >= 512 * MIB && overallRatio >= 15) {
		findings.push({
			id: makeId('zip-total-size'),
			ruleId: 'zip-bomb',
			severity: 'high',
			title: 'Large uncompressed expansion size',
			description: `Declared total uncompressed size is ${(ctx.totalUncompressedSize / MIB).toFixed(0)} MiB (${overallRatio.toFixed(0)}:1 overall ratio).`
		});
	}

	return findings;
};

const ruleSuspiciousArchiveEntries: RiskRule = (ctx, makeId) => {
	if (!ctx.isZipLike) return [];

	const findings: RiskFinding[] = [];
	const maxItems = 25;
	let totalHits = 0;
	let codeArtifactCount = 0;
	const isCodeContainer = CODE_CONTAINER_EXTS.has(ctx.extension);

	for (const entry of ctx.archiveEntries) {
		if (entry.isDirectory) continue;

		const dbl = findDoubleExtension(entry.name);
		if (dbl) {
			totalHits++;
			if (findings.length < maxItems) {
				findings.push({
					id: makeId('entry-double-ext'),
					ruleId: 'archive-exec',
					severity: 'critical',
					title: `Deceptive double extension in archive (.${dbl.decoy}.${dbl.actual})`,
					description: `Entry "${entry.name}" disguises a .${dbl.actual} file behind .${dbl.decoy}.`,
					entryPath: entry.name,
					offset: entry.localHeaderOffset
				});
			}
			continue;
		}

		const ext = getFileExtension(entry.name);
		if (!ext) continue;

		if (isCodeContainer && CODE_ARTIFACT_EXTS.has(ext)) {
			codeArtifactCount++;
			continue;
		}

		if (DANGEROUS_EXEC_EXTS.has(ext)) {
			totalHits++;
			if (findings.length < maxItems) {
				findings.push({
					id: makeId('entry-exec'),
					ruleId: 'archive-exec',
					severity: 'high',
					title: `Executable file inside archive (.${ext})`,
					description: `Entry "${entry.name}" is an executable or installer package.`,
					entryPath: entry.name,
					offset: entry.localHeaderOffset
				});
			}
		} else if (SCRIPT_EXTS.has(ext) || MACRO_OFFICE_EXTS.has(ext)) {
			totalHits++;
			if (findings.length < maxItems) {
				findings.push({
					id: makeId('entry-script'),
					ruleId: 'archive-script',
					severity: 'medium',
					title: `Script or macro-enabled file inside archive (.${ext})`,
					description: `Entry "${entry.name}" can execute code or macros when opened.`,
					entryPath: entry.name,
					offset: entry.localHeaderOffset
				});
			}
		}
	}

	if (totalHits > maxItems) {
		findings.push({
			id: makeId('entry-exec-more'),
			ruleId: 'archive-exec',
			severity: 'high',
			title: `${totalHits - maxItems} additional executable/script entries found`,
			description: 'Filter or inspect the archive tree carefully for all flagged items.'
		});
	}

	if (codeArtifactCount > 0) {
		findings.push({
			id: makeId('entry-code-pkg'),
			ruleId: 'archive-code-pkg',
			severity: 'info',
			title: `Contains ${codeArtifactCount} compiled code artifact(s)`,
			description: `Expected inside .${ctx.extension} packages (.class, .dex, .so, .dylib), but verify source trust.`
		});
	}

	return findings;
};

const ruleBidiOverride: RiskRule = (ctx, makeId) => {
	const findings: RiskFinding[] = [];

	const fileHits = findBidiControlChars(ctx.fileName);
	if (fileHits.length > 0) {
		const isCritical = BIDI_CRITICAL_RE.test(ctx.fileName);
		const codes = fileHits
			.map((ch) => `U+${ch.codePointAt(0)?.toString(16).toUpperCase().padStart(4, '0')}`)
			.join(', ');
		findings.push({
			id: makeId('bidi-file'),
			ruleId: 'bidi-override',
			severity: isCritical ? 'critical' : 'high',
			title: `Hidden Unicode BiDi control character in filename (${codes})`,
			description: `Filename visually disguised using BiDi control characters. Escaped name: "${escapeBidiChars(ctx.fileName)}".`
		});
	}

	if (ctx.isZipLike) {
		const maxItems = 15;
		let totalHits = 0;
		for (const entry of ctx.archiveEntries) {
			const hits = findBidiControlChars(entry.name);
			if (hits.length === 0) continue;
			totalHits++;
			if (findings.length < maxItems + (fileHits.length > 0 ? 1 : 0)) {
				const isCritical = BIDI_CRITICAL_RE.test(entry.name);
				findings.push({
					id: makeId('bidi-entry'),
					ruleId: 'bidi-override',
					severity: isCritical ? 'critical' : 'high',
					title: 'Archive entry uses Unicode BiDi spoofing',
					description: `Entry contains invisible BiDi override/mark characters. Escaped path: "${escapeBidiChars(entry.name)}".`,
					entryPath: entry.name,
					offset: entry.localHeaderOffset
				});
			}
		}
		if (totalHits > maxItems) {
			findings.push({
				id: makeId('bidi-more'),
				ruleId: 'bidi-override',
				severity: 'critical',
				title: `${totalHits - maxItems} additional BiDi-spoofed entries hidden`,
				description: 'Multiple archive entries contain Unicode direction control characters.'
			});
		}
	}

	return findings;
};

const ruleMacroEnabledOffice: RiskRule = (ctx, makeId) => {
	if (!ctx.isZipLike) return [];

	const findings: RiskFinding[] = [];
	const macroEntry = ctx.archiveEntries.find((e) =>
		e.name.toLowerCase().endsWith('vbaproject.bin')
	);
	if (macroEntry) {
		findings.push({
			id: makeId('office-macro'),
			ruleId: 'office-macro',
			severity: 'high',
			title: 'Embedded Office VBA macro detected (vbaProject.bin)',
			description: `Entry "${escapeBidiChars(macroEntry.name)}" contains executable Office macro bytecode. Keep macros disabled unless fully trusted.`,
			entryPath: macroEntry.name,
			offset: macroEntry.localHeaderOffset
		});
	}

	const xlmEntry = ctx.archiveEntries.find((e) => {
		const lower = e.name.toLowerCase();
		return lower.includes('xl/macrosheets/') || lower.includes('xl/dialogsheets/');
	});
	if (xlmEntry) {
		findings.push({
			id: makeId('office-xlm'),
			ruleId: 'office-xlm',
			severity: 'high',
			title: 'Excel 4.0 XLM macrosheet detected',
			description: `Entry "${escapeBidiChars(xlmEntry.name)}" indicates legacy Excel 4.0 macro sheets, commonly abused to bypass VBA-only checks.`,
			entryPath: xlmEntry.name,
			offset: xlmEntry.localHeaderOffset
		});
	}

	return findings;
};

const DANGEROUS_REL_PROTO_RE = /^(?:https?|ftp|file|ms-msdt|mhtml|search-ms|ms-officecmd):|^\\\\/i;
const HIGH_RISK_REL_TYPE_RE = /attachedtemplate|oleobject|frame|externallink|subdocument/i;

const ruleOfficeExternalRels: RiskRule = (ctx, makeId) => {
	const refs = ctx.externalRefs;
	if (!refs || refs.length === 0) return [];

	const findings: RiskFinding[] = [];
	const maxItems = 15;

	for (const ref of refs.slice(0, maxItems)) {
		const isDangerousProto = DANGEROUS_REL_PROTO_RE.test(ref.target.trim());
		const isHighRiskRelType = Boolean(ref.relType && HIGH_RISK_REL_TYPE_RE.test(ref.relType));
		const isTemplateInjection =
			Boolean(ref.relType && /attachedtemplate/i.test(ref.relType)) && isDangerousProto;

		const severity: RiskSeverity = isTemplateInjection
			? 'critical'
			: isDangerousProto || isHighRiskRelType
				? 'high'
				: 'medium';

		findings.push({
			id: makeId('office-ext-rel'),
			ruleId: 'office-external-rel',
			severity,
			title: isTemplateInjection
				? 'Remote Office template injection (.rels)'
				: 'External relationship target in Office .rels',
			description: `Entry "${escapeBidiChars(ref.entryPath)}" references external target "${escapeBidiChars(ref.target)}"${ref.relType ? ` (type: ${ref.relType})` : ''}.`,
			entryPath: ref.entryPath,
			offset: ref.offset
		});
	}

	if (refs.length > maxItems) {
		findings.push({
			id: makeId('office-ext-rel-more'),
			ruleId: 'office-external-rel',
			severity: 'medium',
			title: `${refs.length - maxItems} additional external .rels targets omitted`,
			description: 'Export the full report to inspect every detected external relationship.'
		});
	}

	return findings;
};

const ruleEncryptedArchiveEntries: RiskRule = (ctx, makeId) => {
	if (!ctx.isZipLike) return [];

	const encrypted = ctx.archiveEntries.filter((e) => !e.isDirectory && e.encrypted);
	if (encrypted.length === 0) return [];

	return [
		{
			id: makeId('zip-encrypted'),
			ruleId: 'zip-encrypted',
			severity: 'info',
			title: `${encrypted.length} password-protected archive ${encrypted.length === 1 ? 'entry' : 'entries'}`,
			description:
				'Encrypted entries hide file payloads from inspection. SafeHex only reads directory headers and never prompts for or cracks passwords.',
			entryPath: encrypted[0].name,
			offset: encrypted[0].localHeaderOffset
		}
	];
};

const ruleZkencDetected: RiskRule = (ctx, makeId) => {
	const match = ctx.detectedSignatures.find((m) => m.signature.id === 'zkenc');
	if (!match) return [];

	return [
		{
			id: makeId('zkenc-info'),
			ruleId: 'zkenc-info',
			severity: 'info',
			title: 'ZK File Encryptor container detected',
			description:
				'SafeHex inspected the 44-byte public header read-only. Encrypted metadata and contents remain sealed.',
			offset: 0
		}
	];
};

const ruleHighEntropy: RiskRule = (ctx, makeId) => {
	if (ctx.overallEntropy === null || ctx.fileSize < 1024 || ctx.overallEntropy < 7.5) return [];

	const benignHighEntropy = ctx.detectedSignatures.some((m) =>
		['archive', 'image', 'media', 'encrypted'].includes(m.signature.category)
	);
	if (benignHighEntropy) return [];

	return [
		{
			id: makeId('high-entropy'),
			ruleId: 'high-entropy',
			severity: 'medium',
			title: `High Shannon entropy (${ctx.overallEntropy.toFixed(2)} / 8.00)`,
			description:
				'High randomness on an unarchived binary or unknown file can indicate encryption, compression, or a packed executable.'
		}
	];
};

const rulePolyglotZip: RiskRule = (ctx, makeId) => {
	if (!ctx.isPolyglotZip) return [];

	const primaryCat = ctx.detectedSignatures[0]?.signature.category ?? 'unknown';
	const primaryName = ctx.detectedSignatures[0]?.signature.name ?? 'non-ZIP format';
	const isDisguisedMediaOrDoc = ['image', 'document', 'media', 'database'].includes(primaryCat);
	const isExe = primaryCat === 'executable';

	return [
		{
			id: makeId('polyglot-zip'),
			ruleId: 'polyglot-zip',
			severity: isDisguisedMediaOrDoc ? 'critical' : 'high',
			title: isExe
				? 'Executable contains appended ZIP archive (SFX / polyglot)'
				: `Polyglot file: ${primaryName} with appended ZIP archive`,
			description: isExe
				? `A valid ZIP Central Directory (${ctx.archiveEntries.length} entries) was found inside a PE/executable container. This can be a self-extracting installer or a hidden payload.`
				: `File header looks like ${primaryName}, but a valid ZIP Central Directory (${ctx.archiveEntries.length} entries) is appended at the trailer. Switch to Archive Tree to inspect it safely.`,
			offset: ctx.polyglotZipOffset,
			length: ctx.polyglotZipOffset !== undefined ? 4 : undefined
		}
	];
};

const rulePeAnomalies: RiskRule = (ctx, makeId) => {
	const pe = ctx.formatSignals?.pe;
	if (!pe || !pe.isPe) return [];

	const findings: RiskFinding[] = [];

	for (const sec of pe.sections) {
		if (sec.isRwx) {
			findings.push({
				id: makeId('pe-rwx'),
				ruleId: 'pe-rwx',
				severity: sec.entropy !== null && sec.entropy >= 7.0 ? 'critical' : 'high',
				title: `Writable + executable PE section (${sec.name})`,
				description: `Section "${sec.name}" carries both WRITE and EXECUTE flags (RWX), commonly used by packers, unpackers, or runtime code injection.`,
				offset: sec.rawSize > 0 ? sec.rawOffset : undefined,
				length: sec.rawSize > 0 ? sec.rawSize : undefined
			});
		}

		if (sec.packerHint) {
			findings.push({
				id: makeId('pe-packer'),
				ruleId: 'pe-packer',
				severity: 'medium',
				title: `Possible packer section detected (${sec.name} — ${sec.packerHint})`,
				description: `Section name "${sec.name}" is commonly created by ${sec.packerHint} compression/protection tools.`,
				offset: sec.rawSize > 0 ? sec.rawOffset : undefined,
				length: sec.rawSize > 0 ? sec.rawSize : undefined
			});
		} else if (sec.entropy !== null && sec.rawSize >= 1024 && sec.entropy >= 7.2) {
			findings.push({
				id: makeId('pe-sec-entropy'),
				ruleId: 'pe-high-entropy-section',
				severity: 'medium',
				title: `High-entropy PE section (${sec.name}: ${sec.entropy.toFixed(2)} / 8.00)`,
				description: `Section "${sec.name}" appears compressed, packed, or encrypted${sec.sampled ? ' (sampled first 2 MiB)' : ''}.`,
				offset: sec.rawOffset,
				length: sec.rawSize
			});
		}
	}

	if (pe.overlayOffset !== null && pe.overlaySize >= 1024) {
		const highOverlay =
			pe.overlayEntropy !== null && pe.overlayEntropy >= 7.2 && pe.overlaySize >= 4096;
		findings.push({
			id: makeId('pe-overlay'),
			ruleId: 'pe-overlay',
			severity: highOverlay ? 'high' : 'medium',
			title: `PE trailing overlay detected (${(pe.overlaySize / 1024).toFixed(1)} KiB)`,
			description: `Extra data is appended after the last PE section${pe.overlayEntropy !== null ? ` (entropy ${pe.overlayEntropy.toFixed(2)} / 8.00)` : ''}. Common in installers, SFX bundles, or appended payloads.`,
			offset: pe.overlayOffset,
			length: pe.overlaySize
		});
	}

	if (pe.hasAuthenticode) {
		findings.push({
			id: makeId('pe-cert'),
			ruleId: 'pe-authenticode',
			severity: 'info',
			title: 'Authenticode certificate table present (unverified)',
			description:
				'PE Security Data Directory points to embedded signature data. SafeHex does not cryptographically verify certificate chains or revocation status.',
			offset: pe.certTableOffset,
			length: pe.certTableSize
		});
	}

	return findings;
};

const rulePdfAnomalies: RiskRule = (ctx, makeId) => {
	const pdf = ctx.formatSignals?.pdf;
	if (!pdf) return [];

	const findings: RiskFinding[] = [];

	for (const hit of pdf.keywordHits) {
		if (hit.severity === 'info') continue;
		findings.push({
			id: makeId('pdf-kw'),
			ruleId: 'pdf-active-keyword',
			severity: hit.severity,
			title: `Active/risky PDF keyword: ${hit.keyword} (${hit.count}×)`,
			description: `Static scan located "${hit.keyword}"${pdf.scanTruncated ? ' within the first 16 MiB' : ''}. Active PDF actions or embedded files should be opened only in a sandboxed viewer.`,
			offset: hit.firstOffset,
			length: hit.keyword.length
		});
	}

	if (pdf.trailingBytes > 16 && pdf.eofOffset !== null) {
		const trailOffset = ctx.fileSize - pdf.trailingBytes;
		findings.push({
			id: makeId('pdf-trailing'),
			ruleId: 'pdf-trailing',
			severity: pdf.trailingSignature ? 'high' : 'medium',
			title: `Trailing data after PDF %%EOF (${pdf.trailingBytes.toLocaleString()} bytes)`,
			description: pdf.trailingSignature
				? `Detected appended signature "${pdf.trailingSignature}" after the final %%EOF marker (possible polyglot file).`
				: 'Unexpected bytes remain after the final %%EOF marker. Inspect them in the Hex Viewer.',
			offset: trailOffset,
			length: pdf.trailingBytes
		});
	}

	return findings;
};

const ruleJpegAnomalies: RiskRule = (ctx, makeId) => {
	const jpeg = ctx.formatSignals?.jpeg;
	if (!jpeg) return [];

	const findings: RiskFinding[] = [];

	if (jpeg.hasGps) {
		findings.push({
			id: makeId('jpeg-gps'),
			ruleId: 'jpeg-gps-exif',
			severity: 'info',
			title: 'JPEG contains embedded GPS location (EXIF)',
			description: jpeg.gpsCoords
				? `Coordinates detected in EXIF metadata: ${jpeg.gpsCoords}. Consider stripping EXIF before sharing publicly.`
				: 'A GPS IFD pointer was found inside EXIF metadata. Consider stripping EXIF before sharing publicly.',
			offset: jpeg.exifOffset ?? undefined,
			length: jpeg.hasExif ? jpeg.exifLength : undefined
		});
	}

	if (jpeg.trailingBytes > 16 && jpeg.eoiOffset !== null) {
		findings.push({
			id: makeId('jpeg-trailing'),
			ruleId: 'jpeg-trailing',
			severity: jpeg.trailingSignature ? 'high' : 'medium',
			title: `Trailing data after JPEG EOI (${jpeg.trailingBytes.toLocaleString()} bytes)`,
			description: jpeg.trailingSignature
				? `Detected appended signature "${jpeg.trailingSignature}" after FF D9 marker (possible polyglot or hidden payload).`
				: 'Extra bytes follow the JPEG End-Of-Image marker (FF D9). This can indicate appended data or steganographic payloads.',
			offset: jpeg.eoiOffset + 2,
			length: jpeg.trailingBytes
		});
	}

	return findings;
};

export const DEFAULT_RISK_RULES: RiskRule[] = [
	ruleBidiOverride,
	ruleDoubleExtension,
	ruleExtensionMismatch,
	rulePolyglotZip,
	ruleZipSlip,
	ruleZipBomb,
	ruleMacroEnabledOffice,
	ruleOfficeExternalRels,
	rulePeAnomalies,
	rulePdfAnomalies,
	ruleJpegAnomalies,
	ruleSuspiciousArchiveEntries,
	ruleEncryptedArchiveEntries,
	ruleZkencDetected,
	ruleHighEntropy
];

export function runRiskAnalysis(
	ctx: RiskContext,
	rules: RiskRule[] = DEFAULT_RISK_RULES
): RiskFinding[] {
	let seq = 0;
	const makeId = (ruleId: string) => `${ruleId}-${++seq}`;

	const findings: RiskFinding[] = [];
	for (const rule of rules) {
		findings.push(...rule(ctx, makeId));
	}

	return findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
}

export function attachEntryRisks(entries: ArchiveEntry[], findings: RiskFinding[]): ArchiveEntry[] {
	const map = new Map<string, Set<RiskSeverity>>();

	for (const f of findings) {
		if (!f.entryPath) continue;
		let set = map.get(f.entryPath);
		if (!set) {
			set = new Set<RiskSeverity>();
			map.set(f.entryPath, set);
		}
		set.add(f.severity);
	}

	return entries.map((entry) => {
		const found = map.get(entry.name);
		if (!found) return entry;
		const sorted = Array.from(found).sort((a, b) => SEVERITY_RANK[b] - SEVERITY_RANK[a]);
		return { ...entry, risks: sorted };
	});
}

export function summarizeSeverity(findings: RiskFinding[]) {
	const counts = { critical: 0, high: 0, medium: 0, info: 0 };
	for (const f of findings) counts[f.severity]++;

	let highest: RiskSeverity | 'clean' = 'clean';
	if (counts.critical > 0) highest = 'critical';
	else if (counts.high > 0) highest = 'high';
	else if (counts.medium > 0) highest = 'medium';
	else if (counts.info > 0) highest = 'info';

	return { ...counts, highest };
}
