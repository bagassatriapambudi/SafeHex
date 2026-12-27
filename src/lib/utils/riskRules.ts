import type { ArchiveEntry, RiskFinding, RiskSeverity, SignatureMatch } from '../types/inspector';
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

/** Detects Zip-Slip path traversal attempts inside an archive entry name. */
export function isPathTraversal(entryPath: string): boolean {
	if (entryPath.includes('\0')) return true;
	if (entryPath.startsWith('/') || entryPath.startsWith('\\')) return true;
	if (/^[a-zA-Z]:/.test(entryPath)) return true;

	const segments = entryPath.split(/[/\\]/);
	return segments.some((seg) => seg === '..');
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

const ruleMacroEnabledOffice: RiskRule = (ctx, makeId) => {
	if (!ctx.isZipLike) return [];

	const macroEntry = ctx.archiveEntries.find((e) =>
		e.name.toLowerCase().endsWith('vbaproject.bin')
	);
	if (!macroEntry) return [];

	return [
		{
			id: makeId('office-macro'),
			ruleId: 'office-macro',
			severity: 'high',
			title: 'Embedded Office VBA macro detected (vbaProject.bin)',
			description: `Entry "${macroEntry.name}" contains executable Office macro bytecode. Keep macros disabled unless fully trusted.`,
			entryPath: macroEntry.name,
			offset: macroEntry.localHeaderOffset
		}
	];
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

export const DEFAULT_RISK_RULES: RiskRule[] = [
	ruleDoubleExtension,
	ruleExtensionMismatch,
	ruleZipSlip,
	ruleZipBomb,
	ruleMacroEnabledOffice,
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
