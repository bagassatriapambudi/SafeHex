import type {
	ExportExtras,
	ExtractedString,
	InspectionReport,
	RiskSeverity,
	BinaryDiffReport
} from '../types/inspector';
import { classifyEntropy } from './entropy';
import { escapeBidiChars } from './riskRules';

export function formatBytes(bytes: number): string {
	if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
	if (bytes < 1024) return `${Math.round(bytes)} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
	if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
	return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function formatHexOffset(offset: number, minWidth = 8): string {
	return Math.max(0, Math.floor(offset)).toString(16).toUpperCase().padStart(minWidth, '0');
}

export function parseOffsetInput(raw: string): number | null {
	const cleaned = raw.trim().replace(/_/g, '');
	if (!cleaned) return null;

	if (/^0x[0-9a-fA-F]+$/i.test(cleaned)) {
		const n = parseInt(cleaned.slice(2), 16);
		return Number.isSafeInteger(n) && n >= 0 ? n : null;
	}
	if (/^[0-9]+$/.test(cleaned)) {
		const n = parseInt(cleaned, 10);
		return Number.isSafeInteger(n) && n >= 0 ? n : null;
	}
	if (/^[0-9a-fA-F]+$/.test(cleaned)) {
		const n = parseInt(cleaned, 16);
		return Number.isSafeInteger(n) && n >= 0 ? n : null;
	}

	return null;
}

export function zipMethodName(method: number): string {
	switch (method) {
		case 0:
			return 'Store';
		case 8:
			return 'Deflate';
		case 9:
			return 'Deflate64';
		case 12:
			return 'BZIP2';
		case 14:
			return 'LZMA';
		case 93:
			return 'Zstd';
		case 99:
			return 'AES-Encrypted';
		default:
			return `Method ${method}`;
	}
}

export function severityMeta(severity: RiskSeverity | 'clean'): {
	label: string;
	badgeClass: string;
	borderClass: string;
	dotClass: string;
} {
	switch (severity) {
		case 'critical':
			return {
				label: 'Critical',
				badgeClass: 'bg-red-100 text-red-800 ring-1 ring-inset ring-red-600/20',
				borderClass: 'border-red-200 bg-red-50/60',
				dotClass: 'bg-red-600'
			};
		case 'high':
			return {
				label: 'High',
				badgeClass: 'bg-orange-100 text-orange-800 ring-1 ring-inset ring-orange-600/20',
				borderClass: 'border-orange-200 bg-orange-50/60',
				dotClass: 'bg-orange-500'
			};
		case 'medium':
			return {
				label: 'Medium',
				badgeClass: 'bg-amber-100 text-amber-800 ring-1 ring-inset ring-amber-600/20',
				borderClass: 'border-amber-200 bg-amber-50/60',
				dotClass: 'bg-amber-500'
			};
		case 'info':
			return {
				label: 'Info',
				badgeClass: 'bg-sky-100 text-sky-800 ring-1 ring-inset ring-sky-600/20',
				borderClass: 'border-sky-200 bg-sky-50/60',
				dotClass: 'bg-sky-500'
			};
		default:
			return {
				label: 'Clean',
				badgeClass: 'bg-emerald-100 text-emerald-800 ring-1 ring-inset ring-emerald-600/20',
				borderClass: 'border-emerald-200 bg-emerald-50/60',
				dotClass: 'bg-emerald-500'
			};
	}
}

export function downloadBlob(blob: Blob, fileName: string) {
	const url = URL.createObjectURL(blob);
	const anchor = document.createElement('a');
	anchor.href = url;
	anchor.download = fileName;
	document.body.appendChild(anchor);
	anchor.click();
	anchor.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function mdEscapeCell(value: string): string {
	return escapeBidiChars(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function countStringTags(strings: ExtractedString[]) {
	const counts = { url: 0, email: 0, ip: 0, path: 0 };
	for (const s of strings) {
		if (s.tag) counts[s.tag]++;
	}
	return counts;
}

export function exportReportAsJson(report: InspectionReport, extras: ExportExtras = {}) {
	const strings = extras.extractedStrings ?? [];
	const payload = {
		...report,
		fileNameSafe: escapeBidiChars(report.fileName),
		entropy: {
			overall: extras.entropyOverall ?? report.overallEntropy,
			blocks: extras.entropyBlocks ?? []
		},
		bookmarks: extras.bookmarks ?? [],
		strings: {
			hasRun: extras.extractedStrings !== undefined,
			total: strings.length,
			truncated: extras.stringsTruncated ?? false,
			iocCounts: countStringTags(strings),
			items: strings
		},
		yara: extras.yaraSummary ?? null
	};
	const json = JSON.stringify(payload, null, 2);
	const base = report.fileName.replace(/[^\w.-]/g, '_').slice(0, 80) || 'file';
	downloadBlob(new Blob([json], { type: 'application/json' }), `safehex-${base}.report.json`);
}

export function exportReportAsMarkdown(report: InspectionReport, extras: ExportExtras = {}) {
	const lines: string[] = [];
	const overallEntropy = extras.entropyOverall ?? report.overallEntropy;
	const sigText =
		report.detectedSignatures.length > 0
			? report.detectedSignatures
					.map(
						(m) =>
							`${m.signature.name} (\`${m.hexPattern}\` @ \`0x${formatHexOffset(m.offset, 2)}\`)`
					)
					.join('; ')
			: 'Unknown / Unmatched';

	lines.push(`# SafeHex Inspection Report: \`${escapeBidiChars(report.fileName)}\``);
	lines.push('');
	lines.push(`- **Inspected At:** ${report.inspectedAt}`);
	lines.push(
		`- **File Size:** ${formatBytes(report.fileSize)} (${report.fileSize.toLocaleString()} bytes)`
	);
	lines.push(`- **Extension:** ${report.extension ? `.${report.extension}` : 'None'}`);
	lines.push(`- **Detected Signatures:** ${sigText}`);

	if (overallEntropy !== null) {
		const info = classifyEntropy(overallEntropy);
		lines.push(`- **Shannon Entropy:** ${overallEntropy.toFixed(2)} / 8.00 (${info.label})`);
	}

	if (report.hashes) {
		const modeNote = report.hashes.mode === 'streaming' ? ' *(streaming)*' : '';
		lines.push(`- **SHA-256:** \`${report.hashes.sha256}\`${modeNote}`);
		lines.push(`- **SHA-1:** \`${report.hashes.sha1}\`${modeNote}`);
	} else {
		lines.push('- **Hashes:** Disabled by user');
	}

	if (report.headerSections.length > 0) {
		lines.push('');
		lines.push('## Parsed Format Headers');
		for (const section of report.headerSections) {
			lines.push('');
			lines.push(`### ${section.title}`);
			lines.push('| Field | Value | Offset |');
			lines.push('| :--- | :--- | :--- |');
			for (const field of section.fields) {
				const off =
					field.offset !== undefined
						? `\`0x${formatHexOffset(field.offset, 2)}\`${field.length && field.length > 1 ? ` (${field.length} B)` : ''}`
						: '—';
				lines.push(`| ${mdEscapeCell(field.label)} | ${mdEscapeCell(field.value)} | ${off} |`);
			}
		}
	}

	lines.push('');
	lines.push(`## Security Findings (${report.findings.length})`);
	if (report.findings.length === 0) {
		lines.push('');
		lines.push('No heuristic risks detected.');
	} else {
		lines.push('');
		for (const finding of report.findings) {
			const off =
				finding.offset !== undefined ? ` (offset \`0x${formatHexOffset(finding.offset, 2)}\`)` : '';
			lines.push(
				`- **[${finding.severity.toUpperCase()}] ${escapeBidiChars(finding.title)}**${off} — ${escapeBidiChars(finding.description)}`
			);
		}
	}

	if (report.externalRefs && report.externalRefs.length > 0) {
		lines.push('');
		lines.push(`## External References in Office .rels (${report.externalRefs.length})`);
		lines.push('');
		lines.push('| Entry | Offset | Type | Target |');
		lines.push('| :--- | :--- | :--- | :--- |');
		for (const ref of report.externalRefs) {
			lines.push(
				`| \`${mdEscapeCell(ref.entryPath)}\` | \`0x${formatHexOffset(ref.offset, 4)}\` | ${mdEscapeCell(ref.relType ?? '—')} | \`${mdEscapeCell(ref.target)}\` |`
			);
		}
	}

	if (report.isZipLike && report.archiveEntries.length > 0) {
		const limit = 200;
		lines.push('');
		lines.push(
			`## Archive Entries (${report.archiveEntries.length.toLocaleString()} total, ${formatBytes(report.totalUncompressedSize)} uncompressed)`
		);
		lines.push('');
		lines.push('| # | Path | Method | Compressed | Uncompressed | Ratio | CRC-32 | Flags |');
		lines.push('| ---: | :--- | :--- | ---: | ---: | ---: | :--- | :--- |');
		for (const entry of report.archiveEntries.slice(0, limit)) {
			const flags = [entry.encrypted ? 'Encrypted' : '', ...entry.risks.map((r) => r.toUpperCase())]
				.filter(Boolean)
				.join(', ');
			lines.push(
				`| ${entry.index + 1} | \`${mdEscapeCell(entry.name)}\` | ${zipMethodName(entry.method)} | ${formatBytes(entry.compressedSize)} | ${formatBytes(entry.uncompressedSize)} | ${entry.isDirectory ? '—' : `${entry.compressionRatio.toFixed(1)}:1`} | \`${(entry.crc32 >>> 0).toString(16).toUpperCase().padStart(8, '0')}\` | ${flags || '—'} |`
			);
		}
		if (report.archiveEntries.length > limit) {
			lines.push('');
			lines.push(
				`*${(report.archiveEntries.length - limit).toLocaleString()} additional entries omitted.*`
			);
		}
	}

	const bookmarks = extras.bookmarks ?? [];
	if (bookmarks.length > 0) {
		lines.push('');
		lines.push(`## Hex Bookmarks (${bookmarks.length})`);
		lines.push('');
		lines.push('| Offset | Label | Color | Note |');
		lines.push('| :--- | :--- | :--- | :--- |');
		for (const bm of bookmarks) {
			lines.push(
				`| \`0x${formatHexOffset(bm.offset, 4)}\` | ${mdEscapeCell(bm.label)} | \`${bm.color}\` | ${mdEscapeCell(bm.note ?? '—')} |`
			);
		}
	}

	const entropyBlocks = extras.entropyBlocks ?? [];
	if (entropyBlocks.length > 0) {
		const highBlocks = entropyBlocks
			.filter((b) => b.entropy >= 7.2)
			.sort((a, b) => b.entropy - a.entropy);
		lines.push('');
		lines.push(`## Entropy Map (${entropyBlocks.length} blocks)`);
		lines.push('');
		if (highBlocks.length === 0) {
			lines.push('No blocks reached the high-entropy threshold (≥ 7.20).');
		} else {
			lines.push(`Showing top ${Math.min(30, highBlocks.length)} high-entropy blocks (≥ 7.20):`);
			lines.push('');
			lines.push('| Offset | Size | Entropy |');
			lines.push('| :--- | ---: | ---: |');
			for (const block of highBlocks.slice(0, 30)) {
				lines.push(
					`| \`0x${formatHexOffset(block.offset, 4)}\` | ${formatBytes(block.size)} | ${block.entropy.toFixed(2)} |`
				);
			}
		}
	}

	if (extras.extractedStrings !== undefined) {
		const strings = extras.extractedStrings;
		const counts = countStringTags(strings);
		const iocs = strings.filter((s) => Boolean(s.tag));
		lines.push('');
		lines.push(`## Extracted Strings & IoCs (${strings.length} total)`);
		lines.push('');
		lines.push(
			`- **URLs:** ${counts.url} · **Emails:** ${counts.email} · **IPv4:** ${counts.ip} · **Paths:** ${counts.path}${extras.stringsTruncated ? ' *(scan capped)*' : ''}`
		);
		if (iocs.length > 0) {
			const limit = 200;
			lines.push('');
			lines.push('| Offset | Encoding | Tag | Value |');
			lines.push('| :--- | :--- | :--- | :--- |');
			for (const item of iocs.slice(0, limit)) {
				lines.push(
					`| \`0x${formatHexOffset(item.offset, 4)}\` | ${item.encoding} | ${item.tag?.toUpperCase()} | \`${mdEscapeCell(item.value)}\` |`
				);
			}
			if (iocs.length > limit) {
				lines.push('');
				lines.push(
					`*${(iocs.length - limit).toLocaleString()} additional IoCs omitted (export JSON for full list).*`
				);
			}
		}
	}

	if (report.isPolyglotZip) {
		const polyOff =
			report.polyglotZipOffset !== undefined
				? ` @ \`0x${formatHexOffset(report.polyglotZipOffset, 4)}\``
				: '';
		lines.push(`- **Polyglot ZIP Trailer:** Detected${polyOff}`);
	}

	if (extras.yaraSummary) {
		const ys = extras.yaraSummary;
		lines.push('');
		lines.push(`## YARA-lite Rule Matches (${ys.matchedRules} of ${ys.totalRules} rules matched)`);
		const hits = ys.results.filter((r) => r.matched);
		if (hits.length === 0) {
			lines.push('');
			lines.push('No custom rules matched.');
		} else {
			lines.push('');
			for (const hit of hits) {
				lines.push(
					`- **[${hit.severity.toUpperCase()}] ${mdEscapeCell(hit.ruleName)}** — ${mdEscapeCell(hit.reason)}`
				);
			}
		}
	}

	lines.push('');
	lines.push('---');
	lines.push('*Generated locally in browser memory by SafeHex.*');

	const base = report.fileName.replace(/[^\w.-]/g, '_').slice(0, 80) || 'file';
	downloadBlob(
		new Blob([lines.join('\n')], { type: 'text/markdown' }),
		`safehex-${base}.report.md`
	);
}

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
	let c = i;
	for (let k = 0; k < 8; k++) {
		c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
	}
	CRC_TABLE[i] = c >>> 0;
}

function crc32Bytes(bytes: Uint8Array): number {
	let crc = 0xffffffff;
	for (let i = 0; i < bytes.length; i++) {
		crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
	}
	return (crc ^ 0xffffffff) >>> 0;
}

/** Builds a harmless synthetic ZIP archive in memory so visitors can test SafeHex safely. */
export function buildDemoSuspiciousZip(): File {
	const enc = new TextEncoder();
	const sampleEntries = [
		{
			name: 'readme.txt',
			content:
				'SafeHex Demo Archive\nContact: demo@example.com\nDocs: https://example.com/safehex-demo\nInternal test IP: 192.0.2.10\nAll entries contain harmless plain text.'
		},
		{
			name: 'reports/q4-summary.txt',
			content: 'Harmless summary text file. Safe to test single-entry extraction and CRC-32 check.'
		},
		{
			name: 'invoice.pdf.exe',
			content: 'SafeHex demo placeholder ONLY — this is plain text, NOT an executable binary.'
		},
		{
			name: '../escape_test.txt',
			content: 'SafeHex demo entry illustrating a Zip-Slip path traversal filename.'
		}
	];

	const dosTime = 0x5420;
	const dosDate = 0x5d9b; // 2026-12-27
	const localChunks: Uint8Array[] = [];
	const cdChunks: Uint8Array[] = [];
	let localOffset = 0;

	for (const item of sampleEntries) {
		const nameBytes = enc.encode(item.name);
		const dataBytes = enc.encode(item.content);
		const crc = crc32Bytes(dataBytes);

		const localHeader = new Uint8Array(30 + nameBytes.length);
		const lv = new DataView(localHeader.buffer);
		lv.setUint32(0, 0x04034b50, true);
		lv.setUint16(4, 20, true);
		lv.setUint16(6, 0x0800, true);
		lv.setUint16(8, 0, true); // Store
		lv.setUint16(10, dosTime, true);
		lv.setUint16(12, dosDate, true);
		lv.setUint32(14, crc, true);
		lv.setUint32(18, dataBytes.length, true);
		lv.setUint32(22, dataBytes.length, true);
		lv.setUint16(26, nameBytes.length, true);
		lv.setUint16(28, 0, true);
		localHeader.set(nameBytes, 30);

		const cdHeader = new Uint8Array(46 + nameBytes.length);
		const cv = new DataView(cdHeader.buffer);
		cv.setUint32(0, 0x02014b50, true);
		cv.setUint16(4, 20, true);
		cv.setUint16(6, 20, true);
		cv.setUint16(8, 0x0800, true);
		cv.setUint16(10, 0, true);
		cv.setUint16(12, dosTime, true);
		cv.setUint16(14, dosDate, true);
		cv.setUint32(16, crc, true);
		cv.setUint32(20, dataBytes.length, true);
		cv.setUint32(24, dataBytes.length, true);
		cv.setUint16(28, nameBytes.length, true);
		cv.setUint16(30, 0, true);
		cv.setUint16(32, 0, true);
		cv.setUint16(34, 0, true);
		cv.setUint16(36, 0, true);
		cv.setUint32(38, 0, true);
		cv.setUint32(42, localOffset, true);
		cdHeader.set(nameBytes, 46);

		localChunks.push(localHeader, dataBytes);
		cdChunks.push(cdHeader);
		localOffset += localHeader.length + dataBytes.length;
	}

	const cdSize = cdChunks.reduce((sum, c) => sum + c.length, 0);
	const eocd = new Uint8Array(22);
	const ev = new DataView(eocd.buffer);
	ev.setUint32(0, 0x06054b50, true);
	ev.setUint16(4, 0, true);
	ev.setUint16(6, 0, true);
	ev.setUint16(8, sampleEntries.length, true);
	ev.setUint16(10, sampleEntries.length, true);
	ev.setUint32(12, cdSize, true);
	ev.setUint32(16, localOffset, true);
	ev.setUint16(20, 0, true);

	const totalSize = localOffset + cdSize + eocd.length;
	const full = new Uint8Array(totalSize);
	let pos = 0;
	for (const chunk of [...localChunks, ...cdChunks, eocd]) {
		full.set(chunk, pos);
		pos += chunk.length;
	}

	return new File([full], 'demo-audit-package.zip', { type: 'application/zip' });
}

/** Builds a harmless synthetic .zkenc v1 container header for cross-project inspection demo. */
export function buildDemoZkencFile(): File {
	const headerLen = 44;
	const payloadLen = 256;
	const bytes = new Uint8Array(headerLen + payloadLen);
	const view = new DataView(bytes.buffer);

	// Magic "ZKENC"
	bytes.set([0x5a, 0x4b, 0x45, 0x4e, 0x43], 0);
	view.setUint8(5, 1); // Format version 1
	view.setUint8(6, 1); // PBKDF2-SHA256
	view.setUint8(7, 1); // AES-256-GCM
	view.setUint32(8, 600_000, false); // PBKDF2 iterations
	view.setUint32(12, 4 * 1024 * 1024, false); // 4 MiB chunks
	crypto.getRandomValues(bytes.subarray(16, 40)); // salt + noncePrefix
	view.setUint32(40, 112, false); // Mock sealed metadata length
	crypto.getRandomValues(bytes.subarray(headerLen)); // High-entropy mock ciphertext

	return new File([bytes], 'demo-vault.zkenc', { type: 'application/octet-stream' });
}

export function exportDiffAsJson(diff: BinaryDiffReport) {
	const json = JSON.stringify(diff, null, 2);
	const baseA = diff.fileAName.replace(/[^\w.-]/g, '_').slice(0, 40) || 'fileA';
	const baseB = diff.fileBName.replace(/[^\w.-]/g, '_').slice(0, 40) || 'fileB';
	downloadBlob(
		new Blob([json], { type: 'application/json' }),
		`safehex-diff-${baseA}-vs-${baseB}.json`
	);
}
