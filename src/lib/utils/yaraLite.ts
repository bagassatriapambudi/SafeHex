import type { RiskSeverity, YaraPatternDef, YaraRuleDef } from '../types/inspector';
import { parseHexSearchQuery } from './signatures';

export const MAX_YARA_RULES = 100;
export const MAX_YARA_JSON_BYTES = 1024 * 1024;
export const MAX_YARA_PATTERN_BYTES = 512;

export interface CompiledYaraPattern {
	patternId: string;
	type: YaraPatternDef['type'];
	bytes: (number | null)[];
	nocaseAscii: boolean;
}

export interface CompiledYaraRule {
	rule: YaraRuleDef;
	patterns: CompiledYaraPattern[];
}

const VALID_SEVERITIES = new Set<RiskSeverity>(['critical', 'high', 'medium', 'info']);
const VALID_PATTERN_TYPES = new Set<YaraPatternDef['type']>(['hex', 'ascii', 'utf16le']);

export const DEFAULT_YARA_RULES: YaraRuleDef[] = [
	{
		id: 'embedded-pe-header',
		name: 'Embedded MZ/PE Header',
		description: 'Detects Windows DOS/PE header stub ("MZ" + DOS message) anywhere in file.',
		severity: 'high',
		enabled: true,
		condition: 'all',
		patterns: [
			{ id: 'mz', type: 'hex', value: '4D 5A 90 00' },
			{ id: 'dos', type: 'ascii', value: 'This program cannot be run in DOS mode', nocase: true }
		]
	},
	{
		id: 'powershell-exec-hint',
		name: 'PowerShell Execution Hints',
		description: 'Flags command-line flags commonly used in obfuscated PowerShell loaders.',
		severity: 'high',
		enabled: true,
		condition: 'any',
		patterns: [
			{ id: 'enc-a', type: 'ascii', value: '-EncodedCommand', nocase: true },
			{ id: 'enc-w', type: 'utf16le', value: '-EncodedCommand', nocase: true },
			{ id: 'bypass', type: 'ascii', value: 'ExecutionPolicy Bypass', nocase: true },
			{ id: 'iex', type: 'ascii', value: 'Invoke-Expression', nocase: true }
		]
	},
	{
		id: 'upx-marker',
		name: 'UPX Packer Marker',
		description: 'Identifies UPX0/UPX1 section markers or UPX! compression header.',
		severity: 'medium',
		enabled: true,
		condition: 'any',
		patterns: [
			{ id: 'upx-magic', type: 'ascii', value: 'UPX!' },
			{ id: 'upx0', type: 'ascii', value: 'UPX0' },
			{ id: 'upx1', type: 'ascii', value: 'UPX1' }
		]
	},
	{
		id: 'high-entropy-binary',
		name: 'High-Entropy Executable or DLL',
		description: 'Heuristic alert for packed or encrypted Windows executables (entropy ≥ 7.3).',
		severity: 'medium',
		enabled: true,
		extensions: ['exe', 'dll', 'sys', 'scr'],
		minEntropy: 7.3,
		minSize: 4096
	},
	{
		id: 'suspicious-demo-markers',
		name: 'Demo Triage Keywords (SafeHex Sample)',
		description: 'Matches sample SafeHex demo strings (URL, test IP, or traversal marker).',
		severity: 'info',
		enabled: true,
		condition: 'any',
		patterns: [
			{ id: 'url', type: 'ascii', value: 'https://example.com/safehex-demo', nocase: true },
			{ id: 'traversal', type: 'ascii', value: '../escape_test.txt' }
		]
	}
];

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is unknown[] {
	return Array.isArray(value);
}

export function foldAsciiLower(b: number): number {
	return b >= 0x41 && b <= 0x5a ? b + 0x20 : b;
}

export function compileYaraPattern(pattern: YaraPatternDef): CompiledYaraPattern | string {
	if (pattern.type === 'hex') {
		const parsed = parseHexSearchQuery(pattern.value);
		if (!parsed || parsed.length === 0) {
			return `invalid hex pattern "${pattern.value}"`;
		}
		if (parsed.length > MAX_YARA_PATTERN_BYTES) {
			return `hex pattern exceeds ${MAX_YARA_PATTERN_BYTES} bytes`;
		}
		return {
			patternId: pattern.id,
			type: 'hex',
			bytes: parsed,
			nocaseAscii: false
		};
	}

	if (pattern.type === 'ascii') {
		const encoded = new TextEncoder().encode(pattern.value);
		if (encoded.length === 0) return 'ASCII pattern is empty';
		if (encoded.length > MAX_YARA_PATTERN_BYTES) {
			return `ASCII pattern exceeds ${MAX_YARA_PATTERN_BYTES} bytes`;
		}
		const nocase = Boolean(pattern.nocase);
		const bytes = Array.from(encoded, (b) => (nocase ? foldAsciiLower(b) : b));
		return {
			patternId: pattern.id,
			type: 'ascii',
			bytes,
			nocaseAscii: nocase
		};
	}

	// utf16le (wide)
	const nocase = Boolean(pattern.nocase);
	const out: number[] = [];
	for (let i = 0; i < pattern.value.length; i++) {
		const code = pattern.value.charCodeAt(i);
		let lo = code & 0xff;
		const hi = (code >>> 8) & 0xff;
		if (nocase && hi === 0x00) {
			lo = foldAsciiLower(lo);
		}
		out.push(lo, hi);
	}
	if (out.length === 0) return 'UTF-16LE pattern is empty';
	if (out.length > MAX_YARA_PATTERN_BYTES) {
		return `UTF-16LE pattern exceeds ${MAX_YARA_PATTERN_BYTES} bytes`;
	}
	return {
		patternId: pattern.id,
		type: 'utf16le',
		bytes: out,
		nocaseAscii: nocase
	};
}

export function validateYaraRulesJson(
	rawJson: string
): { rules: YaraRuleDef[]; error: null } | { rules: null; error: string } {
	if (rawJson.length > MAX_YARA_JSON_BYTES) {
		return { rules: null, error: 'Rule JSON exceeds the 1 MiB safety limit.' };
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(rawJson);
	} catch (err) {
		return {
			rules: null,
			error: `Invalid JSON: ${err instanceof Error ? err.message : 'syntax error'}`
		};
	}

	const rawList: unknown[] | null = isUnknownArray(parsed)
		? parsed
		: isRecord(parsed) && isUnknownArray(parsed.rules)
			? parsed.rules
			: null;

	if (!rawList) {
		return {
			rules: null,
			error: 'Expected a JSON array of rules (or { "rules": [...] }).'
		};
	}
	if (rawList.length === 0) {
		return { rules: null, error: 'Rule list cannot be empty.' };
	}
	if (rawList.length > MAX_YARA_RULES) {
		return { rules: null, error: `Maximum ${MAX_YARA_RULES} rules per pack.` };
	}

	const rules: YaraRuleDef[] = [];
	const seenIds = new Set<string>();

	for (let i = 0; i < rawList.length; i++) {
		const item = rawList[i];
		const label = `Rule #${i + 1}`;
		if (!isRecord(item)) return { rules: null, error: `${label} must be an object.` };

		const id = typeof item.id === 'string' ? item.id.trim() : '';
		const name = typeof item.name === 'string' ? item.name.trim() : '';
		const severity = item.severity as RiskSeverity;

		if (!id) return { rules: null, error: `${label} is missing a non-empty "id".` };
		if (seenIds.has(id)) return { rules: null, error: `Duplicate rule id "${id}".` };
		seenIds.add(id);

		if (!name) return { rules: null, error: `Rule "${id}" is missing a non-empty "name".` };
		if (!VALID_SEVERITIES.has(severity)) {
			return {
				rules: null,
				error: `Rule "${id}" has invalid severity (use critical, high, medium, or info).`
			};
		}

		const patterns: YaraPatternDef[] = [];
		if (item.patterns !== undefined) {
			if (!isUnknownArray(item.patterns)) {
				return { rules: null, error: `Rule "${id}": "patterns" must be an array.` };
			}
			const seenPat = new Set<string>();
			for (let pIdx = 0; pIdx < item.patterns.length; pIdx++) {
				const rawPat = item.patterns[pIdx];
				if (!isRecord(rawPat)) {
					return { rules: null, error: `Rule "${id}" pattern #${pIdx + 1} must be an object.` };
				}
				const pid = typeof rawPat.id === 'string' ? rawPat.id.trim() : '';
				const ptype = rawPat.type as YaraPatternDef['type'];
				const pval = typeof rawPat.value === 'string' ? rawPat.value : '';
				if (!pid) {
					return { rules: null, error: `Rule "${id}" pattern #${pIdx + 1} needs an "id".` };
				}
				if (seenPat.has(pid)) {
					return { rules: null, error: `Rule "${id}" has duplicate pattern id "${pid}".` };
				}
				seenPat.add(pid);
				if (!VALID_PATTERN_TYPES.has(ptype)) {
					return {
						rules: null,
						error: `Rule "${id}" pattern "${pid}" has invalid type (use hex, ascii, or utf16le).`
					};
				}
				const patDef: YaraPatternDef = {
					id: pid,
					type: ptype,
					value: pval,
					nocase: typeof rawPat.nocase === 'boolean' ? rawPat.nocase : undefined
				};
				const compiled = compileYaraPattern(patDef);
				if (typeof compiled === 'string') {
					return { rules: null, error: `Rule "${id}" pattern "${pid}": ${compiled}` };
				}
				patterns.push(patDef);
			}
		}

		const minSize =
			typeof item.minSize === 'number' && Number.isFinite(item.minSize) && item.minSize >= 0
				? Math.floor(item.minSize)
				: undefined;
		const maxSize =
			typeof item.maxSize === 'number' && Number.isFinite(item.maxSize) && item.maxSize >= 0
				? Math.floor(item.maxSize)
				: undefined;
		const minEntropy =
			typeof item.minEntropy === 'number' &&
			Number.isFinite(item.minEntropy) &&
			item.minEntropy >= 0 &&
			item.minEntropy <= 8
				? item.minEntropy
				: undefined;
		const maxEntropy =
			typeof item.maxEntropy === 'number' &&
			Number.isFinite(item.maxEntropy) &&
			item.maxEntropy >= 0 &&
			item.maxEntropy <= 8
				? item.maxEntropy
				: undefined;

		let extensions: string[] | undefined;
		if (item.extensions !== undefined) {
			if (!Array.isArray(item.extensions) || !item.extensions.every((x) => typeof x === 'string')) {
				return { rules: null, error: `Rule "${id}": "extensions" must be a string array.` };
			}
			extensions = item.extensions
				.map((e) => e.trim().replace(/^\./, '').toLowerCase())
				.filter(Boolean);
		}

		const hasGuard =
			minSize !== undefined ||
			maxSize !== undefined ||
			minEntropy !== undefined ||
			maxEntropy !== undefined ||
			(extensions !== undefined && extensions.length > 0);

		if (patterns.length === 0 && !hasGuard) {
			return {
				rules: null,
				error: `Rule "${id}" must define at least one pattern or metadata guard (size/entropy/extensions).`
			};
		}

		let condition: YaraRuleDef['condition'] = 'all';
		if (item.condition !== undefined) {
			if (item.condition === 'all' || item.condition === 'any') {
				condition = item.condition;
			} else if (
				typeof item.condition === 'number' &&
				Number.isInteger(item.condition) &&
				item.condition >= 1
			) {
				condition = item.condition;
			} else {
				return {
					rules: null,
					error: `Rule "${id}": "condition" must be "all", "any", or a positive integer.`
				};
			}
		}

		rules.push({
			id,
			name,
			description: typeof item.description === 'string' ? item.description.trim() : undefined,
			severity,
			enabled: typeof item.enabled === 'boolean' ? item.enabled : true,
			condition,
			minSize,
			maxSize,
			minEntropy,
			maxEntropy,
			extensions,
			patterns: patterns.length > 0 ? patterns : undefined
		});
	}

	return { rules, error: null };
}

export function compileYaraRules(rules: YaraRuleDef[]): CompiledYaraRule[] {
	const compiled: CompiledYaraRule[] = [];
	for (const rule of rules) {
		if (rule.enabled === false) continue;
		const patterns: CompiledYaraPattern[] = [];
		for (const p of rule.patterns ?? []) {
			const res = compileYaraPattern(p);
			if (typeof res !== 'string') patterns.push(res);
		}
		compiled.push({ rule, patterns });
	}
	return compiled;
}

export function formatYaraRulesJson(rules: YaraRuleDef[]): string {
	return JSON.stringify({ rules }, null, 2);
}
