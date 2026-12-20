import { BUILTIN_RULES, CATEGORY_META, type CategoryId } from './patterns.ts';
import { validateCustomRegex, type CustomRegexRule } from './regex-safety.ts';

export interface VaultEntry {
  token: string;
  original: string;
  label: string;
  category: CategoryId;
  count: number;
  createdAt: number;
}

export interface RedactionConfig {
  enabledCategories: Record<CategoryId, boolean>;
  customTerms: string[];
  customRegexRules?: CustomRegexRule[];
  autoShieldPaste: boolean;
  policyLocked?: boolean;
  vaultTtlHours?: number; // 0 = manual clear only, 24 = auto-wipe after 24h, 168 = 7d
}

export interface RedactResult {
  redacted: string;
  replacedCount: number;
  uniqueCount: number;
  vault: Record<string, VaultEntry>; // keyed by token
  detections: Array<{ token: string; label: string; category: CategoryId; count: number }>;
}

export interface RestoreResult {
  restored: string;
  restoredCount: number;
  matchedTokens: string[];
}

export function createDefaultConfig(): RedactionConfig {
  const enabledCategories = {} as Record<CategoryId, boolean>;
  for (const [k, meta] of Object.entries(CATEGORY_META)) {
    enabledCategories[k as CategoryId] = meta.defaultEnabled;
  }
  return {
    enabledCategories,
    customTerms: [],
    customRegexRules: [],
    autoShieldPaste: false,
    policyLocked: false,
    vaultTtlHours: 24,
  };
}

interface CandidateMatch {
  start: number;
  end: number;
  value: string;
  tokenPrefix: string;
  label: string;
  category: CategoryId;
  priority: number;
}

const escapeRegex = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function getOrCreateToken(
  vault: Record<string, VaultEntry>,
  reverseMap: Map<string, string>,
  prefix: string,
  value: string,
  label: string,
  category: CategoryId,
  rawInput: string
): string {
  const existing = reverseMap.get(value);
  if (existing) {
    vault[existing].count += 1;
    return existing;
  }
  let idx = 1;
  // Never mint a placeholder token that already literally exists in the raw input (prevents restore collision!)
  while (vault[`[${prefix}_${idx}]`] || rawInput.includes(`[${prefix}_${idx}]`)) idx += 1;
  const token = `[${prefix}_${idx}]`;
  vault[token] = {
    token,
    original: value,
    label,
    category,
    count: 1,
    createdAt: Date.now(),
  };
  reverseMap.set(value, token);
  return token;
}

export function redactText(
  input: string,
  config: RedactionConfig = createDefaultConfig(),
  existingVault: Record<string, VaultEntry> = {}
): RedactResult {
  if (!input) {
    return {
      redacted: '',
      replacedCount: 0,
      uniqueCount: 0,
      vault: { ...existingVault },
      detections: [],
    };
  }

  const candidates: CandidateMatch[] = [];

  // 1. Custom dictionary terms (highest priority, longest first)
  if (config.enabledCategories.custom && config.customTerms.length > 0) {
    const terms = [...new Set(config.customTerms.map((t) => t.trim()).filter((t) => t.length >= 2))].sort(
      (a, b) => b.length - a.length
    );
    for (const term of terms) {
      const re = new RegExp(`(?<![A-Za-z0-9])${escapeRegex(term)}(?![A-Za-z0-9])`, 'gi');
      let m: RegExpExecArray | null;
      while ((m = re.exec(input)) !== null) {
        candidates.push({
          start: m.index,
          end: m.index + m[0].length,
          value: m[0],
          tokenPrefix: 'CUSTOM',
          label: 'Custom Term',
          category: 'custom',
          priority: 110,
        });
        if (re.lastIndex === m.index) re.lastIndex += 1;
      }
    }
  }

  // 1b. Custom user regex rules (defense-in-depth ReDoS check even on imported packs)
  if (config.enabledCategories.custom && Array.isArray(config.customRegexRules)) {
    for (const rule of config.customRegexRules) {
      const check = validateCustomRegex(rule.pattern, rule.tokenPrefix);
      if (!check.safe) continue;
      const re = new RegExp(rule.pattern, 'g');
      let m: RegExpExecArray | null;
      while ((m = re.exec(input)) !== null) {
        const value = m[0];
        if (!value || /^\[[A-Z0-9_]+_\d+\]$/.test(value)) {
          if (re.lastIndex === m.index) re.lastIndex += 1;
          continue;
        }
        candidates.push({
          start: m.index,
          end: m.index + value.length,
          value,
          tokenPrefix: rule.tokenPrefix,
          label: rule.label || 'Custom Regex',
          category: 'custom',
          priority: 105,
        });
        if (re.lastIndex === m.index) re.lastIndex += 1;
      }
    }
  }

  // 2. Built-in high-precision detectors
  for (const rule of BUILTIN_RULES) {
    if (!config.enabledCategories[rule.category]) continue;
    const re = new RegExp(rule.regex.source, rule.regex.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(input)) !== null) {
      const fullMatch = m[0];
      let value = fullMatch;
      let start = m.index;
      if (rule.captureGroup && m[rule.captureGroup] !== undefined) {
        value = m[rule.captureGroup];
        const offset = fullMatch.indexOf(value);
        if (offset < 0) continue;
        start = m.index + offset;
      }
      if (rule.filter && !rule.filter(value)) continue;
      // Skip already-redacted placeholder tokens
      if (/^\[[A-Z0-9_]+_\d+\]$/.test(value)) continue;

      candidates.push({
        start,
        end: start + value.length,
        value,
        tokenPrefix: rule.tokenPrefix,
        label: rule.label,
        category: rule.category,
        priority: rule.priority,
      });
      if (re.lastIndex === m.index) re.lastIndex += 1;
    }
  }

  // 3. Resolve overlapping spans (priority desc, length desc, start asc)
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: CandidateMatch[] = [];
  for (const c of candidates) {
    const overlaps = accepted.some((a) => c.start < a.end && c.end > a.start);
    if (!overlaps) accepted.push(c);
  }
  accepted.sort((a, b) => a.start - b.start);

  // 4. Clone vault and build reverse map (preserve prior session tokens)
  const vault: Record<string, VaultEntry> = {};
  const reverseMap = new Map<string, string>();
  for (const [tok, entry] of Object.entries(existingVault)) {
    vault[tok] = { ...entry };
    reverseMap.set(entry.original, tok);
  }

  const runCounts = new Map<string, { token: string; label: string; category: CategoryId; count: number }>();

  let result = '';
  let cursor = 0;
  for (const match of accepted) {
    const token = getOrCreateToken(vault, reverseMap, match.tokenPrefix, match.value, match.label, match.category, input);
    result += input.slice(cursor, match.start) + token;
    cursor = match.end;

    const prev = runCounts.get(token);
    if (prev) {
      prev.count += 1;
    } else {
      runCounts.set(token, { token, label: match.label, category: match.category, count: 1 });
    }
  }
  result += input.slice(cursor);

  return {
    redacted: result,
    replacedCount: accepted.length,
    uniqueCount: runCounts.size,
    vault,
    detections: [...runCounts.values()],
  };
}

export function restoreText(input: string, vault: Record<string, VaultEntry>): RestoreResult {
  if (!input || Object.keys(vault).length === 0) {
    return { restored: input || '', restoredCount: 0, matchedTokens: [] };
  }

  // Sort longest token first to avoid [KEY_1] matching inside [KEY_10]
  const tokens = Object.keys(vault).sort((a, b) => b.length - a.length);
  let output = input;
  let restoredCount = 0;
  const matchedTokens: string[] = [];

  for (const token of tokens) {
    const entry = vault[token];
    if (!entry || !output.includes(token)) continue;
    const re = new RegExp(escapeRegex(token), 'g');
    const hits = output.match(re);
    if (hits && hits.length > 0) {
      // Callback avoids special $-replacement patterns inside real secrets/passwords!
      output = output.replace(re, () => entry.original);
      restoredCount += hits.length;
      matchedTokens.push(token);
    }
  }

  return { restored: output, restoredCount, matchedTokens };
}

export function countVaultTokensInText(text: string, vault: Record<string, VaultEntry>): number {
  if (!text) return 0;
  let count = 0;
  for (const token of Object.keys(vault)) {
    if (text.includes(token)) count += 1;
  }
  return count;
}
