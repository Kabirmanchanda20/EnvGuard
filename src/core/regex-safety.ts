// Static ReDoS safety checker for user-supplied custom regex rules.
// Rejects malformed, overly long, or catastrophically backtracking patterns.

export interface CustomRegexRule {
  id: string;
  label: string;
  tokenPrefix: string;
  pattern: string;
}

export interface RegexValidationResult {
  safe: boolean;
  reason?: string;
}

const MAX_PATTERN_LENGTH = 140;
const MAX_PREFIX_LENGTH = 18;

// Detect common catastrophic backtracking shapes:
//  - Nested quantifiers like (a+)+, (.*)*, (a{2,})+
//  - Ambiguous overlapping alternations under a quantifier like (a|aa)+, (\w|\d)+
//  - Backreferences (\1) inside user patterns
const NESTED_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,?\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*?]|\{\d+,?\d*\})/;
const ALT_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})/;
const BACKREF_RE = /\\[1-9]/;
const UNBOUNDED_LOOKAROUND_RE = /\(\?[=!<]/;

export function validateCustomRegex(pattern: string, tokenPrefix: string): RegexValidationResult {
  if (!pattern || typeof pattern !== 'string') {
    return { safe: false, reason: 'Pattern cannot be empty.' };
  }
  if (pattern.length > MAX_PATTERN_LENGTH) {
    return { safe: false, reason: `Pattern exceeds max length (${MAX_PATTERN_LENGTH} chars).` };
  }
  if (!/^[A-Z][A-Z0-9_]{1,17}$/.test(tokenPrefix) || tokenPrefix.length > MAX_PREFIX_LENGTH) {
    return { safe: false, reason: 'Token prefix must be 2–18 uppercase chars (A–Z, 0–9, _).' };
  }
  if (BACKREF_RE.test(pattern)) {
    return { safe: false, reason: 'Backreferences are disallowed for safety.' };
  }
  if (NESTED_QUANTIFIER_RE.test(pattern)) {
    return { safe: false, reason: 'Unsafe nested quantifier detected (ReDoS risk).' };
  }
  if (ALT_QUANTIFIER_RE.test(pattern)) {
    return { safe: false, reason: 'Repeated alternation group disallowed (ReDoS risk).' };
  }
  if (UNBOUNDED_LOOKAROUND_RE.test(pattern)) {
    return { safe: false, reason: 'Lookaround assertions are disallowed in custom rules.' };
  }
  let compiled: RegExp;
  try {
    compiled = new RegExp(pattern, 'g');
  } catch (err) {
    return { safe: false, reason: `Invalid regex syntax: ${(err as Error).message}` };
  }

  // Reject patterns that match the empty string (prevents infinite loops / noise)
  if (compiled.test('')) {
    return { safe: false, reason: 'Pattern must not match an empty string.' };
  }

  // Micro-benchmark against an adversarial payload
  const probe = 'a'.repeat(40) + '!' + '9'.repeat(40);
  const start = performance.now();
  compiled.lastIndex = 0;
  compiled.exec(probe);
  const elapsed = performance.now() - start;
  if (elapsed > 25) {
    return { safe: false, reason: 'Pattern ran too slowly on safety probe.' };
  }

  return { safe: true };
}
