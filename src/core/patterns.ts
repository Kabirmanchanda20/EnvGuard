export type CategoryId =
  | 'api_keys'
  | 'tokens'
  | 'db_urls'
  | 'env_assignments'
  | 'pii_email'
  | 'pii_phone'
  | 'ipv4'
  | 'custom';

export interface RuleDefinition {
  id: string;
  label: string;
  tokenPrefix: string;
  category: CategoryId;
  priority: number; // higher wins on overlap
  regex: RegExp;
  captureGroup?: number; // mask only this capture group if present
  filter?: (value: string) => boolean;
}

export const CATEGORY_META: Record<CategoryId, { label: string; description: string; defaultEnabled: boolean }> = {
  api_keys: { label: 'API & Cloud Keys', description: 'OpenAI, Anthropic, Gemini, AWS, GitHub, Stripe, Slack, Private Keys', defaultEnabled: true },
  tokens: { label: 'JWT & Bearer Tokens', description: 'Signed JWTs and Authorization Bearer headers', defaultEnabled: true },
  db_urls: { label: 'Database & Service URLs', description: 'Postgres, MySQL, MongoDB, Redis connection strings', defaultEnabled: true },
  env_assignments: { label: '.env Secret Values', description: 'PASSWORD=..., API_KEY=..., SECRET=..., TOKEN=... (keeps key name)', defaultEnabled: true },
  pii_email: { label: 'Email Addresses', description: 'Client, user, and internal email addresses', defaultEnabled: true },
  pii_phone: { label: 'Phone Numbers', description: 'International & Indian mobile numbers', defaultEnabled: true },
  ipv4: { label: 'Public IPv4 Addresses', description: 'Skips 127.0.0.1 and 0.0.0.0', defaultEnabled: false },
  custom: { label: 'Custom Terms & Clients', description: 'Your own client names, internal domains, or project codenames', defaultEnabled: true },
};

const isPublicIpv4 = (ip: string): boolean => {
  if (ip === '127.0.0.1' || ip === '0.0.0.0') return false;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  return true;
};

const isLikelyPhone = (raw: string): boolean => {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 10 || digits.length > 13) return false;
  // Avoid flagging unix timestamps or repetitive numbers like 0000000000
  if (/^(\d)\1+$/.test(digits)) return false;
  return true;
};

export const BUILTIN_RULES: RuleDefinition[] = [
  {
    id: 'private_key',
    label: 'Private Key Block',
    tokenPrefix: 'PRIVATE_KEY',
    category: 'api_keys',
    priority: 100,
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    id: 'db_url',
    label: 'Database URL',
    tokenPrefix: 'DB_URL',
    category: 'db_urls',
    priority: 95,
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s"'`<>)\]]+/gi,
  },
  {
    id: 'anthropic_key',
    label: 'Anthropic Key',
    tokenPrefix: 'ANTHROPIC_KEY',
    category: 'api_keys',
    priority: 92,
    regex: /\bsk-ant-[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    id: 'openai_key',
    label: 'OpenAI Key',
    tokenPrefix: 'OPENAI_KEY',
    category: 'api_keys',
    priority: 90,
    regex: /\bsk-(?:proj-|svcacct-)?[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    id: 'google_api_key',
    label: 'Google / Gemini Key',
    tokenPrefix: 'GOOGLE_KEY',
    category: 'api_keys',
    priority: 90,
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: 'aws_access_key',
    label: 'AWS Access Key',
    tokenPrefix: 'AWS_KEY',
    category: 'api_keys',
    priority: 90,
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'github_token',
    label: 'GitHub Token',
    tokenPrefix: 'GITHUB_TOKEN',
    category: 'api_keys',
    priority: 90,
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
  },
  {
    id: 'stripe_key',
    label: 'Stripe Key',
    tokenPrefix: 'STRIPE_KEY',
    category: 'api_keys',
    priority: 90,
    regex: /\b(?:sk_live|rk_live|sk_test|whsec)_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    id: 'slack_token',
    label: 'Slack Token',
    tokenPrefix: 'SLACK_TOKEN',
    category: 'api_keys',
    priority: 90,
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
  },
  {
    id: 'jwt',
    label: 'JWT Token',
    tokenPrefix: 'JWT_TOKEN',
    category: 'tokens',
    priority: 85,
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    id: 'bearer_token',
    label: 'Bearer Token',
    tokenPrefix: 'BEARER_TOKEN',
    category: 'tokens',
    priority: 80,
    regex: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})/gi,
    captureGroup: 1,
  },
  {
    id: 'env_assignment',
    label: 'Env Secret Value',
    tokenPrefix: 'SECRET_VAL',
    category: 'env_assignments',
    priority: 65,
    regex: /^[\t ]*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|TOKEN|AUTH|CREDENTIAL)[A-Z0-9_]*[\t ]*=[\t ]*["']?([^\s"'#\r\n]{6,})["']?/gm,
    captureGroup: 1,
    filter: (val) => !/^\[[A-Z0-9_]+_\d+\]$/.test(val) && !/^(?:true|false|null|none|your_|example|changeme|<.*>)$/i.test(val),
  },
  {
    id: 'email',
    label: 'Email Address',
    tokenPrefix: 'EMAIL',
    category: 'pii_email',
    priority: 55,
    regex: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,
  },
  {
    id: 'phone',
    label: 'Phone Number',
    tokenPrefix: 'PHONE',
    category: 'pii_phone',
    priority: 50,
    regex: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3,5}[\s.-]\d{3,5}(?:[\s.-]\d{2,4})?(?!\w)|(?<!\d)\+(?:91|1|44|61|65|971)[\s.-]?\d{10}(?!\d)/g,
    filter: isLikelyPhone,
  },
  {
    id: 'ipv4',
    label: 'IPv4 Address',
    tokenPrefix: 'IPV4',
    category: 'ipv4',
    priority: 40,
    regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    filter: isPublicIpv4,
  },
];
