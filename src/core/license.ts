export type PlanTier = 'free' | 'pro' | 'team';

export interface LicenseState {
  tier: PlanTier;
  keyMask: string | null; // never store raw key after validation if not needed
  activatedAt: number | null;
  expiresAt: string | null;
  email: string | null;
}

export interface PlanLimits {
  maxCustomTerms: number;
  allowAutoShield: boolean;
  allowCustomRegex: boolean;
  allowProjectVaults: boolean;
  allowEncryptedExport: boolean;
  allowPolicyLock: boolean;
}

export const PLAN_LIMITS: Record<PlanTier, PlanLimits> = {
  free: {
    maxCustomTerms: 5,
    allowAutoShield: true, // keep core viral paste-shield usable in Free to drive love & reviews!
    allowCustomRegex: false,
    allowProjectVaults: false,
    allowEncryptedExport: false,
    allowPolicyLock: false,
  },
  pro: {
    maxCustomTerms: 200,
    allowAutoShield: true,
    allowCustomRegex: true,
    allowProjectVaults: true,
    allowEncryptedExport: true,
    allowPolicyLock: false,
  },
  team: {
    maxCustomTerms: 1000,
    allowAutoShield: true,
    allowCustomRegex: true,
    allowProjectVaults: true,
    allowEncryptedExport: true,
    allowPolicyLock: true,
  },
};

export const CHECKOUT_URLS = {
  proMonthly: 'https://checkout.dodopayments.com/buy/envguard-pro-monthly',
  proYearly: 'https://checkout.dodopayments.com/buy/envguard-pro-yearly',
  teamYearly: 'https://checkout.dodopayments.com/buy/envguard-team-yearly',
} as const;

// Replace with your deployed HTTPS license API URL before publishing to Chrome Web Store
export const DEFAULT_LICENSE_ENDPOINT = '';

export function createFreeLicense(): LicenseState {
  return {
    tier: 'free',
    keyMask: null,
    activatedAt: null,
    expiresAt: null,
    email: null,
  };
}

export function maskLicenseKey(key: string): string {
  const clean = key.trim();
  if (clean.length <= 8) return '••••';
  return `${clean.slice(0, 4)}••••${clean.slice(-4)}`;
}

// Strict format validation before hitting license verification server
export function isValidLicenseKeyFormat(raw: string): boolean {
  const key = raw.trim();
  // Format: EG-PRO-XXXX-XXXX-XXXX or EG-TEAM-XXXX-XXXX-XXXX (or Dodo license key format)
  return /^EG-(?:PRO|TEAM)-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/i.test(key) || /^[a-f0-9-]{20,64}$/i.test(key);
}

export interface ActivationResult {
  ok: boolean;
  license?: LicenseState;
  error?: string;
}

/**
 * Validates a license key against your configured license server endpoint.
 * Zero network traffic ever happens unless the user explicitly clicks "Activate".
 */
export async function activateLicenseKey(
  rawKey: string,
  verifyEndpoint?: string
): Promise<ActivationResult> {
  const key = rawKey.trim();
  if (!isValidLicenseKeyFormat(key)) {
    return { ok: false, error: 'Invalid license key format (expected EG-PRO-XXXX-XXXX-XXXX or Dodo key).' };
  }

  if (!verifyEndpoint) {
    // Local offline demo/dev mode clearly requires server deployment for live billing
    return {
      ok: false,
      error: 'License server URL is not configured yet. Deploy server/server.mjs and set verifyEndpoint to enable live activation.',
    };
  }

  try {
    const url = new URL('/api/license/verify', verifyEndpoint);
    if (url.protocol !== 'https:' && url.hostname !== 'localhost' && url.hostname !== '127.0.0.1') {
      return { ok: false, error: 'License endpoint must use HTTPS.' };
    }
    const res = await fetch(url.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: key }),
    });
    if (!res.ok) {
      return { ok: false, error: `License rejected (HTTP ${res.status}).` };
    }
    const data = (await res.json()) as {
      active?: boolean;
      tier?: PlanTier;
      expiresAt?: string | null;
      email?: string | null;
    };
    if (!data.active || (data.tier !== 'pro' && data.tier !== 'team')) {
      return { ok: false, error: 'License is inactive or expired.' };
    }
    return {
      ok: true,
      license: {
        tier: data.tier,
        keyMask: maskLicenseKey(key),
        activatedAt: Date.now(),
        expiresAt: data.expiresAt || null,
        email: data.email || null,
      },
    };
  } catch {
    return { ok: false, error: 'Could not reach license server.' };
  }
}
