import { createFreeLicense, type LicenseState } from './license.ts';
import { createDefaultConfig, type RedactionConfig, type VaultEntry } from './redactor.ts';

export interface GuardStats {
  totalMasked: number;
  totalRestored: number;
}

const KEYS = {
  vault: 'envguard_vault',
  vaults: 'envguard_vaults',
  activeVault: 'envguard_active_vault',
  config: 'envguard_config',
  stats: 'envguard_stats',
  license: 'envguard_license',
  licenseEndpoint: 'envguard_license_endpoint',
} as const;

/**
 * Pure helper: drops expired entries from a vault map based on TTL hours.
 * Returning `changed: true` signals storage should persist the pruned map.
 */
export function pruneExpiredEntries(
  vault: Record<string, VaultEntry>,
  ttlHours: number,
  now = Date.now()
): { pruned: Record<string, VaultEntry>; removedCount: number } {
  if (!ttlHours || ttlHours <= 0) {
    return { pruned: { ...vault }, removedCount: 0 };
  }
  const cutoff = now - ttlHours * 60 * 60 * 1000;
  const pruned: Record<string, VaultEntry> = {};
  let removedCount = 0;
  for (const [tok, entry] of Object.entries(vault)) {
    if (entry && typeof entry.createdAt === 'number' && entry.createdAt < cutoff) {
      removedCount += 1;
    } else {
      pruned[tok] = entry;
    }
  }
  return { pruned, removedCount };
}

export const DEFAULT_VAULT_NAME = 'default';

export function sanitizeVaultName(name: string): string {
  const clean = name.trim().toLowerCase().replace(/[^a-z0-9-_ ]/g, '').replace(/\s+/g, '-').slice(0, 28);
  return clean || DEFAULT_VAULT_NAME;
}

export async function loadActiveVaultName(): Promise<string> {
  const res = await chrome.storage.local.get(KEYS.activeVault);
  return typeof res[KEYS.activeVault] === 'string' ? sanitizeVaultName(res[KEYS.activeVault] as string) : DEFAULT_VAULT_NAME;
}

export async function setActiveVaultName(name: string): Promise<string> {
  const clean = sanitizeVaultName(name);
  const all = await loadAllVaults();
  if (!all[clean]) all[clean] = {};
  await chrome.storage.local.set({
    [KEYS.activeVault]: clean,
    [KEYS.vaults]: all,
    [KEYS.vault]: all[clean], // keep mirror key updated for service-worker badge count
  });
  return clean;
}

export async function loadAllVaults(): Promise<Record<string, Record<string, VaultEntry>>> {
  const res = await chrome.storage.local.get([KEYS.vaults, KEYS.vault]);
  const vaults = (res[KEYS.vaults] as Record<string, Record<string, VaultEntry>>) || {};
  if (!vaults[DEFAULT_VAULT_NAME]) {
    vaults[DEFAULT_VAULT_NAME] = (res[KEYS.vault] as Record<string, VaultEntry>) || {};
  }
  return vaults;
}

export async function loadVault(): Promise<Record<string, VaultEntry>> {
  const [name, all] = await Promise.all([loadActiveVaultName(), loadAllVaults()]);
  return all[name] || {};
}

export async function saveVault(vault: Record<string, VaultEntry>): Promise<void> {
  const [name, all] = await Promise.all([loadActiveVaultName(), loadAllVaults()]);
  all[name] = vault;
  await chrome.storage.local.set({
    [KEYS.vaults]: all,
    [KEYS.vault]: vault,
  });
}

export async function clearVault(): Promise<void> {
  await saveVault({});
}

export async function loadConfig(): Promise<RedactionConfig> {
  const res = await chrome.storage.local.get(KEYS.config);
  const defaults = createDefaultConfig();
  const saved = res[KEYS.config] as Partial<RedactionConfig> | undefined;
  if (!saved) return defaults;
  return {
    enabledCategories: { ...defaults.enabledCategories, ...(saved.enabledCategories || {}) },
    customTerms: Array.isArray(saved.customTerms) ? saved.customTerms : [],
    customRegexRules: Array.isArray(saved.customRegexRules) ? saved.customRegexRules : [],
    autoShieldPaste: Boolean(saved.autoShieldPaste) || Boolean(saved.policyLocked),
    policyLocked: Boolean(saved.policyLocked),
    vaultTtlHours: typeof saved.vaultTtlHours === 'number' && saved.vaultTtlHours >= 0 ? saved.vaultTtlHours : 24,
  };
}

export async function saveConfig(config: RedactionConfig): Promise<void> {
  await chrome.storage.local.set({ [KEYS.config]: config });
}

export async function loadStats(): Promise<GuardStats> {
  const res = await chrome.storage.local.get(KEYS.stats);
  const saved = res[KEYS.stats] as Partial<GuardStats> | undefined;
  return {
    totalMasked: saved?.totalMasked || 0,
    totalRestored: saved?.totalRestored || 0,
  };
}

export async function bumpStats(deltaMasked: number, deltaRestored: number): Promise<GuardStats> {
  const current = await loadStats();
  const next: GuardStats = {
    totalMasked: current.totalMasked + Math.max(0, deltaMasked),
    totalRestored: current.totalRestored + Math.max(0, deltaRestored),
  };
  await chrome.storage.local.set({ [KEYS.stats]: next });
  return next;
}

export async function loadLicense(): Promise<LicenseState> {
  const res = await chrome.storage.local.get(KEYS.license);
  const saved = res[KEYS.license] as Partial<LicenseState> | undefined;
  if (!saved || (saved.tier !== 'free' && saved.tier !== 'pro' && saved.tier !== 'team')) {
    return createFreeLicense();
  }
  return {
    tier: saved.tier,
    keyMask: typeof saved.keyMask === 'string' ? saved.keyMask : null,
    activatedAt: typeof saved.activatedAt === 'number' ? saved.activatedAt : null,
    expiresAt: typeof saved.expiresAt === 'string' ? saved.expiresAt : null,
    email: typeof saved.email === 'string' ? saved.email : null,
  };
}

export async function saveLicense(license: LicenseState): Promise<void> {
  await chrome.storage.local.set({ [KEYS.license]: license });
}

export async function clearLicense(): Promise<void> {
  await chrome.storage.local.set({ [KEYS.license]: createFreeLicense() });
}

export async function loadLicenseEndpoint(): Promise<string> {
  const res = await chrome.storage.local.get(KEYS.licenseEndpoint);
  return typeof res[KEYS.licenseEndpoint] === 'string' ? (res[KEYS.licenseEndpoint] as string) : '';
}

export async function saveLicenseEndpoint(endpoint: string): Promise<void> {
  await chrome.storage.local.set({ [KEYS.licenseEndpoint]: endpoint.trim() });
}

export async function enforceVaultTtl(): Promise<number> {
  const [config, allVaults, activeName] = await Promise.all([
    loadConfig(),
    loadAllVaults(),
    loadActiveVaultName(),
  ]);
  const ttl = config.vaultTtlHours ?? 24;
  if (ttl <= 0) return 0;

  let totalRemoved = 0;
  const nextAll: Record<string, Record<string, VaultEntry>> = {};
  for (const [name, v] of Object.entries(allVaults)) {
    const { pruned, removedCount } = pruneExpiredEntries(v, ttl);
    nextAll[name] = pruned;
    totalRemoved += removedCount;
  }
  if (totalRemoved > 0) {
    await chrome.storage.local.set({
      [KEYS.vaults]: nextAll,
      [KEYS.vault]: nextAll[activeName] || {},
    });
  }
  return totalRemoved;
}
