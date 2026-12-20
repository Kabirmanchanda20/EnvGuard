import { decryptPayload, encryptPayload } from '../core/crypto.ts';
import {
  CHECKOUT_URLS,
  DEFAULT_LICENSE_ENDPOINT,
  PLAN_LIMITS,
  activateLicenseKey,
  type LicenseState,
} from '../core/license.ts';
import { CATEGORY_META, type CategoryId } from '../core/patterns.ts';
import { validateCustomRegex } from '../core/regex-safety.ts';
import { redactText, restoreText, type RedactionConfig, type VaultEntry } from '../core/redactor.ts';
import {
  bumpStats,
  clearLicense,
  clearVault,
  enforceVaultTtl,
  loadActiveVaultName,
  loadAllVaults,
  loadConfig,
  loadLicense,
  loadLicenseEndpoint,
  loadStats,
  loadVault,
  saveConfig,
  saveLicense,
  saveLicenseEndpoint,
  saveVault,
  setActiveVaultName,
} from '../core/storage.ts';

const DEMO_SNIPPET = `# Help me debug this connection error for Acme Corp
DATABASE_URL=postgresql://admin:S3cr3tP@ssw0rd@db.acme.internal:5432/prod
OPENAI_API_KEY=sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345
STRIPE_WEBHOOK_SECRET=whsec_9a8b7c6d5e4f3a2b1c0d9e8f
Contact: cto@acme-corp.io | +91 9876543210`;

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;

const planBadgeEl = $('plan-badge');
const inputEl = $<HTMLTextAreaElement>('input-text');
const outputEl = $<HTMLTextAreaElement>('output-text');
const shieldFileInputEl = $<HTMLInputElement>('shield-file-input');
let lastUploadedFileName = 'envguard-output.txt';
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // 2 MB safety guard
const liveChipsEl = $('live-chips');
const toastEl = $('toast');
const vaultCountEl = $('vault-count');
const vaultListEl = $('vault-list');
const vaultSelectEl = $<HTMLSelectElement>('vault-select');
const newVaultInputEl = $<HTMLInputElement>('new-vault-name');
const vaultStatusEl = $('vault-status');
const rulesListEl = $('rules-list');
const termLimitLabelEl = $('term-limit-label');
const customInputEl = $<HTMLInputElement>('custom-term-input');
const customChipsEl = $('custom-terms-chips');
const regexPrefixEl = $<HTMLInputElement>('regex-prefix');
const regexPatternEl = $<HTMLInputElement>('regex-pattern');
const regexStatusEl = $('regex-status');
const regexChipsEl = $('regex-chips');
const autoShieldEl = $<HTMLInputElement>('toggle-autoshield');
const policyLockEl = $<HTMLInputElement>('toggle-policylock');
const vaultTtlEl = $<HTMLSelectElement>('vault-ttl');
const headerStatEl = $('header-stat');
const footerStatsEl = $('footer-stats');
const licenseEndpointEl = $<HTMLInputElement>('license-endpoint');
const licenseKeyEl = $<HTMLInputElement>('license-key');
const deactivateBtnEl = $<HTMLButtonElement>('btn-deactivate');
const licenseStatusEl = $('license-status');
const backupPassEl = $<HTMLInputElement>('backup-pass');
const backupStatusEl = $('backup-status');
const importFileEl = $<HTMLInputElement>('import-file');

let currentVault: Record<string, VaultEntry> = {};
let allVaults: Record<string, Record<string, VaultEntry>> = {};
let activeVaultName = 'default';
let currentConfig: RedactionConfig;
let currentLicense: LicenseState;
const revealedTokens = new Set<string>();

function setStatus(el: HTMLElement, msg: string, isErr = false): void {
  el.textContent = msg;
  el.classList.toggle('err', isErr);
}

function setToast(msg: string, isError = false): void {
  toastEl.textContent = msg;
  toastEl.style.color = isError ? '#fca5a5' : '#6ee7b7';
}

function maskPreview(val: string): string {
  if (val.length <= 6) return '••••••';
  return `${val.slice(0, 3)}••••${val.slice(-3)}`;
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function renderPlanBadge(): void {
  planBadgeEl.textContent = currentLicense.tier.toUpperCase();
  planBadgeEl.classList.toggle('pro', currentLicense.tier !== 'free');
  deactivateBtnEl.hidden = currentLicense.tier === 'free';
  newVaultInputEl.placeholder = PLAN_LIMITS[currentLicense.tier].allowProjectVaults ? 'new-client' : 'new-client (Pro)';
}

async function refreshStats(): Promise<void> {
  const stats = await loadStats();
  headerStatEl.textContent = `${stats.totalMasked} masked`;
  footerStatsEl.textContent = `${stats.totalMasked} masked · ${stats.totalRestored} restored`;
}

function renderLiveChips(): void {
  const text = inputEl.value;
  liveChipsEl.replaceChildren();
  if (!text.trim()) return;

  const preview = redactText(text, currentConfig, currentVault);
  if (preview.detections.length === 0) {
    const chip = document.createElement('span');
    chip.className = 'chip safe';
    chip.textContent = 'No secrets detected';
    liveChipsEl.appendChild(chip);
    return;
  }
  for (const d of preview.detections) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = `${d.token} ×${d.count}`;
    liveChipsEl.appendChild(chip);
  }
}

function renderVaultSwitcher(): void {
  vaultSelectEl.replaceChildren();
  for (const name of Object.keys(allVaults).sort()) {
    const opt = document.createElement('option');
    opt.value = name;
    opt.textContent = `Vault: ${name}`;
    opt.selected = name === activeVaultName;
    vaultSelectEl.appendChild(opt);
  }
}

function renderVault(): void {
  renderVaultSwitcher();
  const entries = Object.values(currentVault).sort((a, b) => b.createdAt - a.createdAt);
  vaultCountEl.textContent = String(entries.length);
  vaultListEl.replaceChildren();

  if (entries.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = `Vault "${activeVaultName}" is empty. Redact a snippet in Shield to populate it.`;
    vaultListEl.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const card = document.createElement('div');
    card.className = 'vault-item';

    const top = document.createElement('div');
    top.className = 'vault-item-top';

    const tok = document.createElement('span');
    tok.className = 'tok';
    tok.textContent = `${entry.token} · ${entry.label}`;

    const btns = document.createElement('div');
    btns.className = 'vault-btns';

    const revealBtn = document.createElement('button');
    revealBtn.className = 'link-btn';
    revealBtn.type = 'button';
    const isShown = revealedTokens.has(entry.token);
    revealBtn.textContent = isShown ? 'Hide' : 'Reveal';
    revealBtn.addEventListener('click', () => {
      if (revealedTokens.has(entry.token)) revealedTokens.delete(entry.token);
      else revealedTokens.add(entry.token);
      renderVault();
    });

    const copyBtn = document.createElement('button');
    copyBtn.className = 'link-btn';
    copyBtn.type = 'button';
    copyBtn.textContent = 'Copy';
    copyBtn.addEventListener('click', async () => {
      await copyText(entry.original);
      copyBtn.textContent = 'Copied';
      window.setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1200);
    });

    btns.append(revealBtn, copyBtn);
    top.append(tok, btns);

    const val = document.createElement('div');
    val.className = 'vault-val';
    val.textContent = isShown ? entry.original : maskPreview(entry.original);

    card.append(top, val);
    vaultListEl.appendChild(card);
  }
}

function renderCustomChips(): void {
  const limit = PLAN_LIMITS[currentLicense.tier].maxCustomTerms;
  termLimitLabelEl.textContent = `${currentConfig.customTerms.length}/${limit}`;
  customChipsEl.replaceChildren();
  for (const term of currentConfig.customTerms) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.append(document.createTextNode(term));
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.textContent = '×';
    rm.addEventListener('click', async () => {
      currentConfig.customTerms = currentConfig.customTerms.filter((t) => t !== term);
      await saveConfig(currentConfig);
      renderCustomChips();
      renderLiveChips();
    });
    chip.append(rm);
    customChipsEl.appendChild(chip);
  }
}

function renderRegexChips(): void {
  regexChipsEl.replaceChildren();
  const rules = currentConfig.customRegexRules || [];
  for (const r of rules) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.append(document.createTextNode(`${r.tokenPrefix}: ${r.pattern}`));
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.textContent = '×';
    rm.addEventListener('click', async () => {
      currentConfig.customRegexRules = (currentConfig.customRegexRules || []).filter((x) => x.id !== r.id);
      await saveConfig(currentConfig);
      renderRegexChips();
      renderLiveChips();
    });
    chip.append(rm);
    regexChipsEl.appendChild(chip);
  }
}

function renderRules(): void {
  const locked = Boolean(currentConfig.policyLocked);
  autoShieldEl.checked = locked || currentConfig.autoShieldPaste;
  autoShieldEl.disabled = locked;
  policyLockEl.checked = locked;
  vaultTtlEl.value = String(currentConfig.vaultTtlHours ?? 24);
  rulesListEl.replaceChildren();
  for (const [id, meta] of Object.entries(CATEGORY_META) as Array<[CategoryId, (typeof CATEGORY_META)[CategoryId]]>) {
    const row = document.createElement('label');
    row.className = 'rule-row';
    const info = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'rule-name';
    name.textContent = meta.label;
    const desc = document.createElement('div');
    desc.className = 'rule-desc';
    desc.textContent = meta.description;
    info.append(name, desc);
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = Boolean(currentConfig.enabledCategories[id]);
    cb.addEventListener('change', async () => {
      currentConfig.enabledCategories[id] = cb.checked;
      await saveConfig(currentConfig);
      renderLiveChips();
    });
    row.append(info, cb);
    rulesListEl.appendChild(row);
  }
  renderCustomChips();
  renderRegexChips();
}

// Tabs
for (const btn of document.querySelectorAll<HTMLButtonElement>('.tab')) {
  btn.addEventListener('click', () => {
    const target = btn.dataset.tab;
    for (const b of document.querySelectorAll<HTMLButtonElement>('.tab')) {
      const active = b === btn;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', String(active));
    }
    for (const p of document.querySelectorAll<HTMLElement>('.panel')) {
      p.classList.toggle('active', p.id === `tab-${target}`);
    }
  });
}

// Shield handlers
inputEl.addEventListener('input', renderLiveChips);

$('btn-upload-file').addEventListener('click', () => {
  shieldFileInputEl.click();
});

shieldFileInputEl.addEventListener('change', async () => {
  const file = shieldFileInputEl.files?.[0];
  if (!file) return;
  try {
    if (file.size > MAX_UPLOAD_BYTES) {
      setToast('File too large (max 2 MB for local popup processing).', true);
      return;
    }
    const text = await file.text();
    inputEl.value = text;
    lastUploadedFileName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_') || 'envguard-output.txt';
    renderLiveChips();
    setToast(`Loaded "${lastUploadedFileName}" (${text.length} chars) locally.`);
  } catch {
    setToast('Could not read file.', true);
  } finally {
    shieldFileInputEl.value = '';
  }
});

$('btn-download-out').addEventListener('click', () => {
  if (!outputEl.value) {
    setToast('Nothing to download yet — click Redact or Restore first.', true);
    return;
  }
  const blob = new Blob([outputEl.value], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `safe-${lastUploadedFileName}`;
  a.click();
  URL.revokeObjectURL(url);
  setToast(`Downloaded safe-${lastUploadedFileName}.`);
});

$('btn-demo').addEventListener('click', () => {
  inputEl.value = DEMO_SNIPPET;
  if (!currentConfig.customTerms.includes('Acme Corp')) {
    currentConfig.customTerms = [...currentConfig.customTerms, 'Acme Corp'];
    void saveConfig(currentConfig);
    renderCustomChips();
  }
  renderLiveChips();
  setToast('Demo loaded — click "Redact & Copy" to mask it locally.');
});

$('btn-redact').addEventListener('click', async () => {
  const raw = inputEl.value;
  if (!raw.trim()) return setToast('Paste text first.', true);
  const res = redactText(raw, currentConfig, currentVault);
  outputEl.value = res.redacted;
  currentVault = res.vault;
  allVaults[activeVaultName] = currentVault;
  if (res.replacedCount > 0) {
    await saveVault(currentVault);
    await bumpStats(res.replacedCount, 0);
    await refreshStats();
  }
  renderVault();
  renderLiveChips();
  const copied = await copyText(res.redacted);
  setToast(
    res.replacedCount > 0
      ? `Masked ${res.replacedCount} secret${res.replacedCount === 1 ? '' : 's'} (${res.uniqueCount} unique)${copied ? ' & copied!' : '.'}`
      : `No secrets found${copied ? ' — copied cleanly.' : '.'}`
  );
});

$('btn-restore').addEventListener('click', async () => {
  const raw = inputEl.value;
  if (!raw.trim()) return setToast('Paste an AI reply with tokens first.', true);
  const res = restoreText(raw, currentVault);
  outputEl.value = res.restored;
  if (res.restoredCount > 0) {
    await bumpStats(0, res.restoredCount);
    await refreshStats();
  }
  const copied = await copyText(res.restored);
  setToast(
    res.restoredCount > 0
      ? `Restored ${res.restoredCount} token${res.restoredCount === 1 ? '' : 's'}${copied ? ' & copied real values!' : '.'}`
      : 'No matching vault tokens found.',
    res.restoredCount === 0
  );
});

$('btn-copy-out').addEventListener('click', async () => {
  if (!outputEl.value) return;
  const ok = await copyText(outputEl.value);
  setToast(ok ? 'Copied output to clipboard.' : 'Copy failed.', !ok);
});

// Vault handlers
vaultSelectEl.addEventListener('change', async () => {
  activeVaultName = await setActiveVaultName(vaultSelectEl.value);
  currentVault = await loadVault();
  revealedTokens.clear();
  renderVault();
  renderLiveChips();
});

$('btn-add-vault').addEventListener('click', async () => {
  if (!PLAN_LIMITS[currentLicense.tier].allowProjectVaults) {
    setStatus(vaultStatusEl, 'Named project vaults require Pro ($3/mo). Open the Pro tab to upgrade.', true);
    return;
  }
  const name = newVaultInputEl.value.trim();
  if (!name) {
    setStatus(vaultStatusEl, 'Enter a vault name first.', true);
    return;
  }
  activeVaultName = await setActiveVaultName(name);
  allVaults = await loadAllVaults();
  currentVault = await loadVault();
  newVaultInputEl.value = '';
  renderVault();
  setStatus(vaultStatusEl, `Switched to vault "${activeVaultName}".`);
});

$('btn-clear-vault').addEventListener('click', async () => {
  currentVault = {};
  allVaults[activeVaultName] = {};
  revealedTokens.clear();
  await clearVault();
  renderVault();
  renderLiveChips();
  setStatus(vaultStatusEl, `Vault "${activeVaultName}" wiped.`);
});

// Rules handlers
autoShieldEl.addEventListener('change', async () => {
  if (currentConfig.policyLocked) {
    autoShieldEl.checked = true;
    return;
  }
  currentConfig.autoShieldPaste = autoShieldEl.checked;
  await saveConfig(currentConfig);
});

policyLockEl.addEventListener('change', async () => {
  if (!PLAN_LIMITS[currentLicense.tier].allowPolicyLock && policyLockEl.checked) {
    policyLockEl.checked = false;
    setStatus(regexStatusEl, 'Team Policy Lock requires a Team license (Pro tab).', true);
    return;
  }
  currentConfig.policyLocked = policyLockEl.checked;
  if (policyLockEl.checked) currentConfig.autoShieldPaste = true;
  await saveConfig(currentConfig);
  renderRules();
});

vaultTtlEl.addEventListener('change', async () => {
  currentConfig.vaultTtlHours = Number(vaultTtlEl.value) || 0;
  await saveConfig(currentConfig);
  await enforceVaultTtl();
  allVaults = await loadAllVaults();
  currentVault = await loadVault();
  renderVault();
  setStatus(
    vaultStatusEl,
    currentConfig.vaultTtlHours > 0
      ? `Vault auto-wipe set to ${currentConfig.vaultTtlHours}h.`
      : 'Vault auto-wipe turned off (manual clear only).'
  );
});

async function addCustomTerm(): Promise<void> {
  const term = customInputEl.value.trim();
  if (term.length < 2) return;
  const limit = PLAN_LIMITS[currentLicense.tier].maxCustomTerms;
  if (!currentConfig.customTerms.includes(term) && currentConfig.customTerms.length >= limit) {
    setStatus(regexStatusEl, `Free plan limit reached (${limit} custom terms). Upgrade in Pro tab.`, true);
    return;
  }
  if (!currentConfig.customTerms.includes(term)) {
    currentConfig.customTerms = [...currentConfig.customTerms, term];
    await saveConfig(currentConfig);
    renderCustomChips();
    renderLiveChips();
  }
  customInputEl.value = '';
}
$('btn-add-term').addEventListener('click', () => void addCustomTerm());
customInputEl.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); void addCustomTerm(); }
});

$('btn-add-regex').addEventListener('click', async () => {
  if (!PLAN_LIMITS[currentLicense.tier].allowCustomRegex) {
    setStatus(regexStatusEl, 'Custom regex rules require Pro or Team.', true);
    return;
  }
  const prefix = regexPrefixEl.value.trim().toUpperCase();
  const pattern = regexPatternEl.value.trim();
  const check = validateCustomRegex(pattern, prefix);
  if (!check.safe) {
    setStatus(regexStatusEl, check.reason || 'Unsafe regex rejected.', true);
    return;
  }
  const rules = currentConfig.customRegexRules || [];
  rules.push({ id: `rx-${Date.now()}`, label: prefix, tokenPrefix: prefix, pattern });
  currentConfig.customRegexRules = rules;
  await saveConfig(currentConfig);
  regexPrefixEl.value = '';
  regexPatternEl.value = '';
  setStatus(regexStatusEl, `Added safe rule [${prefix}_1].`);
  renderRegexChips();
  renderLiveChips();
});

// Pro / License / Encrypted Backup handlers
$<HTMLAnchorElement>('buy-pro-mo').href = CHECKOUT_URLS.proMonthly;
$<HTMLAnchorElement>('buy-pro-yr').href = CHECKOUT_URLS.proYearly;
$<HTMLAnchorElement>('buy-team-yr').href = CHECKOUT_URLS.teamYearly;

$('btn-activate').addEventListener('click', async () => {
  const endpoint = licenseEndpointEl.value.trim() || DEFAULT_LICENSE_ENDPOINT || undefined;
  if (licenseEndpointEl.value.trim()) {
    await saveLicenseEndpoint(licenseEndpointEl.value.trim());
  }
  const res = await activateLicenseKey(licenseKeyEl.value, endpoint);
  if (!res.ok || !res.license) {
    setStatus(licenseStatusEl, res.error || 'Activation failed.', true);
    return;
  }
  currentLicense = res.license;
  await saveLicense(currentLicense);
  licenseKeyEl.value = '';
  renderPlanBadge();
  renderCustomChips();
  renderRules();
  setStatus(licenseStatusEl, `Activated ${currentLicense.tier.toUpperCase()} (${currentLicense.keyMask}).`);
});

deactivateBtnEl.addEventListener('click', async () => {
  await clearLicense();
  currentLicense = await loadLicense();
  if (currentConfig.policyLocked) {
    currentConfig.policyLocked = false;
    await saveConfig(currentConfig);
  }
  renderPlanBadge();
  renderCustomChips();
  renderRules();
  setStatus(licenseStatusEl, 'License removed — reverted to Free plan.');
});

$('btn-export').addEventListener('click', async () => {
  if (!PLAN_LIMITS[currentLicense.tier].allowEncryptedExport) {
    setStatus(backupStatusEl, 'Encrypted backups require Pro or Team.', true);
    return;
  }
  try {
    const envelope = await encryptPayload(
      { exportedAt: new Date().toISOString(), config: currentConfig, vaults: allVaults },
      backupPassEl.value
    );
    const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `envguard-backup-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setStatus(backupStatusEl, 'Encrypted backup downloaded (AES-256-GCM).');
  } catch (err) {
    setStatus(backupStatusEl, (err as Error).message, true);
  }
});

$('btn-import-trigger').addEventListener('click', () => {
  if (!PLAN_LIMITS[currentLicense.tier].allowEncryptedExport) {
    setStatus(backupStatusEl, 'Encrypted backups require Pro or Team.', true);
    return;
  }
  importFileEl.click();
});

importFileEl.addEventListener('change', async () => {
  const file = importFileEl.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    const data = await decryptPayload<{ config?: RedactionConfig; vaults?: Record<string, Record<string, VaultEntry>> }>(
      parsed,
      backupPassEl.value
    );
    if (data.config) {
      currentConfig = {
        ...currentConfig,
        ...data.config,
        enabledCategories: { ...currentConfig.enabledCategories, ...(data.config.enabledCategories || {}) },
        customRegexRules: Array.isArray(data.config.customRegexRules)
          ? data.config.customRegexRules.filter((r) => validateCustomRegex(r.pattern, r.tokenPrefix).safe)
          : [],
      };
      await saveConfig(currentConfig);
    }
    if (data.vaults && typeof data.vaults === 'object') {
      allVaults = data.vaults;
      currentVault = allVaults[activeVaultName] || allVaults.default || {};
      await saveVault(currentVault);
    }
    renderVault();
    renderRules();
    renderLiveChips();
    setStatus(backupStatusEl, 'Backup decrypted & imported safely.');
  } catch (err) {
    setStatus(backupStatusEl, `Import failed: ${(err as Error).message}`, true);
  } finally {
    importFileEl.value = '';
  }
});

async function init(): Promise<void> {
  await enforceVaultTtl();
  const [loadedVaults, loadedName, loadedVault, loadedConfig, loadedLicense, savedEndpoint] = await Promise.all([
    loadAllVaults(),
    loadActiveVaultName(),
    loadVault(),
    loadConfig(),
    loadLicense(),
    loadLicenseEndpoint(),
  ]);
  allVaults = loadedVaults;
  activeVaultName = loadedName;
  currentVault = loadedVault;
  currentConfig = loadedConfig;
  currentLicense = loadedLicense;
  if (savedEndpoint) licenseEndpointEl.value = savedEndpoint;
  else if (DEFAULT_LICENSE_ENDPOINT) licenseEndpointEl.value = DEFAULT_LICENSE_ENDPOINT;

  renderPlanBadge();
  renderVault();
  renderRules();
  await refreshStats();
  if (currentLicense.keyMask) {
    setStatus(licenseStatusEl, `Active: ${currentLicense.tier.toUpperCase()} (${currentLicense.keyMask})`);
  }
}

void init();
