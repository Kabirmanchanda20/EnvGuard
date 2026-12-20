import { redactText, restoreText } from '../core/redactor.ts';
import { bumpStats, enforceVaultTtl, loadConfig, loadVault, saveVault } from '../core/storage.ts';

const MENU_REDACT = 'envguard-redact-selection';
const MENU_RESTORE = 'envguard-restore-selection';
const ALARM_TTL_SWEEP = 'envguard-vault-ttl-sweep';

async function updateBadge(): Promise<void> {
  const vault = await loadVault();
  const count = Object.keys(vault).length;
  await chrome.action.setBadgeText({ text: count > 0 ? String(count) : '' });
  await chrome.action.setBadgeBackgroundColor({ color: '#10B981' });
}

chrome.runtime.onInstalled.addListener(async () => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_REDACT,
      title: 'EnvGuard: Redact selection & copy',
      contexts: ['selection'],
    });
    chrome.contextMenus.create({
      id: MENU_RESTORE,
      title: 'EnvGuard: Restore tokens & copy',
      contexts: ['selection'],
    });
  });
  await chrome.alarms.create(ALARM_TTL_SWEEP, { periodInMinutes: 60 });
  await enforceVaultTtl();
  await updateBadge();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === ALARM_TTL_SWEEP) {
    await enforceVaultTtl();
    await updateBadge();
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.envguard_vault) {
    void updateBadge();
  }
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== 'redact-active-selection') return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;
  await chrome.tabs.sendMessage(tab.id, { type: 'ENVGUARD_REDACT_SELECTION' }).catch(() => {});
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const selected = info.selectionText || '';
  if (!selected || !tab?.id) return;

  if (info.menuItemId === MENU_REDACT) {
    const [config, vault] = await Promise.all([loadConfig(), loadVault()]);
    const result = redactText(selected, config, vault);
    if (result.replacedCount > 0) {
      await saveVault(result.vault);
      await bumpStats(result.replacedCount, 0);
    }
    await chrome.tabs.sendMessage(tab.id, {
      type: 'ENVGUARD_COPY_AND_TOAST',
      text: result.redacted,
      message:
        result.replacedCount > 0
          ? `Masked ${result.replacedCount} secret${result.replacedCount === 1 ? '' : 's'} & copied safely.`
          : 'No secrets detected — copied as-is.',
    }).catch(() => {});
  } else if (info.menuItemId === MENU_RESTORE) {
    const vault = await loadVault();
    const result = restoreText(selected, vault);
    if (result.restoredCount > 0) {
      await bumpStats(0, result.restoredCount);
    }
    await chrome.tabs.sendMessage(tab.id, {
      type: 'ENVGUARD_COPY_AND_TOAST',
      text: result.restored,
      message:
        result.restoredCount > 0
          ? `Restored ${result.restoredCount} token${result.restoredCount === 1 ? '' : 's'} to clipboard locally.`
          : 'No matching vault tokens found.',
    }).catch(() => {});
  }
});
