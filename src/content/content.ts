import { redactText, restoreText, countVaultTokensInText } from '../core/redactor.ts';
import { bumpStats, loadConfig, loadVault, saveVault } from '../core/storage.ts';

const TOAST_ID = 'envguard-floating-toast';

function showToast(message: string, actionLabel?: string, onAction?: () => void): void {
  const existing = document.getElementById(TOAST_ID);
  if (existing) existing.remove();

  const el = document.createElement('div');
  el.id = TOAST_ID;
  Object.assign(el.style, {
    position: 'fixed',
    bottom: '22px',
    right: '22px',
    zIndex: '2147483647',
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    padding: '10px 14px',
    borderRadius: '12px',
    background: '#0F172A',
    color: '#F8FAFC',
    border: '1px solid rgba(16, 185, 129, 0.5)',
    boxShadow: '0 12px 32px rgba(2, 6, 23, 0.45)',
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif',
    fontSize: '12.5px',
    lineHeight: '1.35',
    maxWidth: '360px',
  });

  const dot = document.createElement('span');
  Object.assign(dot.style, {
    width: '8px',
    height: '8px',
    borderRadius: '50%',
    background: '#10B981',
    flexShrink: '0',
  });
  el.appendChild(dot);

  const text = document.createElement('span');
  text.textContent = message;
  el.appendChild(text);

  if (actionLabel && onAction) {
    const btn = document.createElement('button');
    btn.textContent = actionLabel;
    Object.assign(btn.style, {
      marginLeft: '4px',
      padding: '4px 9px',
      borderRadius: '7px',
      border: 'none',
      background: '#10B981',
      color: '#052E16',
      fontWeight: '700',
      fontSize: '11.5px',
      cursor: 'pointer',
      whiteSpace: 'nowrap',
    });
    btn.addEventListener('click', () => {
      onAction();
      el.remove();
    });
    el.appendChild(btn);
  }

  document.body.appendChild(el);
  window.setTimeout(() => {
    if (document.getElementById(TOAST_ID) === el) el.remove();
  }, 5200);
}

function insertTextAtCursor(target: EventTarget | null, text: string): boolean {
  if (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement) {
    const start = target.selectionStart ?? target.value.length;
    const end = target.selectionEnd ?? target.value.length;
    target.setRangeText(text, start, end, 'end');
    target.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  }
  const active = document.activeElement as HTMLElement | null;
  if (active && active.isContentEditable) {
    return document.execCommand('insertText', false, text);
  }
  return false;
}

// Smart Paste Shield (runs ONLY when Auto-Shield Paste is toggled ON)
document.addEventListener(
  'paste',
  async (event) => {
    const raw = event.clipboardData?.getData('text/plain');
    if (!raw || raw.length < 6) return;

    const config = await loadConfig();
    if (!config.autoShieldPaste) return;

    const vault = await loadVault();
    const preview = redactText(raw, config, vault);
    if (preview.replacedCount === 0) return;

    event.preventDefault();
    event.stopPropagation();

    const inserted = insertTextAtCursor(event.target, preview.redacted);
    await saveVault(preview.vault);
    await bumpStats(preview.replacedCount, 0);

    if (!inserted) {
      await navigator.clipboard.writeText(preview.redacted).catch(() => {});
    }

    showToast(
      `EnvGuard masked ${preview.replacedCount} secret${preview.replacedCount === 1 ? '' : 's'} locally${inserted ? '' : ' (copied to clipboard)'}.`
    );
  },
  true
);

// Helpful 1-click Restore offer when copying AI replies that contain vaulted tokens
document.addEventListener('copy', async () => {
  const selection = window.getSelection()?.toString() || '';
  if (!selection || !selection.includes('[')) return;
  const vault = await loadVault();
  const hits = countVaultTokensInText(selection, vault);
  if (hits === 0) return;

  showToast(`Found ${hits} vaulted token${hits === 1 ? '' : 's'} in copied reply.`, 'Restore', async () => {
    const result = restoreText(selection, vault);
    if (result.restoredCount > 0) {
      await navigator.clipboard.writeText(result.restored).catch(() => {});
      await bumpStats(0, result.restoredCount);
      showToast(`Restored ${result.restoredCount} secret${result.restoredCount === 1 ? '' : 's'} to clipboard locally.`);
    }
  });
});

// Messages from background context menu & keyboard shortcut
chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'ENVGUARD_COPY_AND_TOAST' && typeof msg.text === 'string') {
    navigator.clipboard.writeText(msg.text).catch(() => {});
    showToast(String(msg.message || 'Done.'));
  } else if (msg?.type === 'ENVGUARD_REDACT_SELECTION') {
    const selection = window.getSelection()?.toString() || '';
    if (!selection) {
      showToast('Select text first, then press Ctrl+Shift+E.');
      return;
    }
    void (async () => {
      const [config, vault] = await Promise.all([loadConfig(), loadVault()]);
      const res = redactText(selection, config, vault);
      if (res.replacedCount > 0) {
        await saveVault(res.vault);
        await bumpStats(res.replacedCount, 0);
      }
      await navigator.clipboard.writeText(res.redacted).catch(() => {});
      showToast(
        res.replacedCount > 0
          ? `Ctrl+Shift+E masked ${res.replacedCount} secret${res.replacedCount === 1 ? '' : 's'} & copied.`
          : 'No secrets detected — copied as-is.'
      );
    })();
  }
});
