# Chrome Web Store Submission Sheet — EnvGuard v1.2.0

Use the exact copy below in the **Chrome Web Store Developer Dashboard** to pass review cleanly on the first submission.

---

## Single Purpose Description
> EnvGuard masks sensitive secrets, API keys, connection strings, and PII locally inside the browser before text is pasted into AI tools, and restores the original values locally from AI replies using reversible placeholders.

---

## Permission Justifications (Privacy Tab)

| Permission | Justification |
| :--- | :--- |
| `storage` | Stores user redaction preferences, custom terms, optional encrypted vault entries, and local aggregate counts strictly in `chrome.storage.local`. |
| `contextMenus` | Adds two right-click selection actions: *"EnvGuard: Redact selection & copy"* and *"EnvGuard: Restore tokens & copy"*. |
| `clipboardWrite` | Copies redacted or restored text back to the user's clipboard when the user triggers Redact, Restore, context menu, or `Ctrl+Shift+E`. |
| `alarms` | Runs a periodic hourly sweep to automatically expire and delete old local vault entries according to the user's Auto-Wipe TTL (default 24h). |
| `host_permissions` (`chatgpt.com`, `chat.openai.com`, `claude.ai`, `gemini.google.com`, `www.perplexity.ai`, `github.com`) | Enables optional Auto-Shield paste protection, the `Ctrl+Shift+E` selection shortcut, and the 1-click Restore toast on supported AI and developer web apps. |

---

## Data Usage Disclosures
- **Remote Code:** **NO** — all JS/CSS is bundled inside the ZIP (`dist/`). No `eval`, no CDNs, no remotely loaded scripts.
- **Personally Identifiable Info / Web History / Auth Data:** Not collected or transmitted to any server.
- **Limited Use Certification:** Check **all 3 boxes** (no sale, no unrelated use, no creditworthiness/lending use).
- **Privacy Policy URL:** Host `landing/privacy.html` publicly (e.g. Vercel / GitHub Pages) and paste the HTTPS URL.

---

## Reviewer Notes
> EnvGuard works 100% offline with zero account required:
> 1. Click the EnvGuard toolbar icon.
> 2. Click **Load demo .env** → **Redact & Copy**. Notice API keys, DB URL, email, phone, and `Acme Corp` become reversible tokens (`[OPENAI_KEY_1]`, `[DB_URL_1]`, `[CUSTOM_1]`).
> 3. Paste the redacted result back into the top box and click **Restore & Copy** — exact originals are restored locally from `chrome.storage.local`.
> 4. Optional Pro activation (`Pro` tab) makes zero network requests unless the user explicitly enters a license key and clicks **Activate**.

---

## Generated Store Assets (`cws-assets/`)
- `icons/icon-128.png` — `128×128` PNG (96×96 centered artwork + 16px transparent padding)
- `cws-assets/screenshot-1-hero-1280x800.png` — `1280×800` 24-bit RGB PNG (no alpha)
- `cws-assets/screenshot-2-workflow-1280x800.png` — `1280×800` 24-bit RGB PNG (no alpha)
- `cws-assets/promo-small-440x280.png` — `440×280` 24-bit RGB PNG (no alpha)
