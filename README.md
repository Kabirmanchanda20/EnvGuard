<p align="center">
  <img src="./icons/icon-128.png" width="84" height="84" alt="EnvGuard Shield Icon" />
</p>

<h1 align="center">EnvGuard</h1>

<p align="center">
  <strong>Stop leaking API keys, DB URLs &amp; client names into AI chats.</strong><br/>
  100% local, reversible secret &amp; PII redactor for <strong>ChatGPT, Claude, Gemini, Perplexity &amp; GitHub</strong>.
</p>

<p align="center">
  <a href="https://github.com/Kabirmanchanda20/EnvGuard/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Kabirmanchanda20/EnvGuard/ci.yml?branch=main&style=flat-square&label=CI&color=10B981" /></a>
  <a href="https://github.com/Kabirmanchanda20/EnvGuard/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Kabirmanchanda20/EnvGuard?style=flat-square&label=release&color=6366F1" /></a>
  <img alt="Manifest V3" src="https://img.shields.io/badge/Manifest-V3-0F172A?style=flat-square&labelColor=1E293B" />
  <img alt="Tests 24/24" src="https://img.shields.io/badge/tests-24%2F24_passing-10B981?style=flat-square" />
  <img alt="Zero Vulnerabilities" src="https://img.shields.io/badge/npm_audit-0_vulnerabilities-14B8A6?style=flat-square" />
  <img alt="100% Local" src="https://img.shields.io/badge/network_calls-0_by_default-38BDF8?style=flat-square" />
</p>

<p align="center">
  <a href="https://github.com/Kabirmanchanda20/EnvGuard/releases/latest"><strong>Download Free (v1.2.0)</strong></a> &nbsp;·&nbsp;
  <a href="#why-envguard"><strong>Why EnvGuard</strong></a> &nbsp;·&nbsp;
  <a href="#how-it-works"><strong>How It Works</strong></a> &nbsp;·&nbsp;
  <a href="#security--qa-receipts"><strong>Security &amp; QA</strong></a> &nbsp;·&nbsp;
  <a href="#plans"><strong>Plans</strong></a> &nbsp;·&nbsp;
  <a href="#local-development"><strong>Build Locally</strong></a>
</p>

<p align="center">
  <img src="./cws-assets/screenshot-1-hero-1280x800.png" width="100%" alt="EnvGuard before and after secret redaction preview" />
</p>

---

## Why EnvGuard?

Every developer, freelancer, and student using AI hits the same bad trade-off:

| Approach | Secrets Stay Private? | AI Answer Still Accurate? | Effort |
| :--- | :---: | :---: | :--- |
| Paste raw `.env` / logs | No — keys sent to third-party servers | Yes | Fast, risky |
| Manually replace with `xxx` | Usually — easy to miss one | No — AI loses context | Slow, tedious |
| **EnvGuard (Round-Trip)** | **Yes — 100% local masking** | **Yes — consistent tokens** | **1 click** |

EnvGuard swaps sensitive values locally for deterministic tokens (`[OPENAI_KEY_1]`, `[DB_URL_1]`, `[CUSTOM_1]`) so the AI gives you the **exact right fix** — then restores your real values in **one click** when you copy the reply.

---

## Install Free in 30 Seconds

Works on **Chrome, Microsoft Edge, Brave, Arc, and Opera** — zero account required, zero cost.

1. Download **`envguard-cws-v1.2.0.zip`** from [**Releases → Latest**](https://github.com/Kabirmanchanda20/EnvGuard/releases/latest).
2. **Unzip** the archive (select the extracted folder containing `manifest.json`, not the `.zip` itself).
3. Open `chrome://extensions` *(or `edge://extensions` / `brave://extensions`)*.
4. Toggle **Developer mode** ON (top-right).
5. Click **Load unpacked** → pick the unzipped folder → pin **EnvGuard**!

> **Try it immediately:** Open the popup → click **Load demo .env** → **Redact & Copy** → paste back and click **Restore & Copy**.

---

## How It Works

```mermaid
flowchart LR
  A["Raw .env / Logs / SQL"] -->|"Local regex + custom rules"| B["EnvGuard Vault<br/>(chrome.storage.local)"]
  B -->|"Safe placeholders<br/>[OPENAI_KEY_1], [DB_URL_1]"| C["ChatGPT / Claude / Gemini / GitHub"]
  C -->|"Accurate AI reply<br/>(still using placeholders)"| D["1-Click Restore<br/>(or copy toast)"]
  B -.->|"Real values stay<br/>on your laptop"| D
  D --> E["Exact Original Values Restored"]
```

```diff
  # Help me debug this connection error for Acme Corp
- DATABASE_URL=postgresql://admin:S3cr3tP@ssw0rd@db.acme.internal:5432/prod
+ DATABASE_URL=[DB_URL_1]
- OPENAI_API_KEY=sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345
+ OPENAI_API_KEY=[OPENAI_KEY_1]
- STRIPE_WEBHOOK_SECRET=whsec_9a8b7c6d5e4f3a2b1c0d9e8f
+ STRIPE_WEBHOOK_SECRET=[SECRET_VAL_1]
- Contact: cto@acme-corp.io | +91 9876543210
+ Contact: [EMAIL_1] | [PHONE_1]
```

> Key names (`DATABASE_URL=`, `OPENAI_API_KEY=`) stay intact so the model understands your config while **zero secret values leave your machine**.

---

## Highlights

<p align="center">
  <img src="./cws-assets/screenshot-2-workflow-1280x800.png" width="100%" alt="EnvGuard feature overview" />
</p>

- **Auto-Shield Paste** — optionally intercepts accidental pastes on `chatgpt.com`, `chat.openai.com`, `claude.ai`, `gemini.google.com`, `perplexity.ai`, and `github.com` before secrets hit the prompt box.
- **1-Click Restore Toast** — copying an AI reply that contains vaulted tokens pops a subtle button to restore real values straight to your clipboard.
- **Keyboard Shortcut (`Ctrl+Shift+E` / `Cmd+Shift+E`)** — highlight any snippet, hit one shortcut, and paste safely.
- **Local File Upload & Download** — drop in `.env`, `.log`, `.sql`, `.json`, `.yml`, `.txt`, `.js`, `.ts`, or `.py` files (up to **2 MB**) and download `safe-<filename>` without leaving your browser.
- **24h Auto-Wipe Vault TTL** — periodic `chrome.alarms` sweep automatically expires old session tokens (`24h`, `7d`, or `Off`).
- **Right-Click Context Menus** — *EnvGuard: Redact selection & copy* and *EnvGuard: Restore tokens & copy*.
- **Zero-Trust Privacy** — zero analytics, zero telemetry, zero remote scripts, zero network requests unless you explicitly activate an optional Pro license.

---

## Built-In Detectors

| Category | Covers | Default |
| :--- | :--- | :---: |
| **API & Cloud Keys** | OpenAI (`sk-`, `sk-proj-`), Anthropic (`sk-ant-`), Google/Gemini (`AIza`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`, `github_pat_`), Stripe (`sk_live_`, `whsec_`), Slack (`xox*`), PEM Private Keys | On |
| **Auth Tokens** | Signed JWTs (`eyJ...`), `Authorization: Bearer` tokens | On |
| **Database URLs** | `postgres://`, `postgresql://`, `mysql://`, `mongodb+srv://`, `redis://`, `rediss://` | On |
| **`.env` Assignments** | `PASSWORD=`, `SECRET=`, `API_KEY=`, `TOKEN=`, `CREDENTIAL=` *(keeps key name)* | On |
| **PII** | Email addresses, international & Indian phone numbers | On |
| **Public IPv4** | Public IPv4 *(skips `127.0.0.1` & `0.0.0.0`)* | Off |
| **Custom Terms & Regex** | Client names, internal domains, codenames + ReDoS-checked regex rules *(Pro)* | On |

---

## Security & QA Receipts

EnvGuard is built like a security tool — not a weekend script:

- **24 / 24 automated tests passing** (`npm test`, Node 24 built-in test runner) covering round-trip fidelity, crypto, ReDoS, XSS/static sinks, MV3 permissions, and webhook server security.
- **1,000-case randomized fuzz test passing** (`33.7 ms`, 100% lossless round-trip & idempotency across null bytes, UTF-8/emoji, `$&`/`$1`/`$$`, and nested brackets).
  - *Real bug caught & fixed by fuzzing:* if raw input already contained a literal string like `[[[[EMAIL_1]]]]`, minting `[EMAIL_1]` for a real email would collide on restore. `getOrCreateToken()` now skips any candidate token already present in the raw input.
- **Performance:** **500 KB** realistic log redacted in **`~71 ms`**.
- **Authenticated Encrypted Backups:** Web Crypto API **`PBKDF2-SHA256` (`250,000` iterations)** + random `16B` salt + random `12B` IV + **`AES-256-GCM`** with tamper detection.
- **ReDoS Defense:** Custom regex validator blocks nested quantifiers (`(a+)+`), repeated alternations (`(a|aa)+`), backreferences, lookarounds, and empty-string matches — enforced on **both** UI input and untrusted imported JSON.
- **Strict MV3 Surface:** Minimal permissions (`storage`, `contextMenus`, `clipboardWrite`, `alarms`); no `<all_urls>`, `cookies`, `tabs`, `eval`, `new Function`, `innerHTML`, or remotely hosted code.
- **Payment Webhook Hardening (`server/server.mjs`):** Standard Webhooks v1 (`webhook-id.webhook-timestamp.rawBody`, base64-decoded `whsec_` secrets, `v1,<base64>` rotation support via `crypto.timingSafeEqual`), idempotency dedupe, `64 KB` body cap (`413`), `TRUST_PROXY` per-IP rate limiting (`429`), and SHA-256-hashed license storage.
- **Dependency Hygiene:** **`0`** vulnerabilities in `npm audit`.

---

## Plans

Free stays genuinely awesome — Pro & Team are priced to be **student- and indie-friendly**:

| Feature | Free (`$0`) | Pro (`$3/mo` · `$29/yr`) | Team (`$59/yr` · up to 10 seats) |
| :--- | :---: | :---: | :---: |
| All built-in secret & PII detectors | Yes | Yes | Yes |
| Reversible vault & 1-click Restore | Yes | Yes | Yes |
| Auto-Shield Paste & `Ctrl+Shift+E` | Yes | Yes | Yes |
| Local file upload & download (2 MB) | Yes | Yes | Yes |
| 24h / 7d Auto-Wipe Vault TTL | Yes | Yes | Yes |
| Custom client terms | **5** | **200** | **1,000** |
| ReDoS-safe custom regex rules | — | Yes | Yes |
| Named project vaults (isolated per client) | — | Yes | Yes |
| AES-256-GCM encrypted backup & import | — | Yes | Yes |
| Team Policy Lock (forces Auto-Shield ON) | — | — | Yes |

*(Checkout & licensing run via [Dodo Payments](https://dodopayments.com) as Merchant of Record when deployed; local Free mode never phones home.)*

---

## Local Development

```bash
git clone https://github.com/Kabirmanchanda20/EnvGuard.git
cd EnvGuard
npm install
npm test          # 24 unit, crypto, ReDoS, security & server tests
npm run typecheck # strict TypeScript check
npm run pack      # build dist/ + secret-leak scan + Chrome Web Store ZIP
```

### Repository Structure

```text
EnvGuard/
├── src/
│   ├── core/         # patterns, round-trip redactor, AES-256-GCM crypto, ReDoS checker, license, storage
│   ├── popup/        # Obsidian + Emerald + Indigo 4-tab workbench (Shield, Vault, Rules, Pro)
│   ├── content/      # Auto-Shield Paste, Ctrl+Shift+E handler & 1-click Restore toast
│   └── background/   # Context menus, live badge counter & hourly TTL alarm sweep
├── server/           # Zero-dependency Node 24 Standard Webhooks & license verification API
├── landing/          # Interactive browser demo landing page + CWS-compliant privacy policy
├── cws-assets/       # Chrome Web Store 1280×800 screenshots & 440×280 promo tile
├── scripts/          # pack-cws.mjs (manifest validation, secret-leak scan & ZIP builder)
└── .github/workflows # ci.yml (verify every push/PR) & release.yml (auto-attach ZIP on v* tags)
```

<details>
  <summary><strong>Chrome Web Store submission & documentation links</strong></summary>
  <br />

  - **Submission sheet (permissions, reviewer notes, disclosures):** [`CWS_SUBMISSION.md`](./CWS_SUBMISSION.md)
  - **Privacy policy source:** [`landing/privacy.html`](./landing/privacy.html)
  - **Interactive landing page:** [`landing/index.html`](./landing/index.html)
</details>

---

## Honest Scope Note

EnvGuard helps prevent **accidental secret leaks** using high-precision pattern matching and user-defined dictionaries. No pattern-based tool can guarantee catching every unknown custom password format — always review sensitive pastes before sending and rotate any credential that may have been exposed.

---

<p align="center">
  <sub>Built by <a href="https://github.com/Kabirmanchanda20"><strong>Kabir Manchanda</strong></a> · If EnvGuard saved you from a leak, drop a ⭐ on GitHub!</sub>
</p>
