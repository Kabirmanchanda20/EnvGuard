# EnvGuard — Reversible AI Secret Redactor

**100% local round-trip secret & PII redactor for Chrome (Manifest V3).**  
Mask API keys, database URLs, JWTs, `.env` values, emails, phone numbers, and custom client names before pasting into ChatGPT, Claude, Gemini, Perplexity, or GitHub — then restore the real values in one click when the AI answers.

- **Zero backend required for V1** — zero bytes leave the user's browser.
- **\$0 LLM cost** — deterministic pattern matching + round-trip token vault.
- **High-trust B2B moat** — easy to sell to developers, freelancers, agencies, and startups.

---

## Download & Install Free (Chrome / Edge / Brave / Arc)

1. Grab the latest ZIP from [**Releases**](https://github.com/Kabirmanchanda20/EnvGuard/releases/latest) and **unzip** it.
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** → select the unzipped folder (the one containing `manifest.json`).

---

## Quick Start (Build & Test)

```powershell
npm install
npm test
npm run typecheck
npm run build
```

## Load Into Chrome (30 seconds)

1. Open `chrome://extensions`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked** → select the **`dist/`** folder
4. Pin **EnvGuard** to your toolbar → click **Load demo .env** → click **Redact & Copy** → paste back and click **Restore & Copy**!

## Interactive Landing Page

Open [landing/index.html](landing/index.html) directly in any browser (or deploy `landing/` to Vercel in 1 click).

---

## What's Inside

- `src/core/patterns.ts` — High-precision detectors (Private Keys, DB URLs, OpenAI, Anthropic, Google/Gemini, AWS, GitHub, Stripe, Slack, JWT, Bearer, `.env` assignments, Email, Phone, Public IPv4, Custom Terms)
- `src/core/redactor.ts` — Reversible round-trip engine with deterministic token numbering, overlap priority resolution, longest-token-first restore, and safe callback replacement (`$&` safe!)
- `src/core/redactor.test.ts` — Automated tests using Node 24's built-in test runner
- `src/popup/` — Dark editorial 3-tab workbench (**Shield**, **Vault**, **Rules**)
- `src/content/content.ts` — Optional **Auto-Shield Paste** + 1-click **Restore** toast on copy for ChatGPT, Claude, Gemini, Perplexity & GitHub
- `src/background/service-worker.ts` — Context menu actions + live vault badge counter
- `landing/index.html` — High-converting landing page with live interactive demo + pricing tiers

---

## Viral 20-Second Launch Demo Script (X / Reels / Shorts / Reddit)

1. **0–3s:** Open ChatGPT with a real-looking `.env` (`OPENAI_API_KEY=sk-proj-...`, `DATABASE_URL=postgresql://...`, `Acme Corp`). Text overlay: *"Stop leaking prod keys to AI."*
2. **3–8s:** Paste into ChatGPT with **Auto-Shield ON** → toast pops up: *"EnvGuard masked 5 secrets locally."* Show `[OPENAI_KEY_1]`, `[DB_URL_1]`, `[CUSTOM_1]` cleanly inside the prompt.
3. **8–14s:** ChatGPT returns a fixed config using `[DB_URL_1]` and `[OPENAI_KEY_1]`. Copy the reply → click **Restore** on the toast.
4. **14–20s:** Paste into VS Code — **exact real values restored, zero bytes ever sent to OpenAI/Anthropic/Google.** End card: *"Free on Chrome Web Store · 100% local."*

## Monetization Roadmap (India → Global USD via Dodo Payments)

- **Free (\$0):** Built-in detectors + Auto-Shield + local reversible vault + 5 custom terms
- **Pro (\$3/mo or \$29/yr):** Student-friendly — unlimited custom terms/regex + named project vaults + AES-256-GCM encrypted backups
- **Team (\$59/yr, up to 10 seats):** Team Policy Lock + shared policy packs + compliance export
- **Payment Integration:** Use **Dodo Payments** (Merchant of Record — handles global VAT/sales tax and Indian payouts; avoid Lemon Squeezy due to its March 31, 2027 sunset).
