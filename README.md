# Afternoon

A personal agent, built in one.

![Afternoon workspace](docs/screenshot.jpg)

**Live:** https://aeiouvcode.github.io/afternoon/

A static, single-page personal agent. Bring your own model key; memory, tasks
and chat history live in your browser only. Hosted on GitHub Pages.

## Providers

- **OpenRouter** (default) — `https://openrouter.ai/api/v1/chat/completions`.
  The default because it answers browser CORS, so a new install can actually
  talk to a provider on the first message.
- **Token Harbor** — `https://tokenharbor.ai/v1/chat/completions`. Selectable,
  but its server sends no CORS headers, so the browser blocks direct calls; the
  app says so instead of failing silently. Free models first
  (`deepseek-v4.1-flash:free`, `mimo-v2.5:free`), then `muse-spark-1-3`,
  `kimi-k3`, `glm-5.3-flash`, `gemini-3.8-flash`.
- **NVIDIA NIM** — self-hosted NIM at an editable localhost `/v1` endpoint. Hosted `nvapi-` keys are browser-locked: the documented host is CORS-restricted and NVCF does not expose the hosted catalog/chat path. A one-token completion validates the local endpoint and key before it is stored.

Keys are stored per provider, on this device only, and sent only to that
provider's endpoint. Keys are never logged, embedded in the page, or exported
in plaintext.

## Security

- Strict CSP via meta tag: `default-src 'none'`; `connect-src` limited to the
  provider origins and localhost for self-hosted NIM; `form-action 'none'`; `base-uri 'none'`; no inline scripts or
  styles. (`frame-ancestors` is header-only and ignored in a meta tag — noted
  honestly; GitHub Pages sets its own headers.)
- `Referrer-Policy: no-referrer` via meta.
- Input length caps and validation throughout; rendered content is escaped.

## Encryption at rest by default (E2EE)

New users create a passphrase during onboarding, before any provider key or other
data is stored. AES-GCM-256 protects memory, tasks, chat history and API keys;
the key is derived with PBKDF2-SHA256 at 310,000 iterations. The passphrase is
never stored; a lock screen greets every reload; exports stay encrypted and can
only be re-imported with the passphrase. Existing plaintext installs are detected
and migrated in place, with no cancel: the app does not open until the passphrase
step is done. Plaintext is removed only after the encrypted vault has been written
successfully.

The app shell is inert until a vault is open: `html.gated` hides it in static CSS,
so no script timing, no timer and no slow first render can show a usable app
first. There is no plaintext store in the code path at all — `persist()` returns
early when no vault key is open.

## Pre-push secret scan

Run `./scan.sh` before every push. It refuses the push when anything shaped
like a real credential (Token Harbor keys, `sk-` API keys, GitHub PATs, bearer
tokens, hardcoded password assignments) appears in tracked files.
