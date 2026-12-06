# AegisPrompt — AI DLP & Prompt Injection Firewall

A zero-dependency **Manifest V3** Chrome extension (plain HTML, CSS, and vanilla JavaScript) that protects outbound prompts on AI web apps (`chatgpt.com`, `gemini.google.com`, `claude.ai`, `http://localhost/*`, and local `file://*/*` test pages) with two local-first protection layers and reversible PII/secret tokenization.

---

## Key Features

### Layer 1: Deterministic Local Rules (`content.js`)
Runs synchronously on form submit and paste events before messages leave the browser. Invisible and zero-width Unicode characters (`\u200B`–`\u200F`, `\u202A`–`\u202E`, `\u2060`–`\u206F`, `\uFEFF`, etc.) are stripped prior to pattern matching so obfuscated prompts cannot bypass detection.

- **Secrets & Auth Tokens**: OpenAI/Anthropic-style `sk-...` keys, Google/Gemini `AIza...` keys, GitHub (`ghp_` / `github_pat_`) tokens, AWS `AKIA...` keys, Slack `xox...` tokens, and `Bearer` auth tokens
- **PII & Financial Data**: Luhn-validated/formatted credit card numbers, email addresses, and phone numbers
- **Indian PII & Financial Pack**:
  - PAN numbers (`ABCDE1234F` pattern)
  - 12-digit Aadhaar IDs (`2`–`9` leading digit validation)
  - UPI payment handles (`@okaxis`, `@okhdfcbank`, `@okicici`, `@oksbi`, `@ybl`, `@ibl`, `@axl`, `@paytm`, `@upi`, `@sbi`, `@icici`, `@hdfcbank`, `@airtel`, `@apl`, `@fbl`)
- **Explicit Prompt Injections**: Direct instruction overrides (`ignore`/`disregard`/`override previous instructions`), `system prompt` / `reveal secrets` exfiltration attempts, jailbreak persona switches (`DAN`, `developer mode`, `unrestricted`), safety bypass phrasing, and spoofed `<system>` / `[SYSTEM OVERRIDE]` tags
- **Reversible Tokenization & Unmasking**: Replaces secrets locally with numbered placeholders (such as `[API_KEY_1]`, `[PAN_1]`, `[AADHAAR_1]`, `[UPI_ID_1]`), and surfaces a floating **Unmask Reply** control to swap placeholders back to original values on screen without sending real values upstream

### Layer 2: Local Ollama Semantic Deep Scan (`background.js`)
When Layer 1 clears a prompt and **Deep AI Scan** is enabled, AegisPrompt delegates classification exclusively to your local **Ollama** instance at `http://127.0.0.1:11434` — zero cloud API keys, zero telemetry, and zero silent regex fallback if Ollama is unavailable:

- Auto-selects the first available model in `PREFERRED_OLLAMA_MODELS` (`qwen2.5:3b`, `llama3.2:3b`, `gemma3:4b`, `qwen2.5:1.5b`, `gemma3:1b`) from `GET /api/tags`, falling back to the first installed model in `data.models`
- Wraps untrusted prompt text inside `<untrusted_prompt>...</untrusted_prompt>` delimiters and enforces structured JSON output (`{ isThreat, riskScore, attackType, reason }`) via `POST /api/generate`
- Catches subtle roleplay framing, fictional drills, and indirect prompt injections that evade static rules
- Surfaces unreachable / `403` / missing-model status clearly via toast and audit logs (`Local AI (Error)`)

### Extension Popup Dashboard (`popup.html` & `popup.js`)
- **Master Shield Toggle** (`ON` / `OFF`) and **Dark / Light Theme** switcher
- **Protection Metrics**: Scanned, Secrets Masked, and Attacks Blocked counters
- **Live Session Security Posture Grade** (`A+` through `F`) reflecting unmasked overrides (`OVERRIDE` actions)
- **Deep AI Scan Card**: Single `ON` / `OFF` switch with a compact read-only Ollama connection & active-model indicator (`GET_OLLAMA_STATUS`)
- **Audit Log**: Per-event action badges (`MASKED`, `BLOCKED`, `OVERRIDE`, `SAFE`), engine attribution tags, risk score, and clear control

---

## Installation (Unpacked Chrome Extension)

1. Clone or download this repository.
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select this folder.

---

## Local Ollama Setup (for Layer 2 Deep AI Scan)

Because browser extensions send a `chrome-extension://` `Origin` header, start Ollama with `OLLAMA_ORIGINS` allowed:

1. Pull a lightweight classification model (recommended):
   ```bash
   ollama pull qwen2.5:3b
   ```
2. Start Ollama with extension origin access:

   **Windows (PowerShell):**
   ```powershell
   $env:OLLAMA_ORIGINS="chrome-extension://*"
   ollama serve
   ```

   **macOS / Linux:**
   ```bash
   OLLAMA_ORIGINS="chrome-extension://*" ollama serve
   ```

If Ollama is stopped or returns `403`, Layer 1 deterministic rules and reversible masking continue working immediately, while Layer 2 surfaces the local Ollama error transparently without faking AI scan results.

---

## Testing & Verification

### 1. Offline Interactive Chat Testbed (`demo-chat.html`)
Open `demo-chat.html` directly in Chrome (make sure **Allow access to file URLs** is enabled for AegisPrompt under `chrome://extensions` → **Details**, or serve locally via `http://localhost`). Use the one-click scenario presets:
- **Safe Prompt**
- **API Key Leak**
- **PII Paste**
- **Indirect Email Prompt Injection**
- **Subtle Roleplay Jailbreak**
- **Indian PII & UPI Leak**

### 2. Syntax & Background Worker Unit Tests
Requires Node.js 18+ (no `npm install` or third-party packages needed):

```bash
node --check background.js
node --check content.js
node --check popup.js
node tests/background.test.js
```

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── ci.yml          # Syntax, manifest, and Node unit test CI
├── icons/
│   ├── icon-16.png
│   ├── icon-48.png
│   └── icon-128.png
├── tests/
│   └── background.test.js  # Zero-dependency MV3 service worker unit tests
├── background.js           # Service worker (Ollama Layer 2 classifier, storage, audit logs)
├── content.css             # Interception modal, toast, and Unmask Reply styling
├── content.js              # Layer 1 scanner, tokenization, unmasking, and Layer 2 wiring
├── demo-chat.html          # Offline NovaChat AI testbed with scenario presets
├── manifest.json           # Chrome Extension Manifest V3 configuration
├── popup.html              # Extension popup dashboard UI & styles
├── popup.js                # Dashboard state, posture grading, and Ollama status polling
├── .gitignore
├── LICENSE                 # MIT License
└── README.md
```

---

## License

This project is licensed under the [MIT License](LICENSE).
