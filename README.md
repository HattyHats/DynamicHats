# Dynamic Hats — Deterministic Password Vault

A 100% client-side, stateless, zero-storage deterministic password generator built with zero external dependencies and the native **Web Crypto API** (`window.crypto.subtle`).

## Running Locally & Installing as an App

No build tools, dependencies, or external services are required:

- **Direct Open:** Double-click `index.html` to open directly in your browser.
- **Local Static Server (required for Chrome App install & offline Service Worker):**
  ```bash
  python3 -m http.server 8080
  ```
  Then open `http://localhost:8080`.
- **Install as a Chrome App (Desktop & Android):**
  Open Dynamic Hats over `https://` (e.g., GitHub Pages) or `http://localhost:8080` in Chrome, then click **Install App** in the header (or click the install icon in Chrome's address bar). It launches in its own standalone window and works 100% offline.
- **Install on Mobile (iPhone / iPad / Android):**
  - **iOS Safari:** Tap **Share** → **Add to Home Screen** (includes full-bleed dark status bar & custom 180×180 app icon).
  - **Android Chrome:** Tap **Install App** or the menu → **Install app** (includes adaptive maskable icon).

## Verifying Cryptographic Determinism & Security

Run the included zero-dependency Node.js verification suite:

```bash
node verify-crypto.js
```

This checks native Web Crypto determinism, OpenSSL (`PBKDF2-SHA512` + `HMAC-SHA256`) parity, Unicode NFC/NFD normalization, collision-free field serialization, SHA-512 block boundaries, strict CSP compliance, and zero storage/network calls.

## Cryptographic Specification

1. **Normalization & Collision-Free Encoding:**
   - Each of the 6 words is Unicode NFC-normalized, trimmed of leading/trailing whitespace, and lowercased (unless *Case-Sensitive Words* is enabled).
   - Special delimiters (`\`, `|`, and NUL) are escaped before joining with `|` (and appending `\0pin:<escaped-pin>` if an optional Secret PIN/Pepper is entered), preventing field-boundary collisions while keeping standard words identical to `w1|w2|w3|w4|w5|w6`.
2. **Master Key Derivation:**
   - `PBKDF2-HMAC-SHA512` with `100,000` iterations, static salt `"DynamicHats-Deterministic-v1"`, deriving a 512-bit master key imported as a non-extractable Web Crypto `HMAC-SHA256` key.
3. **Slot Derivation (Slots 1–10):**
   - Each slot derives an independent deterministic byte stream via `HMAC-SHA256(masterKey, "slot-N")` (extending via `"slot-N:1"`, `"slot-N:2"`, ... if more bytes are needed).
   - Bytes are mapped to characters via unbiased uint16 rejection sampling, guaranteeing at least one character from every enabled set (`A-Z`, `a-z`, `0-9`, `!@#$%^&*_-+=`), followed by a deterministic Fisher-Yates shuffle.

## Security Model & Honest Limitations

### What Dynamic Hats Protects Against
- **Zero Storage / Zero Persistence:** Does not use `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. Wipes inputs, keys, and passwords on refresh, `pagehide`, `bfcache` restore, or clicking **Clear & Wipe Memory**.
- **Zero Network Activity:** Strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'`) and zero external fonts, icons, or scripts.
- **Zero `innerHTML` / XSS Sinks:** All dynamic DOM elements and SVG icons are built with safe DOM APIs (`createElementNS`, `textContent`, `replaceChildren`).
- **Slot Isolation:** Compromising one derived password does not reveal your 6 seed words or any of the other 9 slots.

### Honest Limitations (Client-Side Threat Model)
- **Seed Phrase Entropy:** Output passwords have high keyspace entropy (e.g., 99 bits for 16 chars across all sets), but an attacker targeting your Dynamic Hats seed directly is bounded by the unpredictability of your 6 chosen words. Pick 6 unrelated, non-obvious words (not quotes, lyrics, or personal info).
- **One Slot Per Account:** Assign each slot (`01`–`10`) to a distinct account rather than reusing a single slot across multiple sites with different length/symbol settings.
- **Endpoint Compromise:** Like any browser-based tool, Dynamic Hats cannot protect against malware, keyloggers, malicious browser extensions, or OS clipboard history managers running on a compromised device.
- **JavaScript String GC:** Typed byte buffers (`Uint8Array`) are explicitly zeroed after use, and Web Crypto keys are non-extractable, but JavaScript strings are immutable and reclaimed asynchronously by the browser's garbage collector.

## Recommended HTTP Headers for Self-Hosting

When hosting on GitHub Pages, Cloudflare Pages, Netlify, or your own reverse proxy, pair the HTML `<meta>` CSP with these HTTP response headers (note that `frame-ancestors` only takes effect as an HTTP header):

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; connect-src 'none'; font-src 'self'; frame-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none';
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
```

## Files

- `index.html` — Application shell, splash screen markup, PWA metadata, and strict CSP
- `styles.css` — Dark cryptographic vault theme, glitch animations, mobile/standalone PWA layout
- `crypto-engine.js` — Deterministic Web Crypto API engine (`PBKDF2-SHA512` + `HMAC-SHA256`)
- `splash.js` — 2.0-second 3D warp-speed flying words canvas & glitch splash controller
- `app.js` — Stateless UI controller, Chrome App install flow, copy/auto-clear timer, and memory wipe
- `manifest.webmanifest` — Web App Manifest for Chrome App & mobile home screen installation
- `sw.js` — Offline static-shell Service Worker (caches app shell files only; zero user data)
- `icons/` — Custom Dynamic Hats icons (`512px`, `192px`, maskable `512px`, Apple Touch `180px`, favicon `64px`)
- `verify-crypto.js` — Zero-dependency Node.js security, crypto, and PWA test suite
- `LICENSE` — MIT License

## License

This project is licensed under the [MIT License](LICENSE).
