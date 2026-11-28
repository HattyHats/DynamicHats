/**
 * Dynamic Hats — Standalone Cryptographic & Security Verification Suite
 * Run locally with zero dependencies: `node verify-crypto.js`
 */
'use strict';

const assert = require('assert');
const nodeCrypto = require('crypto');
const fs = require('fs');
const path = require('path');

const engine = require('./crypto-engine.js');

async function main() {
  // 1. Static zero-storage, zero-network, zero-XSS-sink, strict-CSP audit
  const webFiles = ['index.html', 'styles.css', 'crypto-engine.js', 'splash.js', 'app.js'];
  for (const file of webFiles) {
    const src = fs.readFileSync(path.join(__dirname, file), 'utf8');
    assert(!/\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b|document\.cookie/i.test(src), `${file} uses browser storage`);
    assert(!/\bfetch\s*\(|\bXMLHttpRequest\b|WebSocket|sendBeacon/i.test(src), `${file} initiates network requests`);
    assert(!/\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write\s*\(|\beval\s*\(|new Function/i.test(src), `${file} contains an unsafe DOM/JS sink`);
    const urls = src.match(/https?:\/\/[^\s"'<>)]+/g) || [];
    const unexpected = urls.filter((u) => u !== 'http://www.w3.org/2000/svg');
    assert.strictEqual(unexpected.length, 0, `${file} contains external URLs: ${unexpected.join(', ')}`);
  }

  const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  assert(html.includes("default-src 'none'"), 'CSP missing default-src none');
  assert(html.includes("script-src 'self'"), 'CSP missing script-src self');
  assert(html.includes("style-src 'self'"), 'CSP missing style-src self');
  assert(html.includes("manifest-src 'self'"), 'CSP missing manifest-src self');
  assert(html.includes("worker-src 'self'"), 'CSP missing worker-src self');
  assert(!html.includes('unsafe-inline') && !html.includes('unsafe-eval'), 'CSP must not allow unsafe-inline or unsafe-eval');
  assert(html.includes("connect-src 'none'"), 'CSP missing connect-src none');
  console.log('PASS [1/8] Static privacy, strict CSP (no unsafe-inline), and zero-innerHTML audit');

  // 2. Native Web Crypto determinism & normalization
  assert.strictEqual(engine.hasWebCryptoSubtle(), true, 'Web Crypto subtle unavailable');
  const sampleWords = ['Orbit', 'cipher', 'VAULT', ' phantom ', 'Kinetic', 'matrix'];
  const defaultFmt = { length: 16, uppercase: true, lowercase: true, numbers: true, symbols: true };

  const runA = await engine.generatePasswords(sampleWords, { ...defaultFmt, caseSensitive: false, pin: '' });
  const runB = await engine.generatePasswords(['orbit', 'cipher', 'vault', 'phantom', 'kinetic', 'matrix'], { ...defaultFmt, caseSensitive: false, pin: '' });
  assert.strictEqual(runA.mode, 'webcrypto');
  assert.deepStrictEqual(runA.passwords, runB.passwords);
  assert.strictEqual(runA.passwords.length, 10);
  assert.strictEqual(new Set(runA.passwords).size, 10);
  console.log('PASS [2/8] Determinism, normalization, and 10 distinct slots');

  // 3. Bit-exact parity: Native Web Crypto == OpenSSL PBKDF2-SHA512 == Offline RFC Fallback
  const runFb = await engine.generatePasswords(sampleWords, { ...defaultFmt, caseSensitive: false, pin: '', _forceFallback: true });
  assert.strictEqual(runFb.mode, 'fallback');
  assert.deepStrictEqual(runA.passwords, runFb.passwords);

  const expectedMaster = nodeCrypto.pbkdf2Sync(
    Buffer.from('orbit|cipher|vault|phantom|kinetic|matrix', 'utf8'),
    Buffer.from('DynamicHats-Deterministic-v1', 'utf8'),
    100000,
    64,
    'sha512'
  );
  const fbHandle = await engine.deriveMasterKey(sampleWords, { caseSensitive: false, pin: '', _forceFallback: true });
  assert.strictEqual(Buffer.from(fbHandle.rawKey).equals(expectedMaster), true, 'Master key mismatch vs OpenSSL');
  fbHandle.wipe();
  assert.strictEqual(fbHandle.rawKey, null, 'Wiped handle must clear key reference');
  console.log('PASS [3/8] Bit-exact parity across Web Crypto, OpenSSL, and fallback');

  // 4. Delimiter injection & PIN smuggling resistance
  const colA = await engine.generatePasswords(['a|b', 'c', 'd', 'e', 'f', 'g'], defaultFmt);
  const colB = await engine.generatePasswords(['a', 'b|c', 'd', 'e', 'f', 'g'], defaultFmt);
  assert.notDeepStrictEqual(colA.passwords, colB.passwords, 'Pipe delimiter collision detected');

  const pinSmuggleA = await engine.generatePasswords(['a', 'b', 'c', 'd', 'e', 'f\u0000pin:99'], { ...defaultFmt, pin: '' });
  const pinSmuggleB = await engine.generatePasswords(['a', 'b', 'c', 'd', 'e', 'f'], { ...defaultFmt, pin: '99' });
  assert.notDeepStrictEqual(pinSmuggleA.passwords, pinSmuggleB.passwords, 'PIN NUL smuggling collision detected');

  const escA = await engine.generatePasswords(['a\\|b', 'c', 'd', 'e', 'f', 'g'], defaultFmt);
  const escB = await engine.generatePasswords(['a\\', 'b', 'c', 'd', 'e', 'f'], defaultFmt);
  assert.notDeepStrictEqual(escA.passwords, escB.passwords, 'Backslash escape collision detected');
  console.log('PASS [4/8] Collision-free serialization (pipe, backslash, and PIN boundaries)');

  // 5. Block boundaries (>128-byte keys, SHA-512 padding edges) & Unicode NFC/NFD
  const nfcWords = ['caf\u00e9', 'na\u00efve', 'r\u00e9sum\u00e9', '\u00fcber', '\u65e5\u672c', '\ud83c\udfa9'];
  const nfdWords = ['cafe\u0301', 'nai\u0308ve', 're\u0301sume\u0301', 'u\u0308ber', '\u65e5\u672c', '\ud83c\udfa9'];
  const rNfc = await engine.generatePasswords(nfcWords, defaultFmt);
  const rNfd = await engine.generatePasswords(nfdWords, defaultFmt);
  const rNfcFb = await engine.generatePasswords(nfcWords, { ...defaultFmt, _forceFallback: true });
  assert.deepStrictEqual(rNfc.passwords, rNfd.passwords);
  assert.deepStrictEqual(rNfc.passwords, rNfcFb.passwords);

  for (const targetLen of [55, 56, 63, 64, 111, 112, 127, 128, 129, 260]) {
    const w = ['x'.repeat(Math.max(1, targetLen - 10)), 'a', 'b', 'c', 'd', 'e'];
    const a = await engine.generatePasswords(w, defaultFmt);
    const b = await engine.generatePasswords(w, { ...defaultFmt, _forceFallback: true });
    assert.deepStrictEqual(a.passwords, b.passwords, `Block boundary parity failed at length ${targetLen}`);
  }
  console.log('PASS [5/8] Unicode NFC/NFD parity and SHA-512/HMAC block boundaries (up to >256 bytes)');

  // 6. All 30 length/charset presets guarantee exact length and >=1 char from each enabled set
  const handle = await engine.deriveMasterKey(sampleWords, { caseSensitive: false, pin: '' });
  const combos = [
    { uppercase: true, lowercase: true, numbers: true, symbols: true },
    { uppercase: true, lowercase: true, numbers: true, symbols: false },
    { uppercase: true, lowercase: false, numbers: true, symbols: true },
    { uppercase: false, lowercase: true, numbers: false, symbols: true },
    { uppercase: false, lowercase: false, numbers: true, symbols: false },
    { uppercase: false, lowercase: false, numbers: false, symbols: true }
  ];
  for (const len of engine.ALLOWED_LENGTHS) {
    for (const c of combos) {
      const pws = await engine.deriveAllSlotPasswords(handle, { length: len, ...c });
      assert.strictEqual(pws.length, 10);
      for (const pw of pws) {
        assert.strictEqual(pw.length, len);
        assert.strictEqual(/[A-Z]/.test(pw), c.uppercase);
        assert.strictEqual(/[a-z]/.test(pw), c.lowercase);
        assert.strictEqual(/[0-9]/.test(pw), c.numbers);
        assert.strictEqual(/[!@#$%^&*_\-+=]/.test(pw), c.symbols);
      }
    }
  }
  handle.wipe();
  await assert.rejects(() => engine.deriveAllSlotPasswords(handle, defaultFmt), /wiped/i);
  console.log('PASS [6/8] All 30 presets + post-wipe key rejection');

  // 7. One-way cache fingerprint verification (no plaintext leakage)
  const fp = await engine.computeInputFingerprint(sampleWords, { caseSensitive: false, pin: '4299' });
  assert(/^[0-9a-f]{64}$/.test(fp), 'Fingerprint must be 64-char hex SHA-256');
  assert(!fp.includes('orbit') && !fp.includes('4299'));
  console.log('PASS [7/8] One-way SHA-256 input fingerprint verified');

  // 8. PWA manifest, service worker & icon assets verification
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'manifest.webmanifest'), 'utf8'));
  assert.strictEqual(manifest.display, 'standalone', 'Manifest must use standalone display');
  assert(Array.isArray(manifest.icons) && manifest.icons.length >= 3, 'Manifest must declare icons');
  for (const icon of manifest.icons) {
    assert(fs.existsSync(path.join(__dirname, icon.src)), `Missing manifest icon: ${icon.src}`);
  }
  const swSrc = fs.readFileSync(path.join(__dirname, 'sw.js'), 'utf8');
  assert(!/\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b|document\.cookie/i.test(swSrc), 'sw.js must not use user storage');
  assert(swSrc.includes('url.origin !== self.location.origin'), 'sw.js must block cross-origin interception');
  assert(!(swSrc.match(/https?:\/\/[^\s"'<>)]+/g) || []).length, 'sw.js must not reference external URLs');
  for (const extraIcon of ['icons/apple-touch-icon.png', 'icons/favicon-64.png']) {
    assert(fs.existsSync(path.join(__dirname, extraIcon)), `Missing icon: ${extraIcon}`);
  }
  console.log('PASS [8/8] PWA manifest, static-shell service worker, and icon assets verified');
  console.log('\nAll 8 security, cryptographic, and PWA test suites passed.');
}

main().catch((err) => {
  console.error('VERIFICATION FAILED:', err);
  process.exit(1);
});
