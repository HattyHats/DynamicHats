/**
 * Dynamic Hats — Deterministic Cryptographic Engine
 * 100% Client-Side • Zero Storage • Native Web Crypto API (PBKDF2-SHA512 + HMAC-SHA256)
 *
 * Includes a bit-for-bit identical RFC-compliant fallback strictly for contexts
 * where window.crypto.subtle is unavailable (e.g., strict file:// origins or non-TLS LAN).
 */
(function (root) {
  'use strict';

  const STATIC_SALT = 'DynamicHats-Deterministic-v1';
  const CACHE_TAG_PREFIX = 'DynamicHats-CacheTag-v1:';
  const PBKDF2_ITERATIONS = 100000;
  const SLOT_COUNT = 10;
  const ALLOWED_LENGTHS = Object.freeze([12, 16, 20, 24, 32]);

  const CHARSETS = Object.freeze({
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*_-+='
  });

  const CHARSET_ORDER = Object.freeze(['uppercase', 'lowercase', 'numbers', 'symbols']);

  const textEncoder = new TextEncoder();

  function utf8Bytes(str) {
    return textEncoder.encode(str);
  }

  function wipeBytes(arr) {
    if (arr && typeof arr.fill === 'function') {
      arr.fill(0);
    }
  }

  function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  function hasWebCryptoSubtle() {
    return (
      typeof globalThis !== 'undefined' &&
      typeof globalThis.crypto !== 'undefined' &&
      typeof globalThis.crypto.subtle !== 'undefined' &&
      typeof globalThis.crypto.subtle.importKey === 'function' &&
      typeof globalThis.crypto.subtle.deriveBits === 'function' &&
      typeof globalThis.crypto.subtle.sign === 'function' &&
      typeof globalThis.crypto.subtle.digest === 'function'
    );
  }

  // ---------------------------------------------------------------------------
  // Pure-JS Bit-Exact Fallback (ONLY used if native Web Crypto API is absent)
  // ---------------------------------------------------------------------------
  const FallbackCrypto = (function () {
    const K256 = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    function sha256(message) {
      const len = message.length;
      const bitLen = len * 8;
      const paddedLen = Math.ceil((len + 9) / 64) * 64;
      const padded = new Uint8Array(paddedLen);
      const w = new Uint32Array(64);

      try {
        padded.set(message);
        padded[len] = 0x80;
        const dv = new DataView(padded.buffer);
        dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
        dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

        let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

        for (let off = 0; off < paddedLen; off += 64) {
          for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
          for (let i = 16; i < 64; i++) {
            const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
            const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
          }
          let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
          for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const ch = (e & f) ^ (~e & g);
            const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) >>> 0;
            h = g; g = f; f = e; e = (d + t1) >>> 0;
            d = c; c = b; b = a; a = (t1 + t2) >>> 0;
          }
          h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
          h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }

        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
        odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
        odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
        odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
        return out;
      } finally {
        wipeBytes(padded);
        wipeBytes(w);
      }
    }

    // SHA-512 constants split into hi/lo 32-bit unsigned pairs for fast zero-GC arithmetic
    const K512_HI = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
      0xca273ece, 0xd186b8c7, 0xeada7dd6, 0xf57d4f7f, 0x06f067aa, 0x0a637dc5, 0x113f9804, 0x1b710b35,
      0x28db77f5, 0x32caab7b, 0x3c9ebe0a, 0x431d67c4, 0x4cc5d4be, 0x597f299c, 0x5fcb6fab, 0x6c44198c
    ]);
    const K512_LO = new Uint32Array([
      0xd728ae22, 0x23ef65cd, 0xec4d3b2f, 0x8189dbbc, 0xf348b538, 0xb605d019, 0xaf194f9b, 0xda6d8118,
      0xa3030242, 0x45706fbe, 0x4ee4b28c, 0xd5ffb4e2, 0xf27b896f, 0x3b1696b1, 0x25c71235, 0xcf692694,
      0x9ef14ad2, 0x384f25e3, 0x8b8cd5b5, 0x77ac9c65, 0x592b0275, 0x6ea6e483, 0xbd41fbd4, 0x831153b5,
      0xee66dfab, 0x2db43210, 0x98fb213f, 0xbeef0ee4, 0x3da88fc2, 0x930aa725, 0xe003826f, 0x0a0e6e70,
      0x46d22ffc, 0x5c26c926, 0x5ac42aed, 0x9d95b3df, 0x8baf63de, 0x3c77b2a8, 0x47edaee6, 0x1482353b,
      0x4cf10364, 0xbc423001, 0xd0f89791, 0x0654be30, 0xd6ef5218, 0x5565a910, 0x5771202a, 0x32bbd1b8,
      0xb8d2d0c8, 0x5141ab53, 0xdf8eeb99, 0xe19b48a8, 0xc5c95a63, 0xe3418acb, 0x7763e373, 0xd6b2b8a3,
      0x5defb2fc, 0x43172f60, 0xa1f0ab72, 0x1a6439ec, 0x23631e28, 0xde82bde9, 0xb2c67915, 0xe372532b,
      0xea26619c, 0x21c0c207, 0xcde0eb1e, 0xee6ed178, 0x72176fba, 0xa2c898a6, 0xbef90dae, 0x131c471b,
      0x23047d84, 0x40c72493, 0x15c9bebc, 0x9c100d4c, 0xcb3e42b6, 0xfc657e2a, 0x3ad6faec, 0x4a475817
    ]);

    const IV512_HI = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    const IV512_LO = new Uint32Array([
      0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
      0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179
    ]);

    const wHi = new Uint32Array(80);
    const wLo = new Uint32Array(80);

    function sha512Compress(stateHi, stateLo, block, offset) {
      for (let i = 0; i < 16; i++) {
        const j = offset + i * 8;
        wHi[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
        wLo[i] = ((block[j + 4] << 24) | (block[j + 5] << 16) | (block[j + 6] << 8) | block[j + 7]) >>> 0;
      }
      for (let i = 16; i < 80; i++) {
        const ah = wHi[i - 15], al = wLo[i - 15];
        const s0h = ((ah >>> 1) | (al << 31)) ^ ((ah >>> 8) | (al << 24)) ^ (ah >>> 7);
        const s0l = ((al >>> 1) | (ah << 31)) ^ ((al >>> 8) | (ah << 24)) ^ ((al >>> 7) | (ah << 25));

        const bh = wHi[i - 2], bl = wLo[i - 2];
        const s1h = ((bh >>> 19) | (bl << 13)) ^ ((bl >>> 29) | (bh << 3)) ^ (bh >>> 6);
        const s1l = ((bl >>> 19) | (bh << 13)) ^ ((bh >>> 29) | (bl << 3)) ^ ((bl >>> 6) | (bh << 26));

        const loSum = (wLo[i - 16] >>> 0) + (s0l >>> 0) + (wLo[i - 7] >>> 0) + (s1l >>> 0);
        const carry = Math.floor(loSum / 0x100000000);
        wLo[i] = loSum >>> 0;
        wHi[i] = (wHi[i - 16] + s0h + wHi[i - 7] + s1h + carry) >>> 0;
      }

      let ah = stateHi[0], al = stateLo[0];
      let bh = stateHi[1], bl = stateLo[1];
      let ch = stateHi[2], cl = stateLo[2];
      let dh = stateHi[3], dl = stateLo[3];
      let eh = stateHi[4], el = stateLo[4];
      let fh = stateHi[5], fl = stateLo[5];
      let gh = stateHi[6], gl = stateLo[6];
      let hh = stateHi[7], hl = stateLo[7];

      for (let i = 0; i < 80; i++) {
        const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
        const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
        const chh = (eh & fh) ^ (~eh & gh);
        const chl = (el & fl) ^ (~el & gl);

        const t1Lo = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K512_LO[i] >>> 0) + (wLo[i] >>> 0);
        const t1Carry = Math.floor(t1Lo / 0x100000000);
        const t1l = t1Lo >>> 0;
        const t1h = (hh + S1h + chh + K512_HI[i] + wHi[i] + t1Carry) >>> 0;

        const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
        const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
        const majh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
        const majl = (al & bl) ^ (al & cl) ^ (bl & cl);

        const t2Lo = (S0l >>> 0) + (majl >>> 0);
        const t2Carry = t2Lo >= 0x100000000 ? 1 : 0;
        const t2l = t2Lo >>> 0;
        const t2h = (S0h + majh + t2Carry) >>> 0;

        hh = gh; hl = gl;
        gh = fh; gl = fl;
        fh = eh; fl = el;

        const newELo = (dl >>> 0) + t1l;
        el = newELo >>> 0;
        eh = (dh + t1h + (newELo >= 0x100000000 ? 1 : 0)) >>> 0;

        dh = ch; dl = cl;
        ch = bh; cl = bl;
        bh = ah; bl = al;

        const newALo = t1l + t2l;
        al = newALo >>> 0;
        ah = (t1h + t2h + (newALo >= 0x100000000 ? 1 : 0)) >>> 0;
      }

      const hi = [ah, bh, ch, dh, eh, fh, gh, hh];
      const lo = [al, bl, cl, dl, el, fl, gl, hl];
      for (let i = 0; i < 8; i++) {
        const s = (stateLo[i] >>> 0) + (lo[i] >>> 0);
        stateLo[i] = s >>> 0;
        stateHi[i] = (stateHi[i] + hi[i] + (s >= 0x100000000 ? 1 : 0)) >>> 0;
      }
    }

    function sha512(message) {
      const len = message.length;
      const paddedLen = Math.ceil((len + 17) / 128) * 128;
      const padded = new Uint8Array(paddedLen);
      const sHi = new Uint32Array(IV512_HI);
      const sLo = new Uint32Array(IV512_LO);

      try {
        padded.set(message);
        padded[len] = 0x80;
        const bitLen = len * 8;
        const dv = new DataView(padded.buffer);
        dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
        dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

        for (let off = 0; off < paddedLen; off += 128) {
          sha512Compress(sHi, sLo, padded, off);
        }

        const out = new Uint8Array(64);
        const odv = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) {
          odv.setUint32(i * 8, sHi[i], false);
          odv.setUint32(i * 8 + 4, sLo[i], false);
        }
        return out;
      } finally {
        wipeBytes(padded);
        wipeBytes(sHi);
        wipeBytes(sLo);
        wipeBytes(wHi);
        wipeBytes(wLo);
      }
    }

    function hmacSha256(keyBytes, messageBytes) {
      const blockSize = 64;
      const hashedKey = keyBytes.length > blockSize ? sha256(keyBytes) : null;
      const k = hashedKey || keyBytes;
      const ipad = new Uint8Array(blockSize + messageBytes.length);
      const opad = new Uint8Array(blockSize + 32);
      let inner = null;

      try {
        for (let i = 0; i < blockSize; i++) {
          const kb = i < k.length ? k[i] : 0;
          ipad[i] = kb ^ 0x36;
          opad[i] = kb ^ 0x5c;
        }
        ipad.set(messageBytes, blockSize);
        inner = sha256(ipad);
        opad.set(inner, blockSize);
        return sha256(opad);
      } finally {
        wipeBytes(hashedKey);
        wipeBytes(ipad);
        wipeBytes(opad);
        wipeBytes(inner);
      }
    }

    // Pre-computes ipad/opad SHA-512 state once for fast 100k PBKDF2-HMAC-SHA512
    function pbkdf2Sha512_64bytes(passwordBytes, saltBytes, iterations) {
      const blockSize = 128;
      const hashedKey = passwordBytes.length > blockSize ? sha512(passwordBytes) : null;
      const k = hashedKey || passwordBytes;
      const ipadBlock = new Uint8Array(blockSize);
      const opadBlock = new Uint8Array(blockSize);
      const iStateHi = new Uint32Array(IV512_HI);
      const iStateLo = new Uint32Array(IV512_LO);
      const oStateHi = new Uint32Array(IV512_HI);
      const oStateLo = new Uint32Array(IV512_LO);
      const scratch = new Uint8Array(128);
      const sHi = new Uint32Array(8);
      const sLo = new Uint32Array(8);
      const saltBlock = new Uint8Array(saltBytes.length + 4);
      const initInner = new Uint8Array(blockSize + saltBlock.length);
      const u = new Uint8Array(64);
      let uInner = null;

      try {
        for (let i = 0; i < blockSize; i++) {
          const kb = i < k.length ? k[i] : 0;
          ipadBlock[i] = kb ^ 0x36;
          opadBlock[i] = kb ^ 0x5c;
        }

        sha512Compress(iStateHi, iStateLo, ipadBlock, 0);
        sha512Compress(oStateHi, oStateLo, opadBlock, 0);

        // Fixed 128-byte scratch block for hashing a 64-byte payload after 128-byte pad
        // Total message length = 128 + 64 = 192 bytes = 1536 bits (0x600)
        scratch[64] = 0x80;
        scratch[126] = 0x06;
        scratch[127] = 0x00;

        function writeStateTo(target) {
          for (let i = 0; i < 8; i++) {
            const j = i * 8;
            target[j] = (sHi[i] >>> 24) & 0xff;
            target[j + 1] = (sHi[i] >>> 16) & 0xff;
            target[j + 2] = (sHi[i] >>> 8) & 0xff;
            target[j + 3] = sHi[i] & 0xff;
            target[j + 4] = (sLo[i] >>> 24) & 0xff;
            target[j + 5] = (sLo[i] >>> 16) & 0xff;
            target[j + 6] = (sLo[i] >>> 8) & 0xff;
            target[j + 7] = sLo[i] & 0xff;
          }
        }

        // First iteration: HMAC(password, salt || INT_32_BE(1))
        saltBlock.set(saltBytes);
        saltBlock[saltBytes.length + 3] = 1;

        initInner.set(ipadBlock);
        initInner.set(saltBlock, blockSize);
        uInner = sha512(initInner);

        scratch.set(uInner, 0);
        sHi.set(oStateHi);
        sLo.set(oStateLo);
        sha512Compress(sHi, sLo, scratch, 0);

        writeStateTo(u);
        const dk = new Uint8Array(u);

        for (let iter = 1; iter < iterations; iter++) {
          // Inner hash: SHA512(ipad || u)
          scratch.set(u, 0);
          sHi.set(iStateHi);
          sLo.set(iStateLo);
          sha512Compress(sHi, sLo, scratch, 0);
          writeStateTo(scratch);

          // Outer hash: SHA512(opad || innerHash)
          sHi.set(oStateHi);
          sLo.set(oStateLo);
          sha512Compress(sHi, sLo, scratch, 0);
          writeStateTo(u);

          for (let b = 0; b < 64; b++) {
            dk[b] ^= u[b];
          }
        }

        return dk;
      } finally {
        wipeBytes(hashedKey);
        wipeBytes(ipadBlock);
        wipeBytes(opadBlock);
        wipeBytes(iStateHi);
        wipeBytes(iStateLo);
        wipeBytes(oStateHi);
        wipeBytes(oStateLo);
        wipeBytes(scratch);
        wipeBytes(sHi);
        wipeBytes(sLo);
        wipeBytes(saltBlock);
        wipeBytes(initInner);
        wipeBytes(uInner);
        wipeBytes(u);
        wipeBytes(wHi);
        wipeBytes(wLo);
      }
    }

    return { sha256, pbkdf2Sha512_64bytes, hmacSha256 };
  })();

  // ---------------------------------------------------------------------------
  // Normalization & Collision-Free Payload Construction
  // ---------------------------------------------------------------------------

  function normalizeWord(word, caseSensitive) {
    const trimmed = String(word == null ? '' : word).normalize('NFC').trim();
    return caseSensitive ? trimmed : trimmed.toLowerCase();
  }

  function normalizeWords(words, caseSensitive) {
    return words.map(function (w) {
      return normalizeWord(w, Boolean(caseSensitive));
    });
  }

  function normalizePin(pin) {
    return String(pin == null ? '' : pin).normalize('NFC').trim();
  }

  // Escapes \, |, and NUL so distinct (words, pin) tuples can never collide across
  // field boundaries while keeping standard words identical to "w1|w2|w3|w4|w5|w6".
  function escapeField(value) {
    return value
      .replace(/\\/g, '\\\\')
      .replace(/\|/g, '\\|')
      .replace(/\u0000/g, '\\0');
  }

  function buildSecretPayload(normalizedWords, rawPin) {
    const base = normalizedWords.map(escapeField).join('|');
    const pin = normalizePin(rawPin);
    return pin.length > 0 ? base + '\u0000pin:' + escapeField(pin) : base;
  }

  // One-way SHA-256 fingerprint for in-memory cache comparison without keeping
  // plaintext seed words or PIN in cache metadata.
  async function computeInputFingerprint(rawWords, options) {
    const opts = options || {};
    const caseSensitive = Boolean(opts.caseSensitive);
    const pin = opts.pin || '';
    const normalized = normalizeWords(rawWords, caseSensitive);
    const tagged =
      CACHE_TAG_PREFIX +
      (caseSensitive ? 'cs1:' : 'cs0:') +
      buildSecretPayload(normalized, pin);
    const bytes = utf8Bytes(tagged);

    try {
      if (hasWebCryptoSubtle()) {
        const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
        const out = new Uint8Array(digest);
        const hex = bytesToHex(out);
        wipeBytes(out);
        return hex;
      }
      const fallbackDigest = FallbackCrypto.sha256(bytes);
      const hex = bytesToHex(fallbackDigest);
      wipeBytes(fallbackDigest);
      return hex;
    } finally {
      wipeBytes(bytes);
    }
  }

  // ---------------------------------------------------------------------------
  // Master Key Derivation (PBKDF2-SHA512, 100,000 iterations)
  // ---------------------------------------------------------------------------

  async function deriveMasterKey(rawWords, options) {
    const opts = options || {};
    const caseSensitive = Boolean(opts.caseSensitive);
    const pin = opts.pin || '';
    // Allow fallback parity testing strictly in Node/CommonJS test suites, never in browser
    const isCommonJsTestEnv = typeof module !== 'undefined' && Boolean(module.exports);
    const forceFallback = Boolean(isCommonJsTestEnv && opts._forceFallback);

    if (!Array.isArray(rawWords) || rawWords.length !== 6) {
      throw new Error('Exactly 6 words are required.');
    }

    const normalized = normalizeWords(rawWords, caseSensitive);
    if (normalized.some(function (w) { return w.length === 0; })) {
      throw new Error('All 6 words must contain at least one character.');
    }

    const payload = buildSecretPayload(normalized, pin);
    const secretBytes = utf8Bytes(payload);
    const saltBytes = utf8Bytes(STATIC_SALT);

    try {
      if (!forceFallback && hasWebCryptoSubtle()) {
        const subtle = globalThis.crypto.subtle;
        const baseKey = await subtle.importKey(
          'raw',
          secretBytes,
          { name: 'PBKDF2' },
          false,
          ['deriveBits']
        );

        const derivedBuffer = await subtle.deriveBits(
          {
            name: 'PBKDF2',
            salt: saltBytes,
            iterations: PBKDF2_ITERATIONS,
            hash: 'SHA-512'
          },
          baseKey,
          512
        );

        const hmacKey = await subtle.importKey(
          'raw',
          derivedBuffer,
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign']
        );

        wipeBytes(new Uint8Array(derivedBuffer));

        return {
          mode: 'webcrypto',
          hmacKey: hmacKey,
          rawKey: null,
          wipe: function () {
            this.hmacKey = null;
          }
        };
      }

      // Fallback strictly when Web Crypto subtle is unavailable
      const masterBytes = FallbackCrypto.pbkdf2Sha512_64bytes(
        secretBytes,
        saltBytes,
        PBKDF2_ITERATIONS
      );

      return {
        mode: 'fallback',
        hmacKey: null,
        rawKey: masterBytes,
        wipe: function () {
          wipeBytes(this.rawKey);
          this.rawKey = null;
        }
      };
    } finally {
      wipeBytes(secretBytes);
    }
  }

  // ---------------------------------------------------------------------------
  // Per-Slot HMAC-SHA256 Deterministic Byte Stream & Password Mapping
  // ---------------------------------------------------------------------------

  async function hmacSignSlot(masterHandle, message) {
    if (
      !masterHandle ||
      (masterHandle.mode === 'webcrypto' && !masterHandle.hmacKey) ||
      (masterHandle.mode === 'fallback' && !masterHandle.rawKey)
    ) {
      throw new Error('Master cryptographic key is missing or has been wiped.');
    }

    const msgBytes = utf8Bytes(message);
    if (masterHandle.mode === 'webcrypto') {
      const sig = await globalThis.crypto.subtle.sign('HMAC', masterHandle.hmacKey, msgBytes);
      return new Uint8Array(sig);
    }
    return FallbackCrypto.hmacSha256(masterHandle.rawKey, msgBytes);
  }

  function createSlotStream(masterHandle, slotIndex) {
    if (!Number.isInteger(slotIndex) || slotIndex < 1) {
      throw new RangeError('Slot index must be a positive integer.');
    }

    let blockCounter = 0;
    let buffer = null;
    let offset = 0;

    async function nextByte() {
      if (!buffer || offset >= buffer.length) {
        wipeBytes(buffer);
        const label = blockCounter === 0
          ? 'slot-' + slotIndex
          : 'slot-' + slotIndex + ':' + blockCounter;
        buffer = await hmacSignSlot(masterHandle, label);
        offset = 0;
        blockCounter += 1;
      }
      return buffer[offset++];
    }

    // Unbiased uint16 rejection sampling eliminates modulo bias completely
    async function nextInt(max) {
      if (!Number.isInteger(max) || max < 1 || max > 65536) {
        throw new RangeError('Random integer bound must be an integer between 1 and 65536.');
      }
      if (max === 1) return 0;
      const limit = Math.floor(65536 / max) * max;
      while (true) {
        const hi = await nextByte();
        const lo = await nextByte();
        const val = (hi << 8) | lo;
        if (val < limit) {
          return val % max;
        }
      }
    }

    function wipe() {
      wipeBytes(buffer);
      buffer = null;
      offset = 0;
    }

    return { nextInt: nextInt, wipe: wipe };
  }

  function getEnabledCharSets(format) {
    const sets = [];
    for (let i = 0; i < CHARSET_ORDER.length; i++) {
      const key = CHARSET_ORDER[i];
      if (format[key]) {
        sets.push(CHARSETS[key]);
      }
    }
    if (sets.length === 0) {
      throw new Error('At least one character set must be enabled.');
    }
    return sets;
  }

  async function deriveSlotPassword(masterHandle, slotIndex, format) {
    const length = Number(format.length);
    if (!Number.isInteger(length) || length < 4 || length > 128) {
      throw new Error('Invalid password length.');
    }

    const enabledSets = getEnabledCharSets(format);
    const combinedPool = enabledSets.join('');
    const stream = createSlotStream(masterHandle, slotIndex);

    try {
      const chars = [];

      // Guarantee at least one character from each enabled character set
      for (let i = 0; i < enabledSets.length; i++) {
        const set = enabledSets[i];
        const idx = await stream.nextInt(set.length);
        chars.push(set.charAt(idx));
      }

      // Fill remaining characters uniformly from the full enabled pool
      while (chars.length < length) {
        const idx = await stream.nextInt(combinedPool.length);
        chars.push(combinedPool.charAt(idx));
      }

      // Deterministic Fisher-Yates shuffle so guaranteed characters are uniformly placed
      for (let i = chars.length - 1; i > 0; i--) {
        const j = await stream.nextInt(i + 1);
        const tmp = chars[i];
        chars[i] = chars[j];
        chars[j] = tmp;
      }

      return chars.join('');
    } finally {
      stream.wipe();
    }
  }

  async function deriveAllSlotPasswords(masterHandle, format) {
    const tasks = [];
    for (let slot = 1; slot <= SLOT_COUNT; slot++) {
      tasks.push(deriveSlotPassword(masterHandle, slot, format));
    }
    return Promise.all(tasks);
  }

  async function generatePasswords(rawWords, options) {
    const opts = options || {};
    const masterHandle = await deriveMasterKey(rawWords, opts);
    try {
      const passwords = await deriveAllSlotPasswords(masterHandle, opts);
      return {
        passwords: passwords,
        mode: masterHandle.mode
      };
    } finally {
      masterHandle.wipe();
    }
  }

  // ---------------------------------------------------------------------------
  // Entropy / Strength Meter (Output Keyspace Entropy)
  // ---------------------------------------------------------------------------

  function calculateEntropy(length, format) {
    let poolSize = 0;
    for (let i = 0; i < CHARSET_ORDER.length; i++) {
      const key = CHARSET_ORDER[i];
      if (format[key]) {
        poolSize += CHARSETS[key].length;
      }
    }

    const exactBits = poolSize > 1 ? length * Math.log2(poolSize) : 0;
    const bits = Math.round(exactBits);

    let tier = 'weak';
    let label = 'Weak';
    if (bits >= 120) {
      tier = 'fortress';
      label = 'Uncrackable';
    } else if (bits >= 80) {
      tier = 'uncrackable';
      label = 'Uncrackable';
    } else if (bits >= 60) {
      tier = 'strong';
      label = 'Strong';
    } else if (bits >= 45) {
      tier = 'moderate';
      label = 'Moderate';
    }

    const percent = Math.max(8, Math.min(100, Math.round((exactBits / 140) * 100)));

    return {
      bits: bits,
      exactBits: exactBits,
      poolSize: poolSize,
      tier: tier,
      label: label,
      percent: percent
    };
  }

  const api = Object.freeze({
    STATIC_SALT: STATIC_SALT,
    PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
    SLOT_COUNT: SLOT_COUNT,
    ALLOWED_LENGTHS: ALLOWED_LENGTHS,
    CHARSETS: CHARSETS,
    hasWebCryptoSubtle: hasWebCryptoSubtle,
    normalizeWord: normalizeWord,
    normalizeWords: normalizeWords,
    computeInputFingerprint: computeInputFingerprint,
    deriveMasterKey: deriveMasterKey,
    deriveAllSlotPasswords: deriveAllSlotPasswords,
    generatePasswords: generatePasswords,
    calculateEntropy: calculateEntropy
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.DynamicHatsCrypto = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
