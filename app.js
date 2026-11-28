/**
 * Dynamic Hats — Client-Side UI Controller
 * Zero Storage • Zero Outbound Requests • Zero innerHTML Sinks • Pure In-Memory State
 */
(function () {
  'use strict';

  const Crypto = window.DynamicHatsCrypto;
  const Splash = window.DynamicHatsSplash;
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const DEFAULT_SLOT_LABELS = Object.freeze([
    'Primary / Banking',
    'Email',
    'Social',
    'Cloud & Storage',
    'Work & Dev',
    'Shopping',
    'Finance & Crypto',
    'Entertainment',
    'Travel & Utilities',
    'Recovery / Backup'
  ]);

  const ALLOWED_LENGTHS = Crypto.ALLOWED_LENGTHS;

  // Pure DOM SVG factory (uses createElementNS exclusively; no HTML string injection)
  function createSvgIcon(kind) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    function add(tag, attrs) {
      const el = document.createElementNS(SVG_NS, tag);
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i++) {
        el.setAttribute(keys[i], attrs[keys[i]]);
      }
      svg.appendChild(el);
    }

    if (kind === 'eye-open') {
      svg.setAttribute('class', 'icon-sm');
      svg.setAttribute('stroke-width', '2');
      add('path', { d: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z' });
      add('circle', { cx: '12', cy: '12', r: '3' });
    } else if (kind === 'eye-closed') {
      svg.setAttribute('class', 'icon-sm');
      svg.setAttribute('stroke-width', '2');
      add('path', { d: 'M9.88 9.88a3 3 0 1 0 4.24 4.24' });
      add('path', { d: 'M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68' });
      add('path', { d: 'M6.61 6.61A13.53 13.53 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61' });
      add('line', { x1: '2', y1: '2', x2: '22', y2: '22' });
    } else if (kind === 'copy') {
      svg.setAttribute('class', 'icon-xs');
      svg.setAttribute('stroke-width', '2');
      add('rect', { x: '9', y: '9', width: '13', height: '13', rx: '2', ry: '2' });
      add('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' });
    } else if (kind === 'check') {
      svg.setAttribute('class', 'icon-xs');
      svg.setAttribute('stroke-width', '2.5');
      add('polyline', { points: '20 6 9 17 4 12' });
    } else if (kind === 'edit') {
      svg.setAttribute('class', 'slot-edit-hint');
      svg.setAttribute('stroke-width', '2');
      add('path', { d: 'M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z' });
    }

    return svg;
  }

  function setCopyButtonVisual(button, copied) {
    const label = document.createElement('span');
    label.textContent = copied ? 'Copied!' : 'Copy';
    button.replaceChildren(createSvgIcon(copied ? 'check' : 'copy'), label);
  }

  // Strictly ephemeral in-memory state (wiped on refresh, unload, or Wipe Memory)
  const state = {
    caseSensitive: false,
    format: {
      length: 16,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true
    },
    slotLabels: DEFAULT_SLOT_LABELS.slice(),
    passwords: [],
    revealedSlots: new Array(Crypto.SLOT_COUNT).fill(false),
    masterCache: {
      fingerprint: null, // One-way SHA-256 tag only; never holds plaintext words or PIN
      handle: null
    },
    derivationJobId: 0,
    debounceTimer: null,
    copyTimers: new Array(Crypto.SLOT_COUNT).fill(null),
    clipboardClearTimer: null,
    clipboardCountdownInterval: null,
    clipboardRemainingSec: 0,
    clipboardHasSecret: false,
    pendingFocusClipboardClear: false,
    guardNoteTimer: null,
    toastTimer: null
  };

  const dom = {};

  function cacheDom() {
    dom.wordInputs = [
      document.getElementById('word-1'),
      document.getElementById('word-2'),
      document.getElementById('word-3'),
      document.getElementById('word-4'),
      document.getElementById('word-5'),
      document.getElementById('word-6')
    ];
    dom.wordFields = Array.from(document.querySelectorAll('.word-field'));
    dom.eyeButtons = Array.from(document.querySelectorAll('.eye-btn'));
    dom.eyeButtonsByTarget = new Map();
    dom.eyeButtons.forEach(function (btn) {
      const targetId = btn.getAttribute('data-target');
      if (targetId) {
        dom.eyeButtonsByTarget.set(targetId, btn);
      }
    });

    dom.toggleAllWordsBtn = document.getElementById('toggle-all-words-btn');
    dom.toggleAllWordsLabel = document.getElementById('toggle-all-words-label');
    dom.caseSensitiveToggle = document.getElementById('case-sensitive-toggle');
    dom.normalizationHint = document.getElementById('normalization-hint');
    dom.wordProgressText = document.getElementById('word-progress-text');
    dom.wordProgressSegments = document.getElementById('word-progress-segments');
    dom.segmentNodes = Array.from(dom.wordProgressSegments.querySelectorAll('.segment'));
    dom.derivationIndicator = document.getElementById('derivation-indicator');

    dom.pinDrawerToggle = document.getElementById('pin-drawer-toggle');
    dom.pinDrawerPanel = document.getElementById('pin-drawer-panel');
    dom.pinActivePill = document.getElementById('pin-active-pill');
    dom.secretPinInput = document.getElementById('secret-pin');

    dom.lengthSlider = document.getElementById('length-slider');
    dom.lengthReadout = document.getElementById('length-readout');
    dom.lengthPills = Array.from(document.querySelectorAll('.length-pill'));
    dom.charsetChips = Array.from(document.querySelectorAll('.charset-chip'));
    dom.charsetGuardNote = document.getElementById('charset-guard-note');
    dom.presetCodeBadge = document.getElementById('preset-code-badge');
    dom.entropyReadout = document.getElementById('entropy-readout');
    dom.entropyBar = document.getElementById('entropy-bar');

    dom.autoClearToggle = document.getElementById('autoclear-clipboard-toggle');
    dom.clipboardCountdown = document.getElementById('clipboard-countdown');
    dom.toggleAllPasswordsBtn = document.getElementById('toggle-all-passwords-btn');
    dom.toggleAllPasswordsLabel = document.getElementById('toggle-all-passwords-label');
    dom.vaultLockedState = document.getElementById('vault-locked-state');
    dom.lockedProgressCopy = document.getElementById('locked-progress-copy');
    dom.passwordsGrid = document.getElementById('passwords-grid');

    dom.howItWorksBtn = document.getElementById('how-it-works-btn');
    dom.howItWorksPanel = document.getElementById('how-it-works-panel');
    dom.installAppBtn = document.getElementById('install-app-btn');
    dom.wipeMemoryBtn = document.getElementById('wipe-memory-btn');
    dom.replaySplashBtn = document.getElementById('replay-splash-btn');
    dom.cryptoEngineStatus = document.getElementById('crypto-engine-status');
    dom.toastBanner = document.getElementById('toast-banner');
  }

  // ---------------------------------------------------------------------------
  // Toast & Notifications
  // ---------------------------------------------------------------------------

  function showToast(message) {
    if (!dom.toastBanner) return;
    if (state.toastTimer) {
      clearTimeout(state.toastTimer);
    }
    dom.toastBanner.textContent = message;
    dom.toastBanner.classList.remove('hidden');
    state.toastTimer = setTimeout(function () {
      dom.toastBanner.classList.add('hidden');
      state.toastTimer = null;
    }, 2400);
  }

  // ---------------------------------------------------------------------------
  // Eye Visibility Toggles (Individual & Master)
  // ---------------------------------------------------------------------------

  function setInputEyeButtonState(button, isVisible) {
    const targetId = button.getAttribute('data-target');
    const isPin = targetId === 'secret-pin';
    const indexMatch = targetId ? targetId.match(/word-(\d+)/) : null;
    const labelName = isPin ? 'Secret PIN' : 'Word ' + (indexMatch ? indexMatch[1] : '');

    button.replaceChildren(createSvgIcon(isVisible ? 'eye-closed' : 'eye-open'));
    button.setAttribute('aria-pressed', String(isVisible));
    button.setAttribute('aria-label', (isVisible ? 'Hide ' : 'Show ') + labelName);
  }

  function syncMasterWordVisibilityButton() {
    const allVisible = dom.wordInputs.every(function (input) {
      return input.type === 'text';
    });
    dom.toggleAllWordsBtn.setAttribute('aria-pressed', String(allVisible));
    dom.toggleAllWordsLabel.textContent = allVisible ? 'Hide All Words' : 'Show All Words';

    const showIcon = dom.toggleAllWordsBtn.querySelector('.eye-icon-show');
    const hideIcon = dom.toggleAllWordsBtn.querySelector('.eye-icon-hide');
    if (showIcon && hideIcon) {
      showIcon.classList.toggle('hidden', allVisible);
      hideIcon.classList.toggle('hidden', !allVisible);
    }
  }

  function initEyeButtons() {
    dom.eyeButtons.forEach(function (btn) {
      setInputEyeButtonState(btn, false);
      btn.addEventListener('click', function () {
        const targetId = btn.getAttribute('data-target');
        const input = document.getElementById(targetId);
        if (!input) return;

        const nowVisible = input.type === 'password';
        input.type = nowVisible ? 'text' : 'password';
        setInputEyeButtonState(btn, nowVisible);

        if (targetId !== 'secret-pin') {
          syncMasterWordVisibilityButton();
        }
      });
    });

    dom.toggleAllWordsBtn.addEventListener('click', function () {
      const currentlyAllVisible = dom.wordInputs.every(function (input) {
        return input.type === 'text';
      });
      const nextVisible = !currentlyAllVisible;

      dom.wordInputs.forEach(function (input) {
        input.type = nextVisible ? 'text' : 'password';
        const btn = dom.eyeButtonsByTarget.get(input.id);
        if (btn) {
          setInputEyeButtonState(btn, nextVisible);
        }
      });
      syncMasterWordVisibilityButton();
    });
  }

  // ---------------------------------------------------------------------------
  // Seed Inputs, Progress & Optional PIN Drawer
  // ---------------------------------------------------------------------------

  function getRawWords() {
    return dom.wordInputs.map(function (input) {
      return input.value;
    });
  }

  function updateSeedProgressUI() {
    const rawWords = getRawWords();
    let filledCount = 0;

    rawWords.forEach(function (val, idx) {
      const filled = val.trim().length > 0;
      if (filled) filledCount += 1;
      dom.wordFields[idx].classList.toggle('is-filled', filled);
      dom.segmentNodes[idx].classList.toggle('filled', filled);
    });

    const isReady = filledCount === 6;
    dom.wordProgressSegments.classList.toggle('all-ready', isReady);
    dom.wordProgressText.classList.toggle('ready', isReady);
    dom.wordProgressText.textContent = isReady
      ? '6/6 words • Ready'
      : filledCount + '/6 words entered';

    const remaining = 6 - filledCount;
    if (!isReady) {
      dom.lockedProgressCopy.textContent =
        'Enter ' +
        remaining +
        ' more ' +
        (remaining === 1 ? 'word' : 'words') +
        ' above (' +
        filledCount +
        '/6 entered) to derive your 10 unique deterministic passwords locally via Web Crypto.';
    }

    const pinActive = dom.secretPinInput.value.trim().length > 0;
    dom.pinActivePill.classList.toggle('hidden', !pinActive);

    return isReady;
  }

  function initSeedControls() {
    dom.wordInputs.forEach(function (input, idx) {
      input.addEventListener('input', function () {
        const ready = updateSeedProgressUI();
        scheduleDerivation(ready, 160);
      });

      input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && idx < dom.wordInputs.length - 1) {
          e.preventDefault();
          dom.wordInputs[idx + 1].focus();
        }
      });
    });

    dom.caseSensitiveToggle.addEventListener('change', function () {
      state.caseSensitive = dom.caseSensitiveToggle.checked;
      dom.normalizationHint.textContent = state.caseSensitive
        ? 'Exact capitalization preserved'
        : 'Trimmed & lowercased automatically';
      const ready = updateSeedProgressUI();
      scheduleDerivation(ready, 0);
    });

    dom.pinDrawerToggle.addEventListener('click', function () {
      const expanded = dom.pinDrawerToggle.getAttribute('aria-expanded') === 'true';
      dom.pinDrawerToggle.setAttribute('aria-expanded', String(!expanded));
      dom.pinDrawerPanel.classList.toggle('hidden', expanded);
      if (!expanded) {
        dom.secretPinInput.focus();
      }
    });

    dom.secretPinInput.addEventListener('input', function () {
      const ready = updateSeedProgressUI();
      scheduleDerivation(ready, 180);
    });
  }

  // ---------------------------------------------------------------------------
  // Format Controls & Entropy Meter
  // ---------------------------------------------------------------------------

  function updateFormatAndEntropyUI() {
    const fmt = state.format;
    const lengthIdx = ALLOWED_LENGTHS.indexOf(fmt.length);
    if (lengthIdx !== -1) {
      dom.lengthSlider.value = String(lengthIdx);
    }

    dom.lengthReadout.textContent = fmt.length + ' characters';

    dom.lengthPills.forEach(function (pill) {
      const pillLen = Number(pill.getAttribute('data-length'));
      const active = pillLen === fmt.length;
      pill.classList.toggle('active', active);
      pill.setAttribute('aria-pressed', String(active));
    });

    dom.charsetChips.forEach(function (chip) {
      const key = chip.getAttribute('data-charset');
      const active = Boolean(fmt[key]);
      chip.classList.toggle('active', active);
      chip.setAttribute('aria-pressed', String(active));
    });

    const parts = [];
    if (fmt.uppercase) parts.push('A-Z');
    if (fmt.lowercase) parts.push('a-z');
    if (fmt.numbers) parts.push('0-9');
    if (fmt.symbols) parts.push('!@#');
    dom.presetCodeBadge.textContent = fmt.length + '-char • ' + parts.join(' ');

    const entropy = Crypto.calculateEntropy(fmt.length, fmt);
    const tierClass = 'tier-' + entropy.tier;

    dom.entropyReadout.className = 'entropy-readout ' + tierClass;
    dom.entropyReadout.textContent = entropy.bits + ' bits • ' + entropy.label;
    dom.entropyReadout.title =
      'Output keyspace: ' +
      entropy.poolSize +
      '-character pool. Real-world security also depends on picking 6 unpredictable seed words.';

    dom.entropyBar.className = 'entropy-progress ' + tierClass;
    dom.entropyBar.value = entropy.percent;
  }

  function flashCharsetGuardNotice() {
    if (state.guardNoteTimer) {
      clearTimeout(state.guardNoteTimer);
    }
    dom.charsetGuardNote.textContent = 'Keep at least one character set enabled';
    dom.charsetGuardNote.classList.add('warning');
    state.guardNoteTimer = setTimeout(function () {
      dom.charsetGuardNote.textContent = 'Guarantees ≥1 from each enabled set';
      dom.charsetGuardNote.classList.remove('warning');
      state.guardNoteTimer = null;
    }, 2000);
  }

  function initFormatControls() {
    dom.lengthSlider.addEventListener('input', function () {
      const idx = Number(dom.lengthSlider.value);
      const nextLen = ALLOWED_LENGTHS[idx] || 16;
      if (state.format.length !== nextLen) {
        state.format.length = nextLen;
        updateFormatAndEntropyUI();
        scheduleDerivation(updateSeedProgressUI(), 0);
      }
    });

    dom.lengthPills.forEach(function (pill) {
      pill.addEventListener('click', function () {
        const nextLen = Number(pill.getAttribute('data-length'));
        if (state.format.length !== nextLen) {
          state.format.length = nextLen;
          updateFormatAndEntropyUI();
          scheduleDerivation(updateSeedProgressUI(), 0);
        }
      });
    });

    dom.charsetChips.forEach(function (chip) {
      chip.addEventListener('click', function () {
        const key = chip.getAttribute('data-charset');
        const enabledCount =
          (state.format.uppercase ? 1 : 0) +
          (state.format.lowercase ? 1 : 0) +
          (state.format.numbers ? 1 : 0) +
          (state.format.symbols ? 1 : 0);

        if (state.format[key] && enabledCount <= 1) {
          flashCharsetGuardNotice();
          return;
        }

        state.format[key] = !state.format[key];
        updateFormatAndEntropyUI();
        scheduleDerivation(updateSeedProgressUI(), 0);
      });
    });

    updateFormatAndEntropyUI();
  }

  // ---------------------------------------------------------------------------
  // 10-Password Output Cards & Clipboard Auto-Clear
  // ---------------------------------------------------------------------------

  const slotCardRefs = [];

  function buildPasswordCardsOnce() {
    dom.passwordsGrid.replaceChildren();
    slotCardRefs.length = 0;

    for (let i = 0; i < Crypto.SLOT_COUNT; i++) {
      const slotNum = i + 1;
      const slotPadded = String(slotNum).padStart(2, '0');

      const card = document.createElement('article');
      card.className = 'slot-card';
      card.setAttribute('data-slot', String(slotNum));

      // Top row: slot badge + editable in-memory label
      const topRow = document.createElement('div');
      topRow.className = 'slot-top-row';

      const badge = document.createElement('span');
      badge.className = 'slot-badge';
      badge.textContent = 'Slot ' + slotPadded;

      const labelWrap = document.createElement('div');
      labelWrap.className = 'slot-label-wrap';

      const labelInput = document.createElement('input');
      labelInput.type = 'text';
      labelInput.className = 'slot-label-input';
      labelInput.value = state.slotLabels[i];
      labelInput.maxLength = 42;
      labelInput.setAttribute('aria-label', 'Editable label for Slot ' + slotPadded);
      labelInput.setAttribute('autocomplete', 'off');
      labelInput.setAttribute('spellcheck', 'false');
      labelInput.placeholder = 'Add label (in-memory only)…';
      labelInput.addEventListener('input', function () {
        state.slotLabels[i] = labelInput.value;
      });

      labelWrap.appendChild(labelInput);
      labelWrap.appendChild(createSvgIcon('edit'));

      topRow.appendChild(badge);
      topRow.appendChild(labelWrap);

      // Bottom row: clickable password box + reveal eye + copy button
      const bottomRow = document.createElement('div');
      bottomRow.className = 'slot-bottom-row';

      const pwBtn = document.createElement('button');
      pwBtn.type = 'button';
      pwBtn.className = 'password-display-btn is-masked';
      pwBtn.title = 'Click to copy Slot ' + slotPadded + ' password';
      pwBtn.setAttribute('aria-label', 'Copy Slot ' + slotPadded + ' password');
      pwBtn.addEventListener('click', function () {
        copySlotPassword(i);
      });

      const revealBtn = document.createElement('button');
      revealBtn.type = 'button';
      revealBtn.className = 'slot-icon-btn';
      revealBtn.replaceChildren(createSvgIcon('eye-open'));
      revealBtn.setAttribute('aria-pressed', 'false');
      revealBtn.setAttribute('aria-label', 'Reveal Slot ' + slotPadded + ' password');
      revealBtn.title = 'Reveal or mask password';
      revealBtn.addEventListener('click', function () {
        state.revealedSlots[i] = !state.revealedSlots[i];
        renderSlotPasswordContent(i);
        syncMasterPasswordVisibilityButton();
      });

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'copy-btn';
      setCopyButtonVisual(copyBtn, false);
      copyBtn.setAttribute('aria-label', 'Copy Slot ' + slotPadded + ' password');
      copyBtn.addEventListener('click', function () {
        copySlotPassword(i);
      });

      bottomRow.appendChild(pwBtn);
      bottomRow.appendChild(revealBtn);
      bottomRow.appendChild(copyBtn);

      card.appendChild(topRow);
      card.appendChild(bottomRow);
      dom.passwordsGrid.appendChild(card);

      slotCardRefs.push({
        card: card,
        labelInput: labelInput,
        pwBtn: pwBtn,
        revealBtn: revealBtn,
        copyBtn: copyBtn
      });
    }
  }

  function renderSyntaxColoredPassword(container, password) {
    const frag = document.createDocumentFragment();
    for (let i = 0; i < password.length; i++) {
      const ch = password.charAt(i);
      const span = document.createElement('span');
      if (ch >= '0' && ch <= '9') {
        span.className = 'pw-char-digit';
      } else if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
        span.className = 'pw-char-alpha';
      } else {
        span.className = 'pw-char-symbol';
      }
      span.textContent = ch;
      frag.appendChild(span);
    }
    container.replaceChildren(frag);
  }

  function renderSlotPasswordContent(index) {
    const ref = slotCardRefs[index];
    const pw = state.passwords[index] || '';
    const revealed = Boolean(state.revealedSlots[index]);
    const slotPadded = String(index + 1).padStart(2, '0');

    ref.pwBtn.classList.toggle('is-masked', !revealed);
    ref.revealBtn.replaceChildren(createSvgIcon(revealed ? 'eye-closed' : 'eye-open'));
    ref.revealBtn.setAttribute('aria-pressed', String(revealed));
    ref.revealBtn.setAttribute(
      'aria-label',
      (revealed ? 'Mask ' : 'Reveal ') + 'Slot ' + slotPadded + ' password'
    );

    if (!pw) {
      ref.pwBtn.replaceChildren();
      return;
    }

    if (revealed) {
      renderSyntaxColoredPassword(ref.pwBtn, pw);
    } else {
      const dots = document.createElement('span');
      dots.className = 'pw-masked-dots';
      dots.textContent = '•'.repeat(Math.min(pw.length, 24));
      ref.pwBtn.replaceChildren(dots);
    }
  }

  function syncMasterPasswordVisibilityButton() {
    const hasPasswords = state.passwords.length === Crypto.SLOT_COUNT;
    dom.toggleAllPasswordsBtn.disabled = !hasPasswords;

    const allRevealed =
      hasPasswords &&
      state.revealedSlots.every(function (v) {
        return v === true;
      });

    dom.toggleAllPasswordsBtn.setAttribute('aria-pressed', String(allRevealed));
    dom.toggleAllPasswordsLabel.textContent = allRevealed ? 'Mask All' : 'Reveal All';

    const showIcon = dom.toggleAllPasswordsBtn.querySelector('.pw-eye-show');
    const hideIcon = dom.toggleAllPasswordsBtn.querySelector('.pw-eye-hide');
    if (showIcon && hideIcon) {
      showIcon.classList.toggle('hidden', allRevealed);
      hideIcon.classList.toggle('hidden', !allRevealed);
    }
  }

  async function writeTextToClipboard(text, isClearOp) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_err) {
        // Fall through to execCommand fallback
      }
    }

    try {
      const ta = document.createElement('textarea');
      // Browsers ignore execCommand('copy') on empty selections; overwrite with a single space on fallback clear
      ta.value = isClearOp && text === '' ? ' ' : text;
      ta.className = 'clipboard-fallback-ta';
      ta.setAttribute('readonly', '');
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.value = '';
      document.body.removeChild(ta);
      return ok;
    } catch (_err2) {
      return false;
    }
  }

  function cancelClipboardAutoClear() {
    if (state.clipboardClearTimer) {
      clearTimeout(state.clipboardClearTimer);
      state.clipboardClearTimer = null;
    }
    if (state.clipboardCountdownInterval) {
      clearInterval(state.clipboardCountdownInterval);
      state.clipboardCountdownInterval = null;
    }
    state.clipboardRemainingSec = 0;
    state.pendingFocusClipboardClear = false;
    dom.clipboardCountdown.textContent = '';
    dom.clipboardCountdown.classList.add('hidden');
  }

  async function executeClipboardClear(silent) {
    cancelClipboardAutoClear();
    if (!state.clipboardHasSecret) return;

    const cleared = await writeTextToClipboard('', true);
    if (cleared) {
      state.clipboardHasSecret = false;
      if (!silent) {
        showToast('Clipboard cleared for security.');
      }
    } else {
      state.pendingFocusClipboardClear = true;
    }
  }

  function scheduleClipboardAutoClear() {
    cancelClipboardAutoClear();
    if (!dom.autoClearToggle.checked) return;

    state.clipboardRemainingSec = 30;
    dom.clipboardCountdown.textContent = 'Clears in 30s';
    dom.clipboardCountdown.classList.remove('hidden');

    state.clipboardCountdownInterval = setInterval(function () {
      state.clipboardRemainingSec -= 1;
      if (state.clipboardRemainingSec > 0) {
        dom.clipboardCountdown.textContent = 'Clears in ' + state.clipboardRemainingSec + 's';
      }
    }, 1000);

    state.clipboardClearTimer = setTimeout(function () {
      executeClipboardClear(false);
    }, 30000);
  }

  async function copySlotPassword(index) {
    const pw = state.passwords[index];
    if (!pw) return;

    const ok = await writeTextToClipboard(pw, false);
    if (!ok) {
      showToast('Clipboard access was blocked by the browser.');
      return;
    }

    state.clipboardHasSecret = true;
    scheduleClipboardAutoClear();

    const ref = slotCardRefs[index];
    if (state.copyTimers[index]) {
      clearTimeout(state.copyTimers[index]);
    }

    ref.card.classList.add('is-copied');
    ref.copyBtn.classList.add('copied');
    setCopyButtonVisual(ref.copyBtn, true);

    state.copyTimers[index] = setTimeout(function () {
      ref.card.classList.remove('is-copied');
      ref.copyBtn.classList.remove('copied');
      setCopyButtonVisual(ref.copyBtn, false);
      state.copyTimers[index] = null;
    }, 1500);
  }

  function initOutputControls() {
    buildPasswordCardsOnce();

    dom.toggleAllPasswordsBtn.addEventListener('click', function () {
      if (state.passwords.length !== Crypto.SLOT_COUNT) return;
      const allRevealed = state.revealedSlots.every(function (v) {
        return v === true;
      });
      const nextState = !allRevealed;
      for (let i = 0; i < Crypto.SLOT_COUNT; i++) {
        state.revealedSlots[i] = nextState;
        renderSlotPasswordContent(i);
      }
      syncMasterPasswordVisibilityButton();
    });

    dom.autoClearToggle.addEventListener('change', function () {
      if (!dom.autoClearToggle.checked) {
        cancelClipboardAutoClear();
      } else if (state.clipboardHasSecret) {
        scheduleClipboardAutoClear();
      }
    });

    window.addEventListener('focus', function () {
      if (state.pendingFocusClipboardClear && state.clipboardHasSecret) {
        executeClipboardClear(false);
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Cryptographic Derivation Pipeline (PBKDF2-SHA512 + HMAC-SHA256)
  // ---------------------------------------------------------------------------

  function wipeMasterCache() {
    if (state.masterCache.handle) {
      state.masterCache.handle.wipe();
      state.masterCache.handle = null;
    }
    state.masterCache.fingerprint = null;
  }

  function hideGeneratedPasswords() {
    state.passwords = [];
    for (let i = 0; i < Crypto.SLOT_COUNT; i++) {
      renderSlotPasswordContent(i);
    }
    dom.passwordsGrid.classList.add('hidden');
    dom.vaultLockedState.classList.remove('hidden');
    dom.derivationIndicator.classList.add('hidden');
    syncMasterPasswordVisibilityButton();
  }

  function scheduleDerivation(isReady, delayMs) {
    if (state.debounceTimer) {
      clearTimeout(state.debounceTimer);
      state.debounceTimer = null;
    }

    state.derivationJobId += 1;

    if (!isReady) {
      wipeMasterCache();
      hideGeneratedPasswords();
      return;
    }

    if (delayMs > 0) {
      dom.derivationIndicator.classList.remove('hidden');
      state.debounceTimer = setTimeout(function () {
        state.debounceTimer = null;
        runDerivation();
      }, delayMs);
    } else {
      runDerivation();
    }
  }

  async function runDerivation() {
    const jobId = ++state.derivationJobId;
    const rawWords = getRawWords();
    const pin = dom.secretPinInput.value;
    const caseSensitive = state.caseSensitive;
    const formatSnapshot = Object.assign({}, state.format);

    const normalized = Crypto.normalizeWords(rawWords, caseSensitive);
    if (normalized.some(function (w) { return w.length === 0; })) {
      wipeMasterCache();
      hideGeneratedPasswords();
      return;
    }

    dom.derivationIndicator.classList.remove('hidden');

    try {
      const fingerprint = await Crypto.computeInputFingerprint(rawWords, {
        caseSensitive: caseSensitive,
        pin: pin
      });

      if (jobId !== state.derivationJobId) {
        return;
      }

      let handle = state.masterCache.handle;

      if (!handle || state.masterCache.fingerprint !== fingerprint) {
        const nextHandle = await Crypto.deriveMasterKey(rawWords, {
          caseSensitive: caseSensitive,
          pin: pin
        });

        if (jobId !== state.derivationJobId) {
          nextHandle.wipe();
          return;
        }

        wipeMasterCache();
        state.masterCache.fingerprint = fingerprint;
        state.masterCache.handle = nextHandle;
        handle = nextHandle;
      }

      const passwords = await Crypto.deriveAllSlotPasswords(handle, formatSnapshot);

      if (jobId !== state.derivationJobId) {
        return;
      }

      state.passwords = passwords;

      if (dom.cryptoEngineStatus) {
        dom.cryptoEngineStatus.textContent =
          handle.mode === 'webcrypto'
            ? 'Native Web Crypto API Active'
            : 'Offline RFC Fallback Engine Active';
      }

      dom.vaultLockedState.classList.add('hidden');
      dom.passwordsGrid.classList.remove('hidden');

      for (let i = 0; i < Crypto.SLOT_COUNT; i++) {
        renderSlotPasswordContent(i);
      }

      syncMasterPasswordVisibilityButton();
    } catch (err) {
      if (jobId === state.derivationJobId) {
        showToast('Cryptographic error: ' + (err && err.message ? err.message : 'Unable to derive keys.'));
      }
    } finally {
      if (jobId === state.derivationJobId) {
        dom.derivationIndicator.classList.add('hidden');
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Clear & Wipe Memory + Accordion + Splash Replay
  // ---------------------------------------------------------------------------

  function clearAndWipeMemory(silent) {
    if (state.debounceTimer) {
      clearTimeout(state.debounceTimer);
      state.debounceTimer = null;
    }
    state.derivationJobId += 1;

    wipeMasterCache();

    dom.wordInputs.forEach(function (input) {
      input.value = '';
      input.type = 'password';
      const btn = dom.eyeButtonsByTarget.get(input.id);
      if (btn) setInputEyeButtonState(btn, false);
    });
    syncMasterWordVisibilityButton();

    dom.secretPinInput.value = '';
    dom.secretPinInput.type = 'password';
    const pinEye = dom.eyeButtonsByTarget.get('secret-pin');
    if (pinEye) setInputEyeButtonState(pinEye, false);
    dom.pinDrawerToggle.setAttribute('aria-expanded', 'false');
    dom.pinDrawerPanel.classList.add('hidden');

    state.caseSensitive = false;
    dom.caseSensitiveToggle.checked = false;
    dom.normalizationHint.textContent = 'Trimmed & lowercased automatically';

    state.slotLabels = DEFAULT_SLOT_LABELS.slice();
    state.revealedSlots.fill(false);
    state.passwords = [];

    for (let i = 0; i < Crypto.SLOT_COUNT; i++) {
      if (state.copyTimers[i]) {
        clearTimeout(state.copyTimers[i]);
        state.copyTimers[i] = null;
      }
      const ref = slotCardRefs[i];
      ref.labelInput.value = state.slotLabels[i];
      ref.card.classList.remove('is-copied');
      ref.copyBtn.classList.remove('copied');
      setCopyButtonVisual(ref.copyBtn, false);
    }

    hideGeneratedPasswords();
    updateSeedProgressUI();

    if (state.clipboardHasSecret) {
      executeClipboardClear(true);
    } else {
      cancelClipboardAutoClear();
    }

    if (!silent) {
      showToast('Memory wiped — all words, keys, and passwords cleared.');
      dom.wordInputs[0].focus();
    }
  }

  function initMiscControls() {
    dom.wipeMemoryBtn.addEventListener('click', function () {
      clearAndWipeMemory(false);
    });

    dom.howItWorksBtn.addEventListener('click', function () {
      const expanded = dom.howItWorksBtn.getAttribute('aria-expanded') === 'true';
      dom.howItWorksBtn.setAttribute('aria-expanded', String(!expanded));
      dom.howItWorksPanel.classList.toggle('hidden', expanded);
    });

    dom.replaySplashBtn.addEventListener('click', function () {
      const overlay = document.getElementById('splash-screen');
      const bar = overlay ? overlay.querySelector('.splash-progress-bar') : null;
      if (!overlay) return;

      overlay.classList.remove('splash-hidden', 'splash-fade-out');
      overlay.removeAttribute('aria-hidden');
      document.body.classList.add('splash-active');

      // Restart CSS sweep bar via class toggle (zero inline styles required under strict CSP)
      if (bar) {
        bar.classList.remove('is-running');
        void bar.offsetWidth;
        bar.classList.add('is-running');
      }

      if (Splash && typeof Splash.init === 'function') {
        Splash.init();
      }
    });

    if (dom.cryptoEngineStatus) {
      dom.cryptoEngineStatus.textContent = Crypto.hasWebCryptoSubtle()
        ? 'Native Web Crypto API Ready'
        : 'Offline RFC Fallback Ready';
    }

    // Zero sensitive memory on page hide / bfcache restore
    window.addEventListener('pagehide', function () {
      clearAndWipeMemory(true);
    });

    window.addEventListener('pageshow', function (event) {
      if (event.persisted) {
        clearAndWipeMemory(true);
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Chrome App / PWA Installation & Offline Static Shell Service Worker
  // ---------------------------------------------------------------------------

  function initPwaSupport() {
    let deferredInstallPrompt = null;

    const isSecurePwaContext =
      window.location.protocol === 'https:' ||
      window.location.hostname === 'localhost' ||
      window.location.hostname === '127.0.0.1';

    if (isSecurePwaContext && 'serviceWorker' in navigator) {
      window.addEventListener('load', function () {
        navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(function () {
          // Silently continue without SW if blocked by browser privacy settings
        });
      });
    }

    const isStandalone =
      (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) ||
      window.navigator.standalone === true;

    if (isStandalone && dom.installAppBtn) {
      dom.installAppBtn.classList.add('hidden');
    }

    window.addEventListener('beforeinstallprompt', function (event) {
      event.preventDefault();
      deferredInstallPrompt = event;
      if (dom.installAppBtn && !isStandalone) {
        dom.installAppBtn.classList.remove('hidden');
      }
    });

    if (dom.installAppBtn) {
      dom.installAppBtn.addEventListener('click', async function () {
        if (!deferredInstallPrompt) return;
        deferredInstallPrompt.prompt();
        try {
          const choice = await deferredInstallPrompt.userChoice;
          if (choice && choice.outcome === 'accepted') {
            dom.installAppBtn.classList.add('hidden');
          }
        } catch (_err) {
          // Ignore dismissed prompt error
        } finally {
          deferredInstallPrompt = null;
        }
      });
    }

    window.addEventListener('appinstalled', function () {
      deferredInstallPrompt = null;
      if (dom.installAppBtn) {
        dom.installAppBtn.classList.add('hidden');
      }
      showToast('Dynamic Hats installed as an offline app.');
    });
  }

  // ---------------------------------------------------------------------------
  // Bootstrap
  // ---------------------------------------------------------------------------

  document.addEventListener('DOMContentLoaded', function () {
    cacheDom();
    initEyeButtons();
    initSeedControls();
    initFormatControls();
    initOutputControls();
    initMiscControls();
    initPwaSupport();

    // Ensure clean stateless slate even if a browser attempts soft-reload form restoration
    clearAndWipeMemory(true);

    if (Splash && typeof Splash.init === 'function') {
      Splash.init();
    }
  });
})();
