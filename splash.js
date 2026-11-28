/**
 * Dynamic Hats — Two-Second 3D Warp-Speed Words & Glitch Splash Screen
 * Displays for exactly 2.0 seconds total, then smoothly fades out over 300ms.
 * Note: Math.random() here is strictly for non-cryptographic visual particle animation.
 */
(function (root) {
  'use strict';

  const SEED_WORDS = [
    'cipher', 'entropy', 'vault', 'hash', 'orbit', 'zero', 'phantom',
    'protocol', 'matrix', 'kinetic', 'pbkdf2', 'sha512', 'hmac', 'salt',
    'vector', 'prism', 'nexus', 'aegis', 'signal', 'vertex', 'omega',
    'flux', 'lattice', 'umbra', 'pulse', 'nova', 'enclave', 'seed',
    'spectral', 'obsidian', 'vortex', 'chrono', 'zenith', 'quanta',
    'keyspace', 'monolith', 'cobalt', 'argon', 'drift', 'null'
  ];

  const SPLASH_DURATION_MS = 2000;
  const FADE_DURATION_MS = 300;
  const PARTICLE_COUNT = 68;

  // Ensures rapid Skip -> Replay never leaves overlapping timers or RAF loops
  let activeCleanup = null;

  function initSplash() {
    if (typeof activeCleanup === 'function') {
      activeCleanup();
      activeCleanup = null;
    }

    const overlay = document.getElementById('splash-screen');
    const canvas = document.getElementById('splash-canvas');
    const skipBtn = document.getElementById('splash-skip-btn');

    if (!overlay || !canvas) return;

    const ctx = canvas.getContext('2d');
    const prefersReducedMotion =
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let width = 0;
    let height = 0;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let rafId = null;
    let dismissed = false;
    let fadeTimer = null;
    let removeTimer = null;
    let lastTime = performance.now();

    function resize() {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      if (ctx) {
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
    }

    function createParticle(initialSpread) {
      const angle = Math.random() * Math.PI * 2;
      const radius = 90 + Math.random() * 520;
      const z = initialSpread ? 0.15 + Math.random() * 1.45 : 1.15 + Math.random() * 0.5;
      const tintRoll = Math.random();
      let color = '244, 244, 245';
      if (tintRoll < 0.24) {
        color = '0, 240, 255';
      } else if (tintRoll < 0.36) {
        color = '255, 0, 85';
      } else if (tintRoll < 0.48) {
        color = '52, 211, 153';
      }

      return {
        word: SEED_WORDS[Math.floor(Math.random() * SEED_WORDS.length)],
        x: Math.cos(angle) * radius,
        y: Math.sin(angle) * radius,
        z: z,
        speed: 0.72 + Math.random() * 0.65,
        color: color,
        baseSize: 13 + Math.random() * 7
      };
    }

    const particles = [];
    for (let i = 0; i < PARTICLE_COUNT; i++) {
      particles.push(createParticle(true));
    }

    function renderFrame(now) {
      if (dismissed || !ctx) return;

      const dt = Math.min((now - lastTime) / 1000, 0.05);
      lastTime = now;

      ctx.fillStyle = 'rgba(9, 9, 11, 0.42)';
      ctx.fillRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.5;
      const fov = Math.min(width, height) * 0.62;

      particles.sort(function (a, b) { return b.z - a.z; });

      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        const prevZ = p.z;
        if (!prefersReducedMotion) {
          p.z -= p.speed * dt;
        }

        if (p.z <= 0.06) {
          particles[i] = createParticle(false);
          continue;
        }

        const scale = fov / (p.z * 420);
        const sx = cx + p.x * scale;
        const sy = cy + p.y * scale;

        if (sx < -180 || sx > width + 180 || sy < -80 || sy > height + 80) {
          if (p.z < 0.45) {
            particles[i] = createParticle(false);
          }
          continue;
        }

        const nearFade = p.z < 0.22 ? p.z / 0.22 : 1;
        const farFade = Math.max(0, Math.min(1, (1.55 - p.z) / 0.95));
        const alpha = farFade * nearFade * 0.44;

        if (alpha <= 0.01) continue;

        if (!prefersReducedMotion && p.z < 0.85) {
          const prevScale = fov / ((prevZ + 0.06) * 420);
          const px = cx + p.x * prevScale;
          const py = cy + p.y * prevScale;
          ctx.beginPath();
          ctx.moveTo(px, py);
          ctx.lineTo(sx, sy);
          ctx.strokeStyle = 'rgba(' + p.color + ', ' + (alpha * 0.22).toFixed(3) + ')';
          ctx.lineWidth = Math.max(0.75, scale * 0.9);
          ctx.stroke();
        }

        const fontSize = Math.max(9, Math.min(54, p.baseSize * scale));
        ctx.font = '600 ' + fontSize.toFixed(1) + 'px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';
        ctx.fillStyle = 'rgba(' + p.color + ', ' + alpha.toFixed(3) + ')';
        ctx.fillText(p.word, sx, sy);
      }

      rafId = window.requestAnimationFrame(renderFrame);
    }

    function teardownAll() {
      dismissed = true;
      if (fadeTimer) {
        clearTimeout(fadeTimer);
        fadeTimer = null;
      }
      if (removeTimer) {
        clearTimeout(removeTimer);
        removeTimer = null;
      }
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      window.removeEventListener('resize', resize);
      window.removeEventListener('keydown', onKeyDown);
      if (skipBtn) {
        skipBtn.removeEventListener('click', dismissSplash);
      }
    }

    function dismissSplash() {
      if (dismissed) return;
      dismissed = true;

      if (fadeTimer) {
        clearTimeout(fadeTimer);
        fadeTimer = null;
      }

      window.removeEventListener('resize', resize);
      window.removeEventListener('keydown', onKeyDown);
      if (skipBtn) {
        skipBtn.removeEventListener('click', dismissSplash);
      }

      overlay.classList.add('splash-fade-out');
      document.body.classList.remove('splash-active');

      removeTimer = setTimeout(function () {
        removeTimer = null;
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }
        overlay.classList.add('splash-hidden');
        overlay.setAttribute('aria-hidden', 'true');
        if (ctx) {
          ctx.clearRect(0, 0, width, height);
        }
        if (activeCleanup === teardownAll) {
          activeCleanup = null;
        }
      }, FADE_DURATION_MS);
    }

    function onKeyDown(e) {
      if (e.key === 'Escape') {
        dismissSplash();
      }
    }

    activeCleanup = teardownAll;

    resize();
    if (ctx) {
      ctx.fillStyle = '#09090b';
      ctx.fillRect(0, 0, width, height);
    }

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('keydown', onKeyDown);

    if (skipBtn) {
      skipBtn.addEventListener('click', dismissSplash);
    }

    lastTime = performance.now();
    rafId = window.requestAnimationFrame(renderFrame);

    fadeTimer = setTimeout(dismissSplash, SPLASH_DURATION_MS);
  }

  root.DynamicHatsSplash = Object.freeze({
    init: initSplash
  });
})(window);
