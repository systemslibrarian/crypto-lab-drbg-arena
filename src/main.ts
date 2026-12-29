/**
 * DRBG Arena — Main Entry
 * Initializes the six-exhibit demo with theme toggle and accessibility.
 */

import './style.css';
import { buildConstructionContext } from './ui/construction-context';
import { buildEntropyRouting } from './ui/entropy-routing';
import { buildExhibit1 } from './ui/exhibit1';
import { buildConformancePanel } from './ui/conformance';
import { buildExhibit2 } from './ui/exhibit2';
import { buildExhibit3 } from './ui/exhibit3';
import { buildExhibit4 } from './ui/exhibit4';
import { buildExhibit5 } from './ui/exhibit5';
import { buildExhibit6 } from './ui/exhibit6';
import { buildExhibitStrip, landOnLinkedSection, trackExhibitStrip } from './ui/strip';

function announce(message: string): void {
  const el = document.getElementById('sr-announcer');
  if (el) {
    el.textContent = '';
    requestAnimationFrame(() => { el.textContent = message; });
  }
}

function initUI(): void {
  const app = document.getElementById('app');
  if (!app) return;

  app.innerHTML = '';

  // The shared crypto-lab topbar already ships a .cl-skip-link and the single
  // banner landmark, so this lab renders no in-page skip link or header here
  // (a redundant skip link child of #app trips axe `region`).

  // ─── Main content ───────────────────────────────────────────
  const main = document.createElement('main');
  main.id = 'main-content';
  main.setAttribute('tabindex', '-1');

  // ─── Hero (fleet standard) ──────────────────────────────────
  // Rendered as a <div class="cl-hero"> (not <header>) so it never becomes a
  // second banner landmark alongside the shared .cl-topbar; the shared
  // dedupeBanner only demotes <header> children of <body>, not of #app/<main>.
  // CSS is keyed on the .cl-hero class, so styling is identical.
  const hero = document.createElement('div');
  hero.className = 'cl-hero';
  hero.innerHTML = `
    <div class="cl-hero-main">
      <h1 class="cl-hero-title">DRBG Arena</h1>
      <p class="cl-hero-sub">HMAC · CTR · Hash_DRBG · NIST SP 800-90A</p>
      <p class="cl-hero-desc">Seed each of the three NIST-approved DRBGs and watch a high-entropy seed expand through the seed → state → output → reseed lifecycle into a deterministic pseudorandom stream.</p>
    </div>
    <aside class="cl-hero-why" aria-label="Why it matters">
      <span class="cl-hero-why-label">WHY IT MATTERS</span>
      <p class="cl-hero-why-text">Keys, nonces, and IVs are only as safe as the generator behind them. A state leak must not expose the output that came before it, and only a reseed from fresh entropy protects the output that comes after. Passing statistical tests proves nothing — Dual_EC looked random too.</p>
    </aside>
  `;
  main.appendChild(hero);

  const challengeCallout = document.createElement('p');
  challengeCallout.className = 'challenge-callout';
  challengeCallout.innerHTML = '<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>';
  main.appendChild(challengeCallout);
  main.appendChild(buildExhibitStrip());

  // Intro
  const intro = document.createElement('div');
  intro.style.cssText = 'margin-bottom:2rem';
  intro.innerHTML = `
    <p style="font-size:0.95rem;line-height:1.8;color:var(--text-primary);margin-bottom:0.75rem">
      <strong style="color:var(--green-clean)">Corrupted Oracle</strong> shows what happens when a DRBG is deliberately
      backdoored (Dual_EC_DRBG). <strong>This demo shows the three NIST SP 800-90A approved DRBGs
      that should be used instead</strong> — how they work, how to seed them correctly, and how to
      inspect limited output diagnostics without mistaking them for an entropy or security certificate.
    </p>
    <p style="font-size:0.85rem;line-height:1.7;color:var(--text-secondary)">
      Together the two demos tell the complete DRBG story: here is the failure case, here is the right way.
    </p>
  `;
  main.appendChild(intro);

  // Build all six exhibits. The conformance panel sits right after the
  // fundamentals so the learner meets the proof before exploring the demos.
  main.appendChild(buildExhibit1());
  main.appendChild(buildConformancePanel(announce));
  main.appendChild(buildExhibit2(announce));
  main.appendChild(buildExhibit3(announce));
  main.appendChild(buildExhibit4(announce));
  main.appendChild(buildExhibit5(announce));
  main.appendChild(buildExhibit6(announce));
  main.appendChild(buildConstructionContext());
  main.appendChild(buildEntropyRouting());

  const challenge = document.createElement('section');
  challenge.id = 'challenge';
  challenge.className = 'exhibit';
  challenge.setAttribute('aria-label', 'Challenge');
  challenge.innerHTML = '<p class="challenge-loading">Open this section to load the Python Challenge.</p>';
  main.appendChild(challenge);

  app.appendChild(main);

  let challengeMount: Promise<void> | undefined;
  const mountChallenge = (): Promise<void> => {
    if (challengeMount) return challengeMount;
    challengeMount = import('./student-challenge').then(
      ({ mountDrbgArenaChallenge }) => {
        challenge.replaceChildren();
        mountDrbgArenaChallenge(challenge);
      },
      () => {
        // Let the next visit try again, and say what happened instead of waiting silently.
        challengeMount = undefined;
        challenge.innerHTML =
          '<p class="challenge-loading" role="alert">The Python Challenge could not be loaded. Check your connection and reload the page.</p>';
      },
    );
    return challengeMount;
  };
  const routeChallenge = (): void => {
    if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
      history.replaceState(null, '', '#challenge');
    }
    if (location.hash === '#challenge' || location.hash.startsWith('#share=')) {
      void mountChallenge().then(() => challenge.scrollIntoView({ block: 'start' }));
    }
  };
  challengeCallout.querySelector('a')!.addEventListener('click', () => void mountChallenge());
  window.addEventListener('hashchange', routeChallenge);
  routeChallenge();
  landOnLinkedSection();
  // The Challenge above Further reading grows when it loads, so land again once it has its full height.
  if (location.hash === '#further-reading') void mountChallenge().then(landOnLinkedSection);
  trackExhibitStrip();
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        observer.disconnect();
        void mountChallenge();
      }
    });
    // An observer reports only changes, so a reader who jumps past the Challenge (find in page, or a reload
    // that keeps the place) never brings it near the screen. Watching what follows it loads the panel for them too.
    for (const block of [challenge, ...document.querySelectorAll('#further-reading, .related-demos, .scripture-footer')]) observer.observe(block);
  }
  document.documentElement.dataset.appReady = 'true';
}

initUI();
