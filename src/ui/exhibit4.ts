/**
 * Exhibit 4 — Hash_DRBG (hash-based approved construction)
 * Interactive with three-way comparison table.
 */

import { hashDrbgInstantiate, hashDrbgGenerate } from '../crypto/hash-drbg';
import { toHex, fromHex, getRandomEntropy } from '../crypto/utils';

export function buildExhibit4(announce: (msg: string) => void): HTMLElement {
  const section = document.createElement('section');
  section.className = 'exhibit';
  section.id = 'exhibit-4';
  section.setAttribute('aria-labelledby', 'exhibit4-title');

  section.innerHTML = `
    <h2 class="exhibit-title" id="exhibit4-title">Exhibit 4 — Hash_DRBG</h2>
    <div class="exhibit-body">
      <div class="panel">
        <div class="panel-header"><span aria-hidden="true">🧮</span> Hash-Based Approved Construction</div>
        <p style="font-size:0.85rem;line-height:1.7;color:var(--text-secondary)">
          Based on <strong style="color:var(--text-primary)">SHA-256</strong> or
          <strong style="color:var(--text-primary)">SHA-512</strong>. Internal state:
          <strong style="color:var(--text-primary)">V</strong> (seed value) and
          <strong style="color:var(--text-primary)">C</strong> (constant derived from V at seed time).
          C does not change between reseeds — simpler than HMAC_DRBG. Reseed interval:
          up to 2<sup>48</sup> Generate requests before mandatory reseed.
        </p>
      </div>

      <div class="panel">
        <div class="panel-header"><span aria-hidden="true">⚙️</span> Controls</div>
        <div class="field-group">
          <label for="hash-entropy">Entropy (hex or leave blank for auto)</label>
          <input type="text" id="hash-entropy" placeholder="e.g. a1b2c3d4..." autocomplete="off" spellcheck="false" />
        </div>
        <div class="field-group">
          <label for="hash-fn">Hash function</label>
          <select id="hash-fn">
            <option value="SHA-256" selected>SHA-256</option>
            <option value="SHA-512">SHA-512</option>
          </select>
        </div>
        <div class="field-group">
          <label for="hash-bytes">Output bytes: <span id="hash-bytes-val">32</span></label>
          <div class="slider-group">
            <input type="range" id="hash-bytes" min="16" max="256" value="32" aria-label="Output bytes" />
            <span class="slider-value" id="hash-bytes-display">32</span>
          </div>
        </div>
        <div class="controls-row">
          <button class="btn btn-primary" id="hash-generate" aria-label="Generate Hash DRBG output">Generate</button>
          <button class="copy-btn" id="hash-copy" disabled aria-label="Copy output to clipboard">Copy</button>
        </div>
      </div>

      <div class="panel" id="hash-output-panel" style="display:none">
        <div class="panel-header"><span aria-hidden="true">📤</span> Output</div>
        <div class="hex-output" tabindex="0" id="hash-output" role="log" aria-live="polite" aria-label="Hash DRBG hex output"></div>
        <div style="display:flex;flex-direction:column;gap:0.5rem;margin-top:0.5rem">
          <div class="state-row"><span class="state-label">V:</span><span class="state-value" id="hash-state-v"></span></div>
          <div class="state-row">
            <span class="state-label">C:</span>
            <span class="state-value" id="hash-state-c"></span>
            <span style="font-size:0.75rem;color:var(--text-muted);margin-left:0.5rem">(constant between reseeds)</span>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-header"><span aria-hidden="true">📊</span> Three-Way Comparison</div>
        <div style="overflow-x:auto">
          <table tabindex="0" class="cmp-table" aria-label="Comparison of all three NIST DRBGs">
            <thead>
              <tr><th scope="col">Property</th><th scope="col">Hash_DRBG</th><th scope="col">HMAC_DRBG</th><th scope="col">CTR_DRBG</th></tr>
            </thead>
            <tbody>
              <tr><td>Primitive</td><td>SHA-256/512</td><td>HMAC-SHA-256</td><td>AES-256-CTR</td></tr>
              <tr><td>State components</td><td>V, C</td><td>V, K</td><td>V, Key</td></tr>
              <tr><td>Cost per block (Table C-1)</td><td>2 hash calls</td><td>4 hash calls</td><td>1 AES encrypt</td></tr>
              <tr><td>FIPS 140-2/3</td><td>✓</td><td>✓</td><td>✓</td></tr>
              <tr><td>Mechanism fit</td><td>Hash-based state transition fits the design</td><td>HMAC is the chosen primitive</td><td>AES is the chosen primitive</td></tr>
              <tr><td>Avoid when</td><td>The security argument must rest on a standard assumption</td><td>Only AES available</td><td>No AES-NI</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="callout" role="note">
        <strong>Why this matters:</strong> Hash_DRBG exposes a hash-based state transition with
        no AES key schedule or HMAC construction, which makes it a useful place to read DRBG
        internals. That is a property of this lesson, not a universal deployment ranking.
        <p style="margin:0.6rem 0 0">This table used to say to avoid Hash_DRBG when
        &ldquo;performance needed&rdquo; and to rate it and HMAC_DRBG both &ldquo;Medium&rdquo;.
        <a href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf"
           target="_blank" rel="noopener noreferrer"
           style="color:var(--blue-info);text-decoration:underline">SP 800-90A Rev. 1<span class="sr-only"> (opens in new tab)</span></a>
        Appendix C.1 says the opposite: &ldquo;Hash_DRBG produces pseudorandom output bits in
        about half the time required by HMAC_DRBG.&rdquo; Table C-1 gives the dominating cost per
        block as 2 hash calls for Hash_DRBG against 4 for HMAC_DRBG, so the row above quotes
        that table rather than a speed word. Appendix C.2 adds the caveat that matters more than
        either figure: &ldquo;few if any consuming applications are expected to need output bits
        faster than HMAC_DRBG can provide them.&rdquo;</p>
        <p style="margin:0.6rem 0 0">The real reason C.1 gives for weighing Hash_DRBG carefully
        is its security argument, not its speed: &ldquo;It is difficult to relate the properties
        of the hash function required by Hash_DRBG with common properties, such as collision
        resistance, pre-image resistance, or pseudorandomness&rdquo;, whereas C.2 rests
        HMAC_DRBG on the assumption that the hash used in HMAC &ldquo;is a pseudorandom function
        family&rdquo;. That is what the &ldquo;Avoid when&rdquo; cell now says.</p>
      </div>
    </div>
  `;

  requestAnimationFrame(() => wireExhibit4(section, announce));
  return section;
}

function wireExhibit4(section: HTMLElement, announce: (msg: string) => void): void {
  const entropyInput = section.querySelector<HTMLInputElement>('#hash-entropy')!;
  const hashSelect = section.querySelector<HTMLSelectElement>('#hash-fn')!;
  const bytesSlider = section.querySelector<HTMLInputElement>('#hash-bytes')!;
  const bytesDisplay = section.querySelector<HTMLSpanElement>('#hash-bytes-display')!;
  const bytesVal = section.querySelector<HTMLSpanElement>('#hash-bytes-val')!;
  const generateBtn = section.querySelector<HTMLButtonElement>('#hash-generate')!;
  const copyBtn = section.querySelector<HTMLButtonElement>('#hash-copy')!;
  const outputPanel = section.querySelector<HTMLElement>('#hash-output-panel')!;
  const outputEl = section.querySelector<HTMLElement>('#hash-output')!;

  bytesSlider.addEventListener('input', () => {
    bytesDisplay.textContent = bytesSlider.value;
    bytesVal.textContent = bytesSlider.value;
  });

  generateBtn.addEventListener('click', async () => {
    const numBytes = parseInt(bytesSlider.value, 10);
    const hashFn = hashSelect.value as 'SHA-256' | 'SHA-512';
    const seedLen = hashFn === 'SHA-256' ? 55 : 111;

    let entropy: Uint8Array;
    const val = entropyInput.value.trim();
    if (val.length > 0 && /^[0-9a-fA-F]+$/.test(val)) {
      entropy = fromHex(val);
    } else {
      entropy = getRandomEntropy(seedLen);
    }

    const nonce = getRandomEntropy(16);
    const state = await hashDrbgInstantiate(entropy, nonce, undefined, hashFn);
    const result = await hashDrbgGenerate(state, numBytes);

    outputPanel.style.display = '';
    outputEl.textContent = toHex(result.output);
    section.querySelector<HTMLElement>('#hash-state-v')!.textContent = result.newV;
    section.querySelector<HTMLElement>('#hash-state-c')!.textContent = result.newC;

    copyBtn.disabled = false;
    announce(`Hash_DRBG (${hashFn}) generated ${numBytes} bytes`);
  });

  copyBtn.addEventListener('click', () => {
    const text = outputEl.textContent ?? '';
    void navigator.clipboard.writeText(text).then(() => {
      // The name moves with the words. axe 4.14 reports
      // label-content-name-mismatch (WCAG 2.5.3 Label in Name) when the
      // accessible name does not contain the visible text, and the standing
      // name "Copy output to clipboard" has no "Copied" in it, so the
      // confirmation state failed the gate while the resting state passed.
      copyBtn.textContent = 'Copied!';
      copyBtn.setAttribute('aria-label', 'Copied! Output copied to clipboard');
      announce('Output copied to clipboard');
      setTimeout(() => {
        copyBtn.textContent = 'Copy';
        copyBtn.setAttribute('aria-label', 'Copy output to clipboard');
      }, 1500);
    });
  });
}
