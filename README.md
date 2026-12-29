# crypto-lab-drbg-arena

## What It Is

DRBG Arena demonstrates the three NIST SP 800-90A approved Deterministic Random Bit Generators: HMAC_DRBG, CTR_DRBG, and Hash_DRBG. Each construction takes entropy from a true random source and produces a cryptographically secure pseudorandom output stream. This demo is the correct-case companion to [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/), which shows what happens when a DRBG is intentionally backdoored (Dual_EC_DRBG). The security model is symmetric: all output is deterministically derived from the seed and computationally indistinguishable from true randomness. SP 800-90A Rev. 1 §8.8 states that "[a]ll DRBG mechanisms in this Recommendation have been designed to provide backtracking resistance". Prediction resistance is conditional. The same section states it "can be provided only by ensuring that a DRBG is effectively reseeded with fresh entropy between producing output for consecutive DRBG requests." So a state compromise does not let an attacker recover earlier output, while later output stays exposed until such a reseed happens. Woodage and Shumow (ePrint 2018/349, §7.1) show that HMAC_DRBG called without additional input does not meet the formal forward-security definition. A stolen post-request state confirms a guess for the request’s final full output block without recovering it. Supplying additional input removes this check. Exhibit 6 measures both modes. The Python Challenge lets students reproduce the next HMAC_DRBG output from copied state, then run the same program against a hidden fresh-entropy reseed.

**Standards reviewed 15 November 2026:** the paragraph above was checked against [NIST SP 800-90A Rev. 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf), §8.8 "Prediction Resistance and Backtracking Resistance".

**Standards/research reviewed 18 November 2026:** [NIST SP 800-90A Rev. 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf), §10.1.2.2 and §10.1.2.5, and [Woodage and Shumow](https://eprint.iacr.org/2018/349), §7.1.

## When to Use It

- HMAC_DRBG — general-purpose secure random generation in most applications.
- CTR_DRBG — where AES is the approved primitive available, for example on hardware with AES-NI. All three SP 800-90A DRBGs (Hash_DRBG, HMAC_DRBG, CTR_DRBG) are FIPS-approved; none is required over the others.
- Hash_DRBG — when its hash-based state transition and security argument fit the design; the standard does not rank it as the universal constrained choice.
- Never use `Math.random()` for cryptographic key or nonce generation.
- Never use Dual_EC_DRBG under any circumstances (see Corrupted Oracle).
- Do not seed any DRBG with low-entropy sources (timestamps, PIDs, counters).
- Do NOT treat this as production code — it is a teaching demo, not a hardened RNG library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-drbg-arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/)**

Six exhibits, a live conformance check, and a Python Challenge:

1. **DRBG fundamentals and security properties** — what a DRBG is, the three constructions, backtracking vs prediction resistance, and the seed → state → output → reseed data flow.
2. **HMAC_DRBG** — an animated *state-update* visualizer that shows the old V flowing through the one-way `HMAC(K, V)` box to fork out both the output stream and a fresh (K, V), illustrating the one-way state update; a **determinism panel** that stacks and diff-highlights "Same Seed Again" (identical stream) against a one-click "Flip 1 Seed Digit" avalanche (the entire stream changes), with the reference row always naming what it is a baseline of; all three seed inputs — entropy, nonce, personalization — shown, because the output is a function of all of them and a hidden one makes "same seed, same stream" untestable from what is on screen; plus inline glossary terms for seed, entropy, nonce, and personalization string.
3. **CTR_DRBG** — AES-256 construction with a same-entropy side-by-side against HMAC_DRBG, an inline `seedlen` glossary explaining why the AES-256 seed width is 48 bytes (256-bit key + 128-bit block), distinct from the 256-bit maximum strength and from the unknown entropy in typed input, a **timed comparison** that runs 40 instantiate+generate rounds of each on your press and prints which one was faster here — with an explicit note that per-call browser overhead is not the same measurement as native AES-NI throughput — and an **under-seeding disclosure**: type two hex digits and the panel states that the instantiation carries 8 bits of entropy rather than 384, instead of zero-padding it silently.
4. **Hash_DRBG** — full three-way comparison table.
5. **Statistical output diagnostics** — simplified NIST SP 800-22 tests run live on all three implementations, a Shannon-entropy chart whose caption quotes the run's own measured range and explains why independently uniform 1,024-byte samples usually fall short of 8.00 bits/byte even though a perfectly balanced sample reaches it, and a **randomness pixel grid** contrasting real DRBG output against the *low* byte of an LCG, whose period is exactly the grid width so every row comes out identical. Under each grid: the measured row-to-row correlation and how many of the four tests that exact stream passed. The tests are correlated post-output diagnostics, not independent evidence or SP 800-90B raw-source health tests. Then a Dual_EC_DRBG comparison — with an on-screen disclosure that the row uses OS randomness as a stand-in — shows that clean-looking output proves nothing about a hidden trapdoor. Every verdict on the page is the tally of what the run returned; nothing is announced in advance.

6. **Steal the state** — seed HMAC_DRBG and CTR-no-update from the same entropy and steal both states just after round 2. CTR-no-update rewinds to recover both earlier rounds. The HMAC_DRBG recovery attempts match only at the chance rate. A separate check scores whether the stolen HMAC_DRBG state confirms a guess for round 2’s final block, with and without additional input. The final two rows test prediction before and after reseeding with fresh entropy. Each verdict comes from comparing bytes.

7. **Challenge** — write `def predict(scenario) -> bytes:` in Python. `scenario.view(None)` (once per game) gives a copy of the stolen HMAC_DRBG state (K, V, the reseed counter) and the `additional_input` of the next request. You win a game if your 32 bytes equal the next Generate output. Exercise 1 (stolen state) is won in every game by a program that runs Update and Generate on the stolen K and V; in exercise 2 (control) the generator first reseeds with 48 fresh secret bytes, and the same program wins only with probability about 2^-256. The downloadable `python/` kit plays the same games with standard-library `hmac` and `hashlib`; it runs your program in a separate process with a 4-second limit per game, as the page does, and shares independent fixtures with the browser tests.

## What Can Go Wrong

- **Insufficient entropy at seeding.** A DRBG is only as strong as its seed; seeding from a low-entropy or predictable source makes all output predictable regardless of the algorithm.
- **No reseeding or prediction resistance.** Generating indefinitely from one seed without reseeding means a future state compromise can expose subsequent output; SP 800-90A defines reseed limits for a reason.
- **State compromise and backtracking.** If the internal state leaks, an implementation without proper backtracking resistance can let an attacker reconstruct previously generated values.
- **Choosing a non-CSPRNG.** Using `Math.random()` or other statistical (non-cryptographic) generators for keys, nonces, or IVs defeats the entire scheme.
- **Trusting statistical tests for security.** A fixed or public seed can produce statistically plausible output. Repeating it reproduces the stream and its test scores; these tests do not establish seed freshness, secrecy, unpredictability, or absence of a backdoor. [NIST SP 800-22 Rev. 1a (2010)](https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final) explicitly says statistical testing cannot replace cryptanalysis. Exhibit 5’s Dual_EC row remains an OS-randomness stand-in, not an implementation of Dual_EC.
- **Ignoring batching and side channels.** The state-theft exhibit and Challenge use separate 32-byte requests. Large-request batching and implementation leakage can create other state-exposure boundaries and need separate review.

## Real-World Usage

- **TLS and crypto libraries.** OpenSSL and many cryptographic libraries ship SP 800-90A DRBGs (commonly CTR_DRBG with AES) as their default secure random source.
- **Operating system RNGs.** OS entropy facilities feed CSPRNGs that follow the same seed-and-expand design these DRBGs formalize.
- **FIPS 140-2/3 modules.** Validated cryptographic modules are required to use an SP 800-90A approved DRBG — Hash_DRBG, HMAC_DRBG or CTR_DRBG. The standard approves all three and mandates none: "[t]he selection of a DRBG mechanism depends on several factors, including the security strength to be supported and what cryptographic primitives are available" (SP 800-90A Rev. 1 §10).
- **HSMs and secure elements.** Hardware security modules combine a hardware entropy source with an approved DRBG to produce keys and nonces.
- **Protocol nonce/IV generation.** Secure generation of nonces, IVs, and ephemeral keys across TLS, IPsec, and similar protocols depends on a correctly seeded DRBG.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-drbg-arena
cd crypto-lab-drbg-arena
npm install
npm run dev
npm test
npm run test:python
npm run build
npm run test:a11y
```

## Correctness Is Verified, Not Asserted

The test suite and the browser startup panel compare the complete second Generate result for one fixed, no-reseed NIST CAVP known-answer case per construction. These comparisons cover the listed cases. Formal validation has a separate process.

| Algorithm | Vector | Status |
|-----------|--------|--------|
| HMAC_DRBG | SHA-256, no prediction resistance | exact match |
| CTR_DRBG  | AES-256 (no df), no prediction resistance | exact match |
| Hash_DRBG | SHA-256, no prediction resistance | exact match (second Generate result) |

The same vectors run three ways: in CI on every commit (`npm test`), as a **live self-check in your browser** on page load (the "Live Conformance Check" panel), and as the values displayed in that panel — one source of truth in [`src/crypto/self-check.ts`](src/crypto/self-check.ts), no drift. The GitHub Pages deploy is gated on the test job: if a vector ever fails to match, the site does not ship.

```bash
npm test        # NIST CAVP known-answer tests + property tests + exhibit-claim tests
npm run test:python # Python kit: game rules, fixtures, solution, controls and isolation (npm test runs it too)
npm run test:a11y   # axe WCAG A/AA gate + Playwright behaviour gates on the exhibits
```

Current release gate: 82 Vitest checks (one of them runs the 18 Python kit checks), 32 production-build Playwright checks, and 11 deliberate Challenge mistakes (`npm run test:challenge-mutation`), each caught by its named test with exact artifact restoration.

The CAVP vectors gate the cryptography. A second class of gate covers what the *page* says
about it, because every defect found in the last review was a claim the primitives underneath
had no opinion on. `src/stats/nist-tests.test.ts` pins the broken-generator grid to its
measured properties (the low-byte LCG's row correlation is 1.0 and it fails all four tests;
the high byte it used to paint has correlation ~0.002 and passes all four), and pins the
~7.81 bits/byte that uniform independent 1,024-byte samples average, which is the number the entropy caption
now explains rather than rounding to 8.00. `e2e/exhibits.spec.ts` drives the page: flip a seed
digit then press Same Seed Again and the determinism verdict must still read zero differences;
under-seed CTR_DRBG and the panel reports how many bytes were supplied and distinguishes the entropy upper bound from the unknown actual entropy; press Compare and the
speed row must contain a measured millisecond figure; and Exhibit 6’s recovery and prediction checks are pinned
from a fixed seed on **both** sides — the control must surrender 32/32 past bytes and
HMAC_DRBG must surrender no more than 3, because a blind experiment would pass the second
assertion while failing the first. `src/crypto/compromise.test.ts` additionally pins the
verdict function to the match counts alone and pins `summarize` to refuse a pass when the
control also looks safe (an inconclusive run). The confirmation check is tested in both input modes.

The Challenge fixture independently pins Instantiate, two Generate calls, an additional-input Generate, and a fresh-entropy Reseed in both JavaScript and Python. Unit tests check each part of the win rule on its own (all 32 bytes, the additional-input Update, the reseed, bytes only, exactly 32 bytes), each limit of `view(None)`, what the view shows, fresh `crypto.getRandomValues` secrets in every game and every outcome text. The Python kit has 18 tests, including the page's answer conversions and a check that the game is not in the program's process; browser coverage includes the standard panel identity, lifecycle, repeated fresh runs, fail-closed runtime errors, timeout recovery, sharing, reading visibility, and the exact continuous/reseeded outcome separation.

## System construction bridge

The live demo now links the [SP 800-90C final](https://csrc.nist.gov/pubs/sp/800/90/c/final) construction classes to source health, conditioning and fresh-input dependencies. DRBG Arena’s class chooser is a source-request model, not a validated RBG or a replacement for the existing compromise experiments.

## Input routing lesson and attribution

“Which input earns entropy credit?” separates a hypothetical validated source from unvalidated extra bytes. Change freshness, health, validation status, and routing to see whether the modeled reseed has its required 256 credited bits. The live comparison uses the existing Hash_DRBG with real optional `additional_input` in reseeding (§10.1.1.3), demonstrating that an input can change output while receiving zero credited entropy. Every byte in this comparison is a fixed public placeholder, so the numerical source credit is explicitly hypothetical. The panel is neither a source assessment nor an RBG3 implementation.

**Credit:** Joshua E. Hill, *[(Current) Limitations on SP 800-90C External Conditioners and How to Overcome (Some of) Them](https://www.untruth.org/~josh/sp80090b/N20b%20HillJ%20Get_entropy_bitstring%20Restrictions%2020260422.pdf)*, ICMC N20b, version 20260422, slides 2–8, informs the input-routing lesson. The interaction and implementation are original Crypto Lab work. Hill’s later RBGC proposal and discussion of draft CMVP interpretation guidance are not presented as adopted requirements or implemented by this panel. No Hill review or endorsement is implied. Normative references: [SP 800-90C final (2025), §3.1](https://csrc.nist.gov/pubs/sp/800/90/c/final) and [SP 800-90A Rev. 1, §10.1.1.3](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final).

## Research review extension 31 October 2026

R20261031-02: Exhibit 5 now compares signed and absolute monobit statistics, folded P and signed Q values. An exact finite binomial census supplies expected bin masses for either normal-approximation or inclusive exact tails. Block length and block count are independent controls; ties and sparse expected occupancies are explicit. This is a diagnostic experiment, without a randomness certificate or a simulated rejection-rate claim.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Exhibit 6: state compromise.** John Kelsey, Bruce Schneier, David Wagner and Chris Hall, “Cryptanalytic Attacks on Pseudorandom Number Generators,” Fast Software Encryption (FSE 1998), Lecture Notes in Computer Science, Springer, 1998, pp. 168–188. [doi:10.1007/3-540-69710-1_12](https://doi.org/10.1007/3-540-69710-1_12). Exhibit 6: state compromise: A classic paper on cryptanalytic attacks against pseudorandom number generators, background for the attacks that Exhibit 6 and the Challenge run from a stolen state.
- **Exhibit 6: state compromise.** Leo Dorrendorf, Zvi Gutterman and Benny Pinkas, “Cryptanalysis of the Random Number Generator of the Windows Operating System,” ACM Transactions on Information and System Security, 13(1), 2009, 32 pp. [doi:10.1145/1609956.1609966](https://doi.org/10.1145/1609956.1609966). Exhibit 6: state compromise: Reconstructs the Windows 2000 generator and shows that one stolen state lets an attacker compute the previous state and may reveal 128KB of past and future output before the next entropy refresh, a deployed case of the rewind in Exhibit 6 and the prediction in the Challenge.
- **Exhibit 6: state compromise, Challenge exercise 1: stolen state.** Joanne Woodage and Dan Shumow, “An Analysis of the NIST SP 800-90A Standard,” IACR Cryptology ePrint Archive, Report 2018/349, 2018, 54 pp. Published as “An Analysis of NIST SP 800-90A,” Advances in Cryptology – EUROCRYPT 2019, Lecture Notes in Computer Science 11477, doi:10.1007/978-3-030-17656-3_6. [Official source (no DOI)](https://eprint.iacr.org/2018/349). Exhibit 6: state compromise: The partial-state and large-request discussion shows why state exposure, batching choices and side channels need explicit boundaries. Challenge exercise 1: stolen state: The paper analyses what an attacker can learn from a stolen DRBG state. This game measures only one case: the next 32-byte request.
- **Exhibit 6: state compromise.** Shaanan Cohney, Andrew Kwong, Shahar Paz, Daniel Genkin, Nadia Heninger, Eyal Ronen and Yuval Yarom, “Pseudorandom Black Swans: Cache Attacks on CTR_DRBG,” 2020 IEEE Symposium on Security and Privacy (SP), 2020, pp. 1241–1258. [doi:10.1109/sp40000.2020.00046](https://doi.org/10.1109/sp40000.2020.00046). Exhibit 6: state compromise: Shows that CTR_DRBG lacks forward security once its state is compromised and recovers that state through cache side channels on T-table AES in real implementations, then uses it against TLS, the implementation leakage that Exhibit 6 and the Challenge leave out of scope.
- **Exhibit 1: seed-to-output lifecycle, Exhibit 2: HMAC_DRBG, Exhibit 4: mechanism comparison, Challenge exercise 1: stolen state, Challenge exercise 2: reseed after the theft.** Elaine B. Barker and John M. Kelsey, “Recommendation for Random Number Generation Using Deterministic Random Bit Generators,” NIST Special Publication 800-90A Revision 1, 2015. [doi:10.6028/NIST.SP.800-90Ar1](https://doi.org/10.6028/NIST.SP.800-90Ar1). Exhibit 1: seed-to-output lifecycle: Sections eight through ten define the seed, state, generation and reseed lifecycle summarized by this overview. Exhibit 2: HMAC_DRBG: Section ten gives the HMAC_DRBG Instantiate, Update, Generate and Reseed algorithms implemented by the live construction. Exhibit 4: mechanism comparison: Appendix C compares the approved mechanisms without declaring one universal choice for every constrained deployment. Challenge exercise 1: stolen state: Its HMAC_DRBG part gives the Update and Generate steps that your program repeats with the stolen K and V. Challenge exercise 2: reseed after the theft: Its Reseed step mixes fresh entropy into K and V. This is why a prediction from the old state fails.
- **Exhibit 5: output diagnostics.** Meltem Sönmez Turan, Elaine Barker, John Kelsey, Kerry A. McKay, Mary L. Baish and Mike Boyle, “Recommendation for the Entropy Sources Used for Random Bit Generation,” NIST Special Publication 800-90B, 2018. [doi:10.6028/NIST.SP.800-90B](https://doi.org/10.6028/NIST.SP.800-90B). Exhibit 5: output diagnostics: Sections three and four separate raw entropy-source assessment and health testing from diagnostics on generated output.
- **Exhibit 5: output diagnostics.** Carmina GEORGESCU, Alina PETRESCU-NITA, Emil SIMION and Antonela TOMA, “NIST RANDOMNESS TESTS (IN)DEPENDENCE,” IACR Cryptology ePrint Archive, Report 2017/336, 2017, 6 pp. [Official source (no DOI)](https://eprint.iacr.org/2017/336). Exhibit 5: output diagnostics: The analysis measures dependence among NIST output tests and explains why multiple passes are not independent security evidence.
- **Exhibit 5: output diagnostics.** C. E. Shannon, “A Mathematical Theory of Communication,” Bell System Technical Journal, 27(3), 1948, pp. 379–423. [doi:10.1002/j.1538-7305.1948.tb01338.x](https://doi.org/10.1002/j.1538-7305.1948.tb01338.x). Exhibit 5: output diagnostics: The communication model defines entropy for a distribution; a finite byte-frequency estimate is not a source certificate.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)
- [VRF Gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/)
- [Phantom Vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/)
- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)

<!-- END GENERATED RELATED DEMOS -->

How the related labs connect to this one:

- [crypto-lab-corrupted-oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/) — the backdoored counterpart, showing Dual_EC_DRBG's hidden trapdoor.
- [crypto-lab-vrf-gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/) — verifiable random functions and VDFs for public, provable randomness.
- [crypto-lab-phantom-vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/) — PBKDF2 and HMAC-DRBG with rejection sampling in a key-derivation context.
- [crypto-lab-kdf-arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/) — HKDF, PBKDF2, scrypt, and Argon2id key-derivation comparison.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
