import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** The five selected primary sources were read from the Master Catalog copies.
 * Registry and official-record metadata was checked on 13 December 2026. */
export const READING_DATA = {
  papers: {
    analysis: {
      url: 'https://eprint.iacr.org/2018/349',
      cite: 'Joanne Woodage and Dan Shumow, “An Analysis of the NIST SP 800-90A Standard,” IACR Cryptology ePrint Archive, Report 2018/349, 2018, 54 pp',
      short: 'Woodage and Shumow (2018)',
      library: 'CL957',
      checkedUtc: '2026-12-13',
    },
    standard: {
      doi: '10.6028/NIST.SP.800-90Ar1',
      cite: 'Elaine B. Barker and John M. Kelsey, “Recommendation for Random Number Generation Using Deterministic Random Bit Generators,” NIST Special Publication 800-90A Revision 1, 2015',
      short: 'Barker and Kelsey (2015)',
      library: 'CL11482',
      checkedUtc: '2026-12-13',
    },
    sources: {
      doi: '10.6028/NIST.SP.800-90B',
      cite: 'Meltem Sönmez Turan, Elaine Barker, John Kelsey, Kerry A. McKay, Mary L. Baish and Mike Boyle, “Recommendation for the Entropy Sources Used for Random Bit Generation,” NIST Special Publication 800-90B, 2018',
      short: 'Turan et al. (2018)',
      library: 'CL11467',
      checkedUtc: '2026-12-13',
    },
    dependence: {
      url: 'https://eprint.iacr.org/2017/336',
      cite: 'Carmina GEORGESCU, Alina PETRESCU-NITA, Emil SIMION and Antonela TOMA, “NIST RANDOMNESS TESTS (IN)DEPENDENCE,” IACR Cryptology ePrint Archive, Report 2017/336, 2017, 6 pp',
      short: 'Georgescu et al. (2017)',
      library: 'CL1003',
      checkedUtc: '2026-12-13',
    },
    shannon: {
      doi: '10.1002/j.1538-7305.1948.tb01338.x',
      cite: 'C. E. Shannon, “A Mathematical Theory of Communication,” Bell System Technical Journal, 27(3), 1948, pp. 379–423',
      short: 'Shannon (1948)',
      library: 'CL18624',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    'exhibit1-title': [
      { paper: 'standard', why: 'Sections eight through ten define the seed, state, generation and reseed lifecycle summarized by this overview.' },
    ],
    'exhibit2-title': [
      { paper: 'standard', why: 'Section ten gives the HMAC_DRBG Instantiate, Update, Generate and Reseed algorithms implemented by the live construction.' },
    ],
    'exhibit4-title': [
      { paper: 'standard', why: 'Appendix C compares the approved mechanisms without declaring one universal choice for every constrained deployment.' },
    ],
    'exhibit5-title': [
      { paper: 'sources', why: 'Sections three and four separate raw entropy-source assessment and health testing from diagnostics on generated output.' },
      { paper: 'dependence', why: 'The analysis measures dependence among NIST output tests and explains why multiple passes are not independent security evidence.' },
      { paper: 'shannon', why: 'The communication model defines entropy for a distribution; a finite byte-frequency estimate is not a source certificate.' },
    ],
    'exhibit6-title': [
      { paper: 'analysis', why: 'The partial-state and large-request discussion shows why state exposure, batching choices and side channels need explicit boundaries.' },
    ],
    'challenge-continuous': [
      { paper: 'standard', why: 'Its HMAC_DRBG part gives the Update and Generate steps that your program repeats with the stolen K and V.' },
      { paper: 'analysis', why: 'The paper analyses what an attacker can learn from a stolen DRBG state. This game measures only one case: the next 32-byte request.' },
    ],
    'challenge-reseeded': [
      { paper: 'standard', why: 'Its Reseed step mixes fresh entropy into K and V. This is why a prediction from the old state fails.' },
    ],
  },
  labels: {
    'exhibit1-title': 'Exhibit 1: seed-to-output lifecycle',
    'exhibit2-title': 'Exhibit 2: HMAC_DRBG',
    'exhibit4-title': 'Exhibit 4: mechanism comparison',
    'exhibit5-title': 'Exhibit 5: output diagnostics',
    'exhibit6-title': 'Exhibit 6: state compromise',
    'challenge-continuous': 'Challenge exercise 1: stolen state',
    'challenge-reseeded': 'Challenge exercise 2: reseed after the theft',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
