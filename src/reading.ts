import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly note: string;
}

/** Five of the eight sources were read from the Master Catalog copies, and their registry and
 * official-record metadata was checked on 13 December 2026. The three papers dated 24 December 2026
 * were checked against OpenAlex (docs/doi-verification.json). */
export const READING_LIST: readonly ReadingRecord[] = readingList;

const STANDARD = '10.6028/NIST.SP.800-90Ar1';
const ANALYSIS = 'https://eprint.iacr.org/2018/349';

/** The short names the Challenge card's own links show for the two sources it cites. */
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [ANALYSIS]: 'Woodage and Shumow (2018)',
  [STANDARD]: 'Barker and Kelsey (2015)',
};

/** Challenge exercise id to the Further reading entries its card cites, with the card's own
 * sentence. The same sentences stand in those entries' notes in src/reading.json. */
export const CHALLENGE_NOTES = {
  'challenge-continuous': [
    { paper: STANDARD, why: 'Its HMAC_DRBG part gives the Update and Generate steps that your program repeats with the stolen K and V.' },
    { paper: ANALYSIS, why: 'The paper analyses what an attacker can learn from a stolen DRBG state. This game measures only one case: the next 32-byte request.' },
  ],
  'challenge-reseeded': [
    { paper: STANDARD, why: 'Its Reseed step mixes fresh entropy into K and V. This is why a prediction from the old state fails.' },
  ],
} as const;

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`The Challenge card cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

const CHALLENGE_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: CHALLENGE_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof CHALLENGE_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CHALLENGE_READING, id, card);
}
