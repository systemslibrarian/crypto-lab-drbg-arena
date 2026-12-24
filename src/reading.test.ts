import { describe, expect, it } from 'vitest';

import page from '../index.html?raw';
import readme from '../README.md?raw';
import { CHALLENGE_NOTES, READING_LIST } from './reading';

const generated = (text: string): string =>
  text.slice(text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'), text.indexOf('<!-- END GENERATED FURTHER READING -->'));

describe('Further reading data', () => {
  it('pins three Crossref DOIs, three OpenAlex-checked DOIs and two official ePrint records in order', () => {
    expect(READING_LIST.map((record) => [record.catalogId, record.doi ?? record.officialSource, record.checkedUtc])).toEqual([
      ['CL13335', '10.1007/3-540-69710-1_12', '2026-12-24'],
      ['CL1019', '10.1145/1609956.1609966', '2026-12-24'],
      ['CL957', 'https://eprint.iacr.org/2018/349', '2026-12-13'],
      ['EP2019-0996', '10.1109/sp40000.2020.00046', '2026-12-24'],
      ['CL11482', '10.6028/NIST.SP.800-90Ar1', '2026-12-13'],
      ['CL11467', '10.6028/NIST.SP.800-90B', '2026-12-13'],
      ['CL1003', 'https://eprint.iacr.org/2017/336', '2026-12-13'],
      ['CL18624', '10.1002/j.1538-7305.1948.tb01338.x', '2026-12-13'],
    ]);
  });

  it('names real exhibits, keeps notes fraction-free and renders matching DOI text', () => {
    // Every label the list may use, with the exhibit heading id or Challenge exercise id it stands for.
    const ids: Readonly<Record<string, string>> = {
      'Exhibit 1: seed-to-output lifecycle': 'exhibit1-title',
      'Exhibit 2: HMAC_DRBG': 'exhibit2-title',
      'Exhibit 4: mechanism comparison': 'exhibit4-title',
      'Exhibit 5: output diagnostics': 'exhibit5-title',
      'Exhibit 6: state compromise': 'exhibit6-title',
      'Challenge exercise 1: stolen state': 'challenge-continuous',
      'Challenge exercise 2: reseed after the theft': 'challenge-reseeded',
    };
    const sources = Object.values(
      import.meta.glob<string>(['./ui/*.ts', './student-challenge.ts'], { query: '?raw', import: 'default', eager: true }),
    ).join('\n');
    const used = new Set<string>();
    for (const record of READING_LIST) {
      for (const label of record.label.split(', ')) {
        expect(ids[label], label).toBeDefined();
        expect(sources).toMatch(new RegExp(`id(="|: ')${ids[label]}["']`));
        // Each named exhibit has its own sentence in the note, under the same readable name.
        expect(record.note).toContain(`${label}: `);
        used.add(label);
      }
      expect(record.note).not.toMatch(/\b\d+\.\d+\b/);
      expect(record.catalogId).toMatch(/^(?:CL\d+|EP\d{4}-\d{4})$/);
    }
    expect([...used].sort()).toEqual(Object.keys(ids).sort());
    // The Challenge card's sentences are the ones in the list.
    for (const entries of Object.values(CHALLENGE_NOTES)) {
      for (const { paper, why } of entries) {
        expect(READING_LIST.find((record) => (record.doi ?? record.officialSource) === paper)?.note).toContain(why);
      }
    }

    const markup = generated(page);
    expect(markup).toContain('>Further reading</h2>');
    for (const record of READING_LIST) {
      if (record.doi) {
        expect(markup).toContain(`href="https://doi.org/${record.doi}"`);
        expect(markup).toContain(`>doi:${record.doi}</a>`);
      } else {
        expect(markup).toContain(`href="${record.officialSource}"`);
        expect(markup).toContain('>Official source (no DOI)</a>');
      }
    }
  });

  it('keeps the README source list rendered from the same data', () => {
    const list = generated(readme);
    for (const record of READING_LIST) {
      const link = record.doi
        ? `[doi:${record.doi}](https://doi.org/${record.doi})`
        : `[Official source (no DOI)](${record.officialSource})`;
      expect(list).toContain(`- **${record.label}.** ${record.citation} ${link}. ${record.note}`);
    }
  });
});
