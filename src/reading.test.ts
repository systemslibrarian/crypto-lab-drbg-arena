import { describe, expect, it } from 'vitest';

import readme from '../README.md?raw';
import { readingMarkdown } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA, readingSectionMarkup } from './reading';

describe('Further reading data', () => {
  it('pins three Crossref DOIs and two official ePrint records', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => ('doi' in paper ? paper.doi : paper.url))).toEqual([
      'https://eprint.iacr.org/2018/349',
      '10.6028/NIST.SP.800-90Ar1',
      '10.6028/NIST.SP.800-90B',
      'https://eprint.iacr.org/2017/336',
      '10.1002/j.1538-7305.1948.tb01338.x',
    ]);
  });

  it('names real exhibit ids, keeps notes fraction-free and renders matching DOI text', () => {
    const ids = new Set([
      'exhibit1-title',
      'exhibit2-title',
      'exhibit4-title',
      'exhibit5-title',
      'exhibit6-title',
      'challenge-continuous',
      'challenge-reseeded',
    ]);
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(ids.has(id), id).toBe(true);
      for (const entry of entries) expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
    }
    const markup = readingSectionMarkup();
    expect(markup).toContain('>Further reading</h2>');
    for (const paper of Object.values(READING_DATA.papers)) {
      if ('doi' in paper) {
        expect(markup).toContain(`href="https://doi.org/${paper.doi}"`);
        expect(markup).toContain(`>doi:${paper.doi}</a>`);
      } else {
        expect(markup).toContain(`href="${paper.url}"`);
        expect(markup).toContain('>Official source (no DOI)</a>');
      }
    }
  });

  it('keeps the README source list rendered from the same data', () => {
    expect(readme).toContain(readingMarkdown(READING_DATA).trim());
  });
});
