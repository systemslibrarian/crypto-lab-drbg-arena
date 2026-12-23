import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { STATE_PREDICTION_BYTES, STATE_PREDICTION_MESSAGES, explainPrediction } from './state-prediction';

const kit = resolve('python');
const read = (path) => readFileSync(resolve(kit, path), 'utf8');

// The kit needs Python 3.10 or newer and nothing else. Where that is missing,
// the last test below is reported as skipped.
const python = spawnSync('python3', ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'], { encoding: 'utf8' });
const pythonReady = !python.error && python.status === 0;

describe('take-home Python kit', () => {
  it('uses the same helpers file as the page', () => {
    expect(read('labkit/helpers.py')).toBe(readFileSync(resolve('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'), 'utf8'));
  });

  it('states the same size and messages as the page game', () => {
    const oracle = read('oracle.py');
    expect(oracle).toContain(`OUTPUT_BYTES = ${STATE_PREDICTION_BYTES}\n`);
    expect(oracle).toContain(`VIEW_ARGUMENT = "${STATE_PREDICTION_MESSAGES.viewArgument}"`);
    expect(oracle).toContain(`VIEW_ONCE = "${STATE_PREDICTION_MESSAGES.viewOnce}"`);
    for (const mode of ['continuous', 'reseeded']) {
      for (const won of [true, false]) {
        const { title, detail } = explainPrediction(mode, won);
        expect(oracle).toContain(title);
        expect(oracle).toContain(detail);
      }
    }
  });

  it.skipIf(!pythonReady)('passes its own tests (python3 -m unittest)', () => {
    const run = spawnSync('python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit, encoding: 'utf8', timeout: 240_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    const summary = run.stderr.trim().split('\n').slice(-3).join(' | ');
    console.log(`python kit: ${summary}`);
    expect(run.status, run.stderr.slice(-3000)).toBe(0);
  }, 300_000);
});
