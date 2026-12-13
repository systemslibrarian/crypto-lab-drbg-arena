import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/state-prediction.json';
import starterFile from '../../python/starters/predict.py?raw';
import solutionFile from '../../python/solutions/predict_next.py?raw';
import { hmacDrbgGenerate, hmacDrbgInstantiate, hmacDrbgReseed } from '../crypto/hmac-drbg';
import { fromHex, toHex } from '../crypto/utils';
import { PYTHON_SOLUTION, PYTHON_STARTER } from '../student-challenge';
import { createStatePredictionGame, type StatePredictionMode } from './state-prediction';

type PublicView = {
  condition: StatePredictionMode;
  k: Uint8Array;
  v: Uint8Array;
  reseed_counter: number;
  additional_input: Uint8Array;
  requested_bytes: number;
};

const platform = (scenario: (typeof fixture.scenarios)[number]) => ({
  bytes(_length: number, purpose: 'entropy' | 'nonce' | 'additional-input' | 'reseed-entropy'): Uint8Array {
    const fields = {
      entropy: scenario.entropy,
      nonce: scenario.nonce,
      'additional-input': scenario.additionalInput,
      'reseed-entropy': scenario.reseedEntropy,
    } as const;
    return fromHex(fields[purpose]);
  },
});

const mac = async (key: Uint8Array, data: Uint8Array): Promise<Uint8Array> => {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key as Uint8Array<ArrayBuffer>,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, data as Uint8Array<ArrayBuffer>));
};
const join = (...values: Uint8Array[]): Uint8Array => {
  const output = new Uint8Array(values.reduce((length, value) => length + value.length, 0));
  let offset = 0;
  for (const value of values) {
    output.set(value, offset);
    offset += value.length;
  }
  return output;
};

async function update(key: Uint8Array, value: Uint8Array, data: Uint8Array): Promise<[Uint8Array, Uint8Array]> {
  key = await mac(key, join(value, new Uint8Array([0]), data));
  value = await mac(key, value);
  if (data.length) {
    key = await mac(key, join(value, new Uint8Array([1]), data));
    value = await mac(key, value);
  }
  return [key, value];
}

async function independentPrediction(view: PublicView): Promise<Uint8Array> {
  let key: Uint8Array = new Uint8Array(view.k);
  let value: Uint8Array = new Uint8Array(view.v);
  if (view.additional_input.length) [key, value] = await update(key, value, view.additional_input);
  const blocks: Uint8Array[] = [];
  let length = 0;
  while (length < view.requested_bytes) {
    value = new Uint8Array(await mac(key, value));
    blocks.push(value);
    length += value.length;
  }
  return join(...blocks).slice(0, view.requested_bytes);
}

describe('DRBG Arena state-prediction Challenge', () => {
  it('reproduces the independently generated Instantiate, Generate and Reseed fixture', async () => {
    expect(fixture.scenarios).toHaveLength(3);
    for (const expected of fixture.scenarios) {
      let state = await hmacDrbgInstantiate(fromHex(expected.entropy), fromHex(expected.nonce));
      state = (await hmacDrbgGenerate(state, fixture.requestedBytes)).state;
      state = (await hmacDrbgGenerate(state, fixture.requestedBytes)).state;
      expect(toHex(state.K)).toBe(expected.stolenK);
      expect(toHex(state.V)).toBe(expected.stolenV);
      expect(state.reseedCounter).toBe(expected.reseedCounter);
      expect(toHex((await hmacDrbgGenerate(state, fixture.requestedBytes, fromHex(expected.additionalInput))).output)).toBe(expected.nextOutput);
      const reseeded = await hmacDrbgReseed(state, fromHex(expected.reseedEntropy));
      expect(toHex((await hmacDrbgGenerate(reseeded, fixture.requestedBytes, fromHex(expected.additionalInput))).output)).toBe(expected.reseededOutput);
    }
  });

  it('accepts the independently derived next output in every continuous fixture', async () => {
    for (const expected of fixture.scenarios) {
      const game = await createStatePredictionGame('continuous', platform(expected));
      const view = (await game.oracles.view(null)) as unknown as PublicView;
      const prediction = await independentPrediction(view);
      expect(toHex(prediction)).toBe(expected.nextOutput);
      await expect(game.finish(game.parseResult(prediction))).resolves.toMatchObject({ won: true });
    }
  });

  it('rejects that same stale-state prediction after every fixture reseed', async () => {
    for (const expected of fixture.scenarios) {
      const game = await createStatePredictionGame('reseeded', platform(expected));
      const view = (await game.oracles.view(null)) as unknown as PublicView;
      await expect(game.finish(game.parseResult(await independentPrediction(view)))).resolves.toMatchObject({ won: false });
    }
  });

  it('requires exact bytes and judges only the authoritative target', async () => {
    const game = await createStatePredictionGame('continuous', platform(fixture.scenarios[0]!));
    for (const value of ['00', 0, true, [0, 1], new Uint8Array(31), new Uint8Array(33)]) {
      expect(() => game.parseResult(value)).toThrow(/byte array|exactly 32 bytes/);
    }
    const view = (await game.oracles.view(null)) as unknown as PublicView;
    const prediction = await independentPrediction(view);
    const outcome = await game.finish(game.parseResult(prediction));
    expect(outcome.won).toBe(true);
    expect(outcome.record).not.toHaveProperty('target');
    expect(outcome.record).not.toHaveProperty('entropy');
  });

  it('bounds the public view and pins the browser editor sources to the kit', async () => {
    const game = await createStatePredictionGame('continuous', platform(fixture.scenarios[1]!));
    const view = (await game.oracles.view(null)) as unknown as PublicView;
    expect(view.k).toHaveLength(32);
    expect(view.v).toHaveLength(32);
    expect(view.additional_input).toHaveLength(17);
    expect(view.reseed_counter).toBe(3);
    await expect(game.oracles.view(null)).rejects.toThrow(/at most 1/);
    expect(PYTHON_STARTER).toBe(starterFile);
    expect(PYTHON_SOLUTION).toBe(solutionFile);
  });
});
