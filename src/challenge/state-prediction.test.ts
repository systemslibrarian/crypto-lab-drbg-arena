import { afterEach, describe, expect, it, vi } from 'vitest';

import fixture from '../../python/fixtures/state-prediction.json';
import starterFile from '../../python/starters/predict.py?raw';
import solutionFile from '../../python/solutions/predict_next.py?raw';
import { hmacDrbgGenerate, hmacDrbgInstantiate, hmacDrbgReseed } from '../crypto/hmac-drbg';
import { fromHex, toHex } from '../crypto/utils';
import { PYTHON_SOLUTION, PYTHON_STARTER } from '../student-challenge';
import {
  createStatePredictionGame,
  explainPrediction,
  STATE_PREDICTION_MESSAGES,
  type StatePredictionMode,
} from './state-prediction';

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

async function independentPrediction(view: PublicView, skipAdditionalInput = false): Promise<Uint8Array> {
  let key: Uint8Array = new Uint8Array(view.k);
  let value: Uint8Array = new Uint8Array(view.v);
  if (view.additional_input.length && !skipAdditionalInput) [key, value] = await update(key, value, view.additional_input);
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
    await expect(game.oracles.view(null)).rejects.toThrow(/only once/);
    expect(PYTHON_STARTER).toBe(starterFile);
    expect(PYTHON_SOLUTION).toBe(solutionFile);
  });
  it('refuses a list of 32 numbers, as the Python kit does', async () => {
    const game = await createStatePredictionGame('continuous', platform(fixture.scenarios[0]!));
    expect(() => game.parseResult(Array.from({ length: 32 }, () => 0))).toThrow(
      'predict(scenario) must return bytes (a byte array of exactly 32 bytes), but it returned a list.',
    );
    expect(() => game.parseResult('00')).toThrow('but it returned text (str).');
    expect(() => game.parseResult(7)).toThrow('but it returned a number.');
    expect(() => game.parseResult(true)).toThrow('but it returned True or False (bool).');
    expect(() => game.parseResult({ k: new Uint8Array(32) })).toThrow('but it returned a dict.');
    expect(() => game.parseResult(new Uint8Array(33))).toThrow(
      'Wrong length: predict(scenario) must return exactly 32 bytes, but it returned 33.',
    );
  });

  it('compares all 32 bytes: a wrong last byte loses', async () => {
    const game = await createStatePredictionGame('continuous', platform(fixture.scenarios[2]!));
    const prediction = fromHex(fixture.scenarios[2]!.nextOutput);
    prediction[31] ^= 1;
    await game.oracles.view(null);
    await expect(game.finish(game.parseResult(prediction))).resolves.toMatchObject({ won: false });
  });

  it('control: the same program without the additional-input Update loses', async () => {
    for (const expected of fixture.scenarios) {
      const game = await createStatePredictionGame('continuous', platform(expected));
      const view = (await game.oracles.view(null)) as unknown as PublicView;
      const control = await independentPrediction(view, true);
      expect(toHex(control)).not.toBe(expected.nextOutput);
      await expect(game.finish(game.parseResult(control))).resolves.toMatchObject({ won: false });
    }
  });

  it('judges the reseeded exercise against the output after the reseed', async () => {
    for (const expected of fixture.scenarios) {
      const game = await createStatePredictionGame('reseeded', platform(expected));
      await game.oracles.view(null);
      await expect(game.finish(game.parseResult(fromHex(expected.reseededOutput)))).resolves.toMatchObject({ won: true });
    }
  });

  it('view shows exactly the stolen state before the reseed and nothing secret', async () => {
    const expected = fixture.scenarios[0]!;
    const game = await createStatePredictionGame('reseeded', platform(expected));
    const view = (await game.oracles.view(null)) as unknown as PublicView;
    expect(Object.keys(view).sort()).toEqual(['additional_input', 'condition', 'k', 'requested_bytes', 'reseed_counter', 'v']);
    expect(view.condition).toBe('reseeded');
    expect(toHex(view.k)).toBe(expected.stolenK);
    expect(toHex(view.v)).toBe(expected.stolenV);
    expect(view.reseed_counter).toBe(expected.reseedCounter);
    expect(toHex(view.additional_input)).toBe(expected.additionalInput);
    expect(view.requested_bytes).toBe(32);
    const outcome = await game.finish(game.parseResult(new Uint8Array(32)));
    expect(Object.keys(outcome.record as object).sort()).toEqual([
      'additional_input_bytes',
      'condition',
      'returned_bytes',
      'stolen_reseed_counter',
    ]);
  });

  it('view(None) is the only accepted argument, and a refusal ends the game', async () => {
    for (const argument of [[], 0, '', [null, null]]) {
      const game = await createStatePredictionGame('continuous', platform(fixture.scenarios[0]!));
      await expect(game.oracles.view(argument)).rejects.toThrow(STATE_PREDICTION_MESSAGES.viewArgument);
      await expect(game.oracles.view(null)).rejects.toThrow(/game has ended/);
    }
  });

  it('a second view ends the game even when the program catches the error', async () => {
    const expected = fixture.scenarios[1]!;
    const game = await createStatePredictionGame('continuous', platform(expected));
    await game.oracles.view(null);
    await expect(game.oracles.view(null)).rejects.toThrow(STATE_PREDICTION_MESSAGES.viewOnce);
    await expect(game.finish(game.parseResult(fromHex(expected.nextOutput)))).rejects.toThrow(/game has ended/);
  });

  describe('fresh randomness', () => {
    afterEach(() => vi.restoreAllMocks());

    it('every game draws its four secrets from crypto.getRandomValues', async () => {
      const draw = vi.spyOn(crypto, 'getRandomValues');
      const first = (await (await createStatePredictionGame('reseeded')).oracles.view(null)) as unknown as PublicView;
      const second = (await (await createStatePredictionGame('reseeded')).oracles.view(null)) as unknown as PublicView;
      expect(draw.mock.calls.map(([array]) => (array as Uint8Array).length)).toEqual([48, 16, 17, 48, 48, 16, 17, 48]);
      expect(toHex(first.k)).not.toBe(toHex(second.k));
      expect(toHex(first.v)).not.toBe(toHex(second.v));
      expect(toHex(first.additional_input)).not.toBe(toHex(second.additional_input));
    });
  });

  it('explains each outcome in plain words, the same as the kit', async () => {
    expect(explainPrediction('continuous', true)).toEqual({
      title: 'Predicted the next 32 bytes',
      detail: 'The stolen K and V were still the generator state, so running Generate on them gave the same 32 bytes.',
    });
    expect(explainPrediction('continuous', false)).toEqual({
      title: 'Prediction did not match',
      detail: 'Your 32 bytes are not the next output. Check the Update step with additional_input before the output block.',
    });
    expect(explainPrediction('reseeded', true).detail).toBe(
      'Your bytes matched the output after the secret reseed. By chance this happens only with probability about 2^-256.',
    );
    expect(explainPrediction('reseeded', false).detail).toBe(
      'The secret reseed changed K and V before Generate, so a prediction from the stolen state does not match.',
    );
    const expected = fixture.scenarios[0]!;
    const game = await createStatePredictionGame('reseeded', platform(expected));
    await game.oracles.view(null);
    await expect(game.finish(game.parseResult(fromHex(expected.nextOutput)))).resolves.toMatchObject(explainPrediction('reseeded', false));
  });
});
