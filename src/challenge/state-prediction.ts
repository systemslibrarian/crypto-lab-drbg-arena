import {
  createBudgetedGame,
  readBytes,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  hmacDrbgGenerate,
  hmacDrbgInstantiate,
  hmacDrbgReseed,
  type HmacDrbgState,
} from '../crypto/hmac-drbg';

export type StatePredictionMode = 'continuous' | 'reseeded';

const OUTPUT_BYTES = 32;

export interface StatePredictionPlatform {
  bytes(length: number, purpose: 'entropy' | 'nonce' | 'additional-input' | 'reseed-entropy'): Uint8Array;
}

const webPlatform: StatePredictionPlatform = {
  bytes(length): Uint8Array {
    return crypto.getRandomValues(new Uint8Array(length));
  },
};

const equalBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

const copyState = (state: HmacDrbgState): HmacDrbgState => ({
  K: state.K.slice(),
  V: state.V.slice(),
  reseedCounter: state.reseedCounter,
});

/** A fresh HMAC_DRBG state-prediction game backed by the lab's authoritative implementation. */
export async function createStatePredictionGame(
  mode: StatePredictionMode,
  platform: StatePredictionPlatform = webPlatform,
): Promise<StudentGame<Uint8Array>> {
  const entropy = platform.bytes(48, 'entropy');
  const nonce = platform.bytes(16, 'nonce');
  const additionalInput = platform.bytes(17, 'additional-input');
  const reseedEntropy = platform.bytes(48, 'reseed-entropy');
  if (entropy.length !== 48 || nonce.length !== 16 || additionalInput.length !== 17 || reseedEntropy.length !== 48) {
    throw new Error('The state-prediction platform returned an invalid byte width.');
  }

  let state = await hmacDrbgInstantiate(entropy, nonce);
  state = (await hmacDrbgGenerate(state, OUTPUT_BYTES)).state;
  state = (await hmacDrbgGenerate(state, OUTPUT_BYTES)).state;
  const stolen = copyState(state);
  const targetState = mode === 'reseeded' ? await hmacDrbgReseed(copyState(stolen), reseedEntropy) : copyState(stolen);
  const target = (await hmacDrbgGenerate(targetState, OUTPUT_BYTES, additionalInput)).output;

  const publicView: WireValue = {
    condition: mode,
    k: stolen.K,
    v: stolen.V,
    reseed_counter: stolen.reseedCounter,
    additional_input: additionalInput,
    requested_bytes: OUTPUT_BYTES,
  };

  return createBudgetedGame({
    budget: 0,
    publicLimit: 1,
    methods: {
      view: {
        counted: false,
        run(argument): WireValue {
          if (argument !== null) throw new TypeError('Call view(None).');
          return publicView;
        },
      },
    },
    parseResult(raw) {
      return readBytes(raw, 'predict(scenario)', { exact: OUTPUT_BYTES });
    },
    judge(prediction) {
      const won = equalBytes(prediction, target);
      return {
        won,
        title: won ? 'Predicted the next 32 bytes' : 'Prediction did not match',
        detail:
          mode === 'continuous'
            ? won
              ? 'The stolen K and V were still the active state, so the exact SP 800-90A transition reproduced the next output.'
              : 'The returned bytes did not match the authoritative HMAC_DRBG Generate result from the stolen state.'
            : won
              ? 'The stale-state prediction happened to match after a hidden fresh-entropy reseed.'
              : 'The hidden fresh-entropy reseed replaced the stolen state before Generate, so this stale-state prediction did not match.',
        record: {
          condition: mode,
          returned_bytes: prediction.length,
          stolen_reseed_counter: stolen.reseedCounter,
          additional_input_bytes: additionalInput.length,
        },
      };
    },
  });
}

export const STATE_PREDICTION_BYTES = OUTPUT_BYTES;
