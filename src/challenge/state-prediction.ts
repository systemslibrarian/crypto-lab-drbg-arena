import {
  createBudgetedGame,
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

/** The texts a student sees when a rule is broken. python/oracle.py uses the same words. */
export const STATE_PREDICTION_MESSAGES = {
  viewArgument: 'Call view(None).',
  viewOnce: 'view(None) may be called only once in each game.',
} as const;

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

/** The Python type of a returned value, in the words the kit uses too. */
function describeAnswer(raw: unknown): string {
  if (typeof raw === 'string') return 'text (str)';
  if (typeof raw === 'boolean') return 'True or False (bool)';
  if (typeof raw === 'number') return 'a number';
  if (Array.isArray(raw)) return 'a list';
  if (raw && typeof raw === 'object') return 'a dict';
  return typeof raw;
}

/**
 * The answer must be Python bytes (bytearray also arrives as bytes) of exactly
 * 32 bytes. A list of numbers is refused, as in the Python kit.
 */
export function parsePrediction(raw: unknown): Uint8Array {
  const bytes = raw instanceof Uint8Array ? raw : undefined;
  if (!bytes) {
    throw new Error(
      `predict(scenario) must return bytes (a byte array of exactly ${OUTPUT_BYTES} bytes), but it returned ${describeAnswer(raw)}.`,
    );
  }
  if (bytes.length !== OUTPUT_BYTES) {
    throw new Error(`Wrong length: predict(scenario) must return exactly ${OUTPUT_BYTES} bytes, but it returned ${bytes.length}.`);
  }
  return bytes.slice();
}

/** The outcome texts. python/oracle.py uses the same words. */
export function explainPrediction(mode: StatePredictionMode, won: boolean): { title: string; detail: string } {
  const title = won ? 'Predicted the next 32 bytes' : 'Prediction did not match';
  if (mode === 'continuous') {
    return {
      title,
      detail: won
        ? 'The stolen K and V were still the generator state, so running Generate on them gave the same 32 bytes.'
        : 'Your 32 bytes are not the next output. Check the Update step with additional_input before the output block.',
    };
  }
  return {
    title,
    detail: won
      ? 'Your bytes matched the output after the secret reseed. By chance this happens only with probability about 2^-256.'
      : 'The secret reseed changed K and V before Generate, so a prediction from the stolen state does not match.',
  };
}

/** A fresh HMAC_DRBG state-prediction game backed by the lab's own HMAC_DRBG code. */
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

  let views = 0;
  return createBudgetedGame({
    budget: 0,
    // view(None) checks its own once-only rule, so a second call gets a plain message.
    publicLimit: 2,
    methods: {
      view: {
        counted: false,
        run(argument): WireValue {
          if (argument !== null) throw new TypeError(STATE_PREDICTION_MESSAGES.viewArgument);
          views += 1;
          if (views > 1) throw new Error(STATE_PREDICTION_MESSAGES.viewOnce);
          return publicView;
        },
      },
    },
    parseResult: parsePrediction,
    judge(prediction) {
      const won = equalBytes(prediction, target);
      return {
        won,
        ...explainPrediction(mode, won),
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
