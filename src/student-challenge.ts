import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/predict.py?raw';
import solution from '../python/solutions/predict_next.py?raw';
import { createStatePredictionGame } from './challenge/state-prediction';
import { withReading } from './reading';

export const PYTHON_STARTER = starter;
export const PYTHON_SOLUTION = solution;

const shared = {
  inputHint: 'Return exactly 32 bytes: the next HMAC_DRBG output for the public additional_input value.',
  apiHint: 'Call view(null) once. It returns condition, k, v, reseed_counter, additional_input and requested_bytes. Return a Uint8Array of exactly 32 bytes.',
  starter: 'function predict() { return new Uint8Array(32); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: 'def predict(scenario) -> bytes calls scenario.view(None) once and returns exactly 32 bytes.',
  },
  worked: {
    source: 'function predict() { return new Uint8Array(32); }',
    pythonSource: PYTHON_SOLUTION,
    title: 'Advance the stolen HMAC_DRBG state',
    prediction: 'The program succeeds on every continuous-state trial. After a hidden fresh-entropy reseed, the same stale-state prediction has probability one in two to the power of 256 of matching by chance.',
    explanation: 'The program implements HMAC_DRBG Update and Generate from the exposed K and V. It never sees the reseed entropy, so the control deliberately runs the same prediction against a state it cannot reconstruct.',
  },
} as const;

const exercises: StudentExercise<Uint8Array>[] = [
  {
    id: 'challenge-continuous',
    label: 'Continuous state: predict after theft',
    description: 'Advance the exact stolen state and return the next 32 output bytes.',
    ...shared,
    metric: {
      kind: 'prediction',
      explanation: 'Every trial samples fresh initial entropy and a public additional input. Exact state simulation should succeed on every trial; the run reports the measured success rate and Wilson interval.',
    },
    card: withReading('challenge-continuous', {
      construction: 'The existing browser HMAC_DRBG implementation after two 32-byte Generate calls',
      game: 'Receive copied K, V, reseed counter and the next public additional input, then predict the next 32 bytes.',
      budget: 'One immutable public view. Wrong return types or any width other than 32 bytes fail closed.',
      predict: 'The worked program should succeed exactly because the stolen state remains active and the transition is deterministic.',
      notes: ['The browser remains the authoritative oracle; Python reproduces one transition and never replaces the lab’s cryptographic implementation.'],
    }),
    createGame: () => createStatePredictionGame('continuous'),
  },
  {
    id: 'challenge-reseeded',
    label: 'Fresh reseed: stale prediction control',
    description: 'Run the same prediction after the browser secretly reseeds from fresh entropy.',
    ...shared,
    metric: {
      kind: 'prediction',
      explanation: 'Every trial uses an independent hidden 48-byte reseed input. A fixed 32-byte stale-state prediction matches the fresh output with baseline probability 2^-256; the run reports its Wilson success interval.',
    },
    card: withReading('challenge-reseeded', {
      construction: 'The same stolen HMAC_DRBG state, followed by the existing Reseed and Generate implementations',
      game: 'Receive only the pre-reseed public view; the browser adds hidden fresh entropy before checking the 32-byte prediction.',
      budget: 'One immutable public view. Reseed entropy and post-reseed K and V never cross the Worker bridge.',
      predict: 'The stale-state program should record zero successes at classroom trial counts; its exact random-match baseline is 2^-256.',
      notes: ['This tests one successful fresh-entropy reseed. It does not model entropy-source failure, request batching, or implementation side channels.'],
    }),
    createGame: () => createStatePredictionGame('reseeded'),
  },
];

export function mountDrbgArenaChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises,
    kind: 'Predict',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write Python that predicts HMAC_DRBG output from stolen state, then measure what a fresh reseed changes.',
    intro: 'A stolen generator state reveals future output until fresh hidden entropy changes that state. Your program advances the exposed HMAC_DRBG state to predict one request. Running the same code after a reseed shows the precise boundary between deterministic state continuation and recovery from compromise.',
    rules: 'Every trial samples fresh initial entropy, nonce, public additional input and hidden reseed entropy. The state is copied immediately after two 32-byte Generate calls. Call view(None) once and return exactly 32 bytes. Continuous mode checks the next Generate result from that state. Reseeded mode first applies the hidden fresh entropy and then checks the same request.',
    runtimeHint: 'Python runs in an isolated Worker with an external deadline. Only copied pre-reseed state and public request fields cross the bridge; hidden reseed entropy and target output stay in the browser.',
    traceHint: 'The transcript records only the public copied view and the checker decision. Exported records omit entropy, post-reseed state and target output.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Derive the HMAC_DRBG Update and Generate steps before loading the worked program.',
        'Run the continuous-state condition and explain the measured exact prediction.',
        'Switch to the fresh-reseed control without changing the program.',
        'Explain why zero observed successes is consistent with the 2^-256 baseline but is not a measured proof of entropy quality.',
      ],
      handIn: 'Submit the Python source, both run identifiers, successes and Wilson intervals, plus one sentence naming the successful fresh-reseed assumption.',
    },
    defaultTrials: 20,
    maxTrials: 100,
    pythonKit: { href: 'drbg-arena-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'drbg-arena-state-prediction.json',
  });
}
