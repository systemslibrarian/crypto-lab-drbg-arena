import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/predict.py?raw';
import solution from '../python/solutions/predict_next.py?raw';
import { createStatePredictionGame } from './challenge/state-prediction';
import { withReading } from './reading';

export const PYTHON_STARTER = starter;
export const PYTHON_SOLUTION = solution;

/** One line added to the shared Python quick reference: this game's object and its one method. */
export const QUICK_REFERENCE_NOTE =
  'In this Challenge the game object is called scenario. It has one method: view = scenario.view(None), once per game. predict returns exactly 32 bytes.';

const shared = {
  inputHint: 'Return exactly 32 bytes: the next HMAC_DRBG output, made with the given additional_input.',
  apiHint: 'Call view(null) once. It returns condition, k, v, reseed_counter, additional_input and requested_bytes. Return exactly 32 bytes.',
  starter: 'function predict() { return new Uint8Array(32); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: 'def predict(scenario) -> bytes: call scenario.view(None) once. It returns a dict with condition, k, v, reseed_counter, additional_input and requested_bytes. Return exactly 32 bytes.',
  },
  worked: {
    source: 'function predict() { return new Uint8Array(32); }',
    pythonSource: PYTHON_SOLUTION,
    title: 'Run HMAC_DRBG Generate on the stolen state',
    prediction: 'It wins every game in exercise 1. In exercise 2 it loses every game: after the secret reseed, 32 bytes made without the reseed entropy match only by chance, with probability about 2^-256.',
    explanation: 'HMAC_DRBG Generate uses only K, V and the additional input. It adds no new randomness. So the program does the same steps as the generator: it mixes the additional input into K and V (the Update step), and then V = HMAC(K, V) is the 32-byte output. In exercise 2 the generator first reseeds: it mixes 48 fresh secret bytes into K and V. The program never sees these bytes, so it cannot compute the new K and V, and its prediction fails. A reseed with fresh, secret entropy is what protects the output after a state theft.',
  },
} as const;

const exercises: StudentExercise<Uint8Array>[] = [
  {
    id: 'challenge-continuous',
    label: '1. Stolen state: predict the next output',
    description: 'Use the stolen K and V to compute the next 32 output bytes.',
    ...shared,
    metric: {
      kind: 'prediction',
      explanation: 'Each game uses fresh random entropy, a fresh nonce and a fresh additional input. A correct program wins every game. The page shows the share of games won and its 95% Wilson interval.',
    },
    card: withReading('challenge-continuous', {
      construction: 'This lab’s HMAC_DRBG with HMAC-SHA-256 (the code of Exhibit 2), after two 32-byte Generate calls.',
      game: 'You get a copy of the state: K, V and the reseed counter. You also get the additional_input of the next request. Predict the 32 output bytes of that request.',
      budget: 'One call to view(None) in each game. A second call, or an answer that is not exactly 32 bytes, ends the run with an error (never a win).',
      predict: 'What share of games should a correct program win? Does Generate add any new randomness?',
      notes: ['Your program only computes. The page checks every answer with the lab’s own HMAC_DRBG code.'],
    }),
    createGame: () => createStatePredictionGame('continuous'),
  },
  {
    id: 'challenge-reseeded',
    label: '2. Control: a reseed after the theft',
    description: 'Run the same program. Now the generator reseeds with fresh secret entropy after the theft.',
    ...shared,
    metric: {
      kind: 'prediction',
      explanation: 'Each game reseeds with 48 new secret bytes. An answer made without them matches the new output only by chance: probability about 2^-256 in each game. So expect 0 wins.',
    },
    card: withReading('challenge-reseeded', {
      construction: 'The same HMAC_DRBG. After the theft it calls Reseed with 48 fresh secret bytes, then Generate.',
      game: 'You get the same view as in exercise 1: the state before the reseed. The page then reseeds with entropy that you never see, and checks your 32 bytes against the next output.',
      budget: 'One call to view(None) in each game. The reseed entropy and the new K and V stay in the page. Your program never receives them.',
      predict: 'How many games will your exercise 1 program win now? What is the chance that one 32-byte guess is right?',
      notes: ['This game assumes that the reseed entropy is fresh and secret. It does not test a weak entropy source, large requests or side channels.'],
    }),
    createGame: () => createStatePredictionGame('reseeded'),
  },
];

/** Add this game's own line to the shared Python quick reference. */
function addQuickReferenceNote(panel: HTMLElement): void {
  const list = [...panel.querySelectorAll('details')]
    .find((details) => details.querySelector('summary')?.textContent?.includes('Python quick reference'))
    ?.querySelector('ul');
  if (!list) return;
  const item = document.createElement('li');
  item.dataset.drbgNote = '';
  item.textContent = QUICK_REFERENCE_NOTE;
  list.prepend(item);
}

export function mountDrbgArenaChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises,
    kind: 'Predict',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python program that uses a stolen HMAC_DRBG state to predict the next output. Then see how a reseed with fresh entropy stops it.',
    intro: 'HMAC_DRBG keeps a secret state: two 32-byte values, K and V. Its next output is computed from this state alone, with no new randomness. So an attacker who steals K and V can compute the next output too. A reseed mixes new secret entropy into the state, and then the stolen copy no longer helps.',
    rules: 'Each game makes a new generator from fresh random entropy and a nonce, and asks it for two 32-byte outputs. Then the state is stolen. scenario.view(None) gives you K, V, the reseed counter and the additional_input of the next request. Call view(None) only once. Return exactly 32 bytes. You win if they equal the next output: a Generate call for 32 bytes with that additional_input. In exercise 2 the generator first reseeds with 48 secret bytes that you never see, and then makes the same request.',
    runtimeHint: 'Your program runs in a separate, isolated Python worker, with a limit of 4 seconds for each game. It receives only what view(None) returns. The entropy, the reseed entropy and the correct answer stay in the page.',
    traceHint: 'The last game below shows your view(None) call and the result. It never shows the entropy, the reseed entropy or the correct answer.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down the HMAC_DRBG Update and Generate steps from SP 800-90A before you open the worked solution.',
        'Run your program on exercise 1 and explain why it wins every game.',
        'Switch to exercise 2 and run the same program without changes.',
        'Explain why 0 wins fits the chance of about 2^-256, and why 0 wins does not prove that a real entropy source is good.',
      ],
      handIn: 'Hand in your Python program, the wins and Wilson intervals for both exercises, and one sentence on what the reseed entropy must be for exercise 2 to hold.',
    },
    defaultTrials: 20,
    maxTrials: 100,
    pythonKit: { href: 'drbg-arena-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'drbg-arena-state-prediction.json',
    onMount: addQuickReferenceNote,
  });
}
