// Tier B mutation gate for the DRBG Arena Challenge. Each deliberate mistake
// below breaks one part of a win rule, one limit, the fresh randomness, what
// view(None) discloses or an outcome text. Each must move the production
// artifact and fail its named owner; then the source is restored byte-for-byte,
// the artifact returns to the original hash, and every owner passes again.
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const sourceFile = 'src/challenge/state-prediction.ts';
const mutations = [
  {
    name: 'authoritative HMAC_DRBG prediction win check inverted',
    before: 'const won = equalBytes(prediction, target);',
    after: 'const won = !equalBytes(prediction, target);',
    owningTest: 'requires exact bytes and judges only the authoritative target',
  },
  {
    name: 'only the first 16 bytes are compared',
    before: 'a.length === b.length && a.every((byte, index) => byte === b[index]);',
    after: 'a.length === b.length && a.slice(0, 16).every((byte, index) => byte === b[index]);',
    owningTest: 'compares all 32 bytes: a wrong last byte loses',
  },
  {
    name: 'the target ignores the additional input',
    before: '(await hmacDrbgGenerate(targetState, OUTPUT_BYTES, additionalInput)).output',
    after: '(await hmacDrbgGenerate(targetState, OUTPUT_BYTES)).output',
    owningTest: 'control: the same program without the additional-input Update loses',
  },
  {
    name: 'the reseeded exercise never reseeds',
    before: "mode === 'reseeded' ? await hmacDrbgReseed(copyState(stolen), reseedEntropy) : copyState(stolen)",
    after: "mode === 'reseeded' && reseedEntropy.length < 0 ? await hmacDrbgReseed(copyState(stolen), reseedEntropy) : copyState(stolen)",
    owningTest: 'judges the reseeded exercise against the output after the reseed',
  },
  {
    name: 'a list of numbers is accepted as bytes',
    before: 'const bytes = raw instanceof Uint8Array ? raw : undefined;',
    after: 'const bytes = raw instanceof Uint8Array ? raw : Array.isArray(raw) ? Uint8Array.from(raw as number[]) : undefined;',
    owningTest: 'refuses a list of 32 numbers, as the Python kit does',
  },
  {
    name: 'answers longer than 32 bytes are accepted',
    before: 'if (bytes.length !== OUTPUT_BYTES) {',
    after: 'if (bytes.length < OUTPUT_BYTES) {',
    owningTest: 'refuses a list of 32 numbers, as the Python kit does',
  },
  {
    name: 'view accepts any argument',
    before: 'if (argument !== null) throw new TypeError(STATE_PREDICTION_MESSAGES.viewArgument);',
    after: 'if (argument === Symbol.iterator) throw new TypeError(STATE_PREDICTION_MESSAGES.viewArgument);',
    owningTest: 'view(None) is the only accepted argument, and a refusal ends the game',
  },
  {
    name: 'view may be called twice',
    before: 'if (views > 1) throw new Error(STATE_PREDICTION_MESSAGES.viewOnce);',
    after: 'if (views > 2) throw new Error(STATE_PREDICTION_MESSAGES.viewOnce);',
    owningTest: 'a second view ends the game even when the program catches the error',
  },
  {
    name: 'view shows the key after the reseed',
    before: 'k: stolen.K,',
    after: 'k: targetState.K,',
    owningTest: 'view shows exactly the stolen state before the reseed and nothing secret',
  },
  {
    name: 'every game uses the same secrets',
    before: 'return crypto.getRandomValues(new Uint8Array(length));',
    after: 'return new Uint8Array(length).fill(7);',
    owningTest: 'every game draws its four secrets from crypto.getRandomValues',
  },
  {
    name: 'the win and loss titles are swapped',
    before: "const title = won ? 'Predicted the next 32 bytes' : 'Prediction did not match';",
    after: "const title = won ? 'Prediction did not match' : 'Predicted the next 32 bytes';",
    owningTest: 'explains each outcome in plain words, the same as the kit',
  },
];

function run(command, args, timeout = 300_000) {
  return spawnSync(command, args, {
    encoding: 'utf8',
    env: { ...process.env, CI: '1', NO_COLOR: '1' },
    maxBuffer: 32 * 1024 * 1024,
    timeout,
  });
}

function output(result) {
  return `${result.stdout ?? ''}${result.stderr ?? ''}`;
}

function requirePass(result, label) {
  if (result.status !== 0 || result.error || result.signal) {
    throw new Error(`${label} failed (status ${result.status}, signal ${result.signal ?? 'none'}):\n${output(result).slice(-4000)}`);
  }
}

function build(label) {
  requirePass(run('npm', ['run', 'build']), label);
}

function artifactHash() {
  const hash = createHash('sha256');
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else hash.update(path).update(readFileSync(path));
    }
  };
  walk('dist');
  return hash.digest('hex');
}

const pattern = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function owner(owningTest) {
  return run('npx', ['vitest', 'run', 'src/challenge/state-prediction.test.ts', '-t', pattern(owningTest)]);
}

function requireOwnerGreen(result, label) {
  requirePass(result, label);
  const text = output(result);
  if (!/Tests\s+1 passed\b/.test(text) || /Tests\s+1 failed\b/.test(text)) {
    throw new Error(`${label} did not run exactly one passing owner:\n${text.slice(-3000)}`);
  }
}

if (run('git', ['diff', '--quiet', 'HEAD', '--', sourceFile]).status !== 0) {
  throw new Error(`commit ${sourceFile} before running the Challenge mutation`);
}

const original = readFileSync(sourceFile, 'utf8');
for (const mutation of mutations) {
  if (original.split(mutation.before).length !== 2) throw new Error(`the source anchor of "${mutation.name}" must occur exactly once`);
}
const owners = [...new Set(mutations.map((mutation) => mutation.owningTest))];

build('baseline build');
const baselineHash = artifactHash();
for (const owningTest of owners) requireOwnerGreen(owner(owningTest), `baseline owner "${owningTest}"`);

const evidence = [];
let mutationFailure;
let restorationFailure;
try {
  for (const mutation of mutations) {
    writeFileSync(sourceFile, original.replace(mutation.before, mutation.after));
    const diff = output(run('git', ['diff', '--no-ext-diff', '--', sourceFile], 60_000));
    if (!diff.trim()) throw new Error(`"${mutation.name}" produced no source diff`);
    build(`mutant build "${mutation.name}"`);
    const mutantHash = artifactHash();
    if (mutantHash === baselineHash) throw new Error(`"${mutation.name}": production artifact hash did not move`);
    const result = owner(mutation.owningTest);
    const text = output(result);
    if (result.status === 0) throw new Error(`"${mutation.name}" survived its owner`);
    if (!text.includes(mutation.owningTest) || !/Tests\s+1 failed\b/.test(text)) {
      throw new Error(`the named owner of "${mutation.name}" did not fail exactly once:\n${text.slice(-3000)}`);
    }
    const failureExcerpt = text
      .split('\n')
      .filter((line) => /AssertionError|expected|received|FAIL/.test(line))
      .slice(0, 8);
    evidence.push({
      name: mutation.name,
      owningTest: mutation.owningTest,
      mutantHash,
      sourceDiffNonEmpty: true,
      artifactHashMoved: true,
      owningTestFailed: true,
      failureExcerpt,
    });
    console.info(`caught: ${mutation.name}`);
    writeFileSync(sourceFile, original);
  }
} catch (error) {
  mutationFailure = error;
} finally {
  writeFileSync(sourceFile, original);
  try {
    if (readFileSync(sourceFile, 'utf8') !== original) throw new Error('source did not restore byte-for-byte');
    build('restored build');
    if (artifactHash() !== baselineHash) throw new Error('restored production hash differs from baseline');
  } catch (error) {
    restorationFailure = error;
  }
}

if (restorationFailure) throw restorationFailure;
if (mutationFailure) throw mutationFailure;
for (const owningTest of owners) requireOwnerGreen(owner(owningTest), `restored owner "${owningTest}"`);

writeFileSync(
  'challenge-mutation-evidence.json',
  `${JSON.stringify(
    {
      sourceFile,
      sourceSha256: createHash('sha256').update(original).digest('hex'),
      baselineHash,
      caught: evidence.length,
      total: mutations.length,
      restoredGreen: true,
      mutations: evidence,
    },
    null,
    2,
  )}\n`,
);
console.info(`caught ${evidence.length}/${mutations.length} Tier B Challenge mutations; source and production artifact restored exactly`);
