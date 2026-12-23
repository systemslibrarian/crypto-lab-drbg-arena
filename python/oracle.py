"""The DRBG Arena Challenge game in plain Python (standard library only).

The same rules, limits and messages as the page. run_game.py keeps this game in
its own process; your program gets only scenario.view(None).
"""

import hashlib
import hmac
import secrets

OUTPUT_BYTES = 32
EXERCISES = ("continuous", "reseeded")

# The texts a student sees. The page (src/challenge/state-prediction.ts) uses the same words.
VIEW_ARGUMENT = "Call view(None)."
VIEW_ONCE = "view(None) may be called only once in each game."


class GameError(Exception):
    pass


def _mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def update(key, value, provided_data=b""):
    provided_data = bytes(provided_data)
    key = _mac(bytes(key), bytes(value) + b"\x00" + provided_data)
    value = _mac(key, bytes(value))
    if provided_data:
        key = _mac(key, value + b"\x01" + provided_data)
        value = _mac(key, value)
    return key, value


def instantiate(entropy, nonce=b"", personalization=b""):
    key = bytes(32)
    value = bytes([1]) * 32
    key, value = update(key, value, bytes(entropy) + bytes(nonce) + bytes(personalization))
    return key, value, 1


def generate(state, requested_bytes, additional_input=b""):
    key, value, counter = state
    additional_input = bytes(additional_input)
    if additional_input:
        key, value = update(key, value, additional_input)
    output = b""
    while len(output) < requested_bytes:
        value = _mac(key, value)
        output += value
    key, value = update(key, value, additional_input)
    return output[:requested_bytes], (key, value, counter + 1)


def reseed(state, entropy):
    key, value, _ = state
    key, value = update(key, value, bytes(entropy))
    return key, value, 1


def describe_answer(answer):
    """The Python type of a returned value, in the page's words."""
    if isinstance(answer, str):
        return "text (str)"
    if isinstance(answer, bool):
        return "True or False (bool)"
    if isinstance(answer, (int, float)):
        return "a number"
    if isinstance(answer, (list, tuple)):
        return "a list"
    if isinstance(answer, dict):
        return "a dict"
    return type(answer).__name__


def explain(mode, won):
    """The outcome title and detail, as on the page."""
    title = "Predicted the next 32 bytes" if won else "Prediction did not match"
    if mode == "continuous":
        detail = (
            "The stolen K and V were still the generator state, so running Generate on them gave the same 32 bytes."
            if won
            else "Your 32 bytes are not the next output. Check the Update step with additional_input before the output block."
        )
    else:
        detail = (
            "Your bytes matched the output after the secret reseed. By chance this happens only with probability about 2^-256."
            if won
            else "The secret reseed changed K and V before Generate, so a prediction from the stolen state does not match."
        )
    return title, detail


class PredictionGame:
    def __init__(self, mode="continuous", fixture=None):
        if mode not in EXERCISES:
            raise GameError("mode must be continuous or reseeded")
        self._mode = mode
        if fixture is None:
            entropy = secrets.token_bytes(48)
            nonce = secrets.token_bytes(16)
            additional_input = secrets.token_bytes(17)
            reseed_entropy = secrets.token_bytes(48)
        else:
            entropy = bytes.fromhex(fixture["entropy"])
            nonce = bytes.fromhex(fixture["nonce"])
            additional_input = bytes.fromhex(fixture["additionalInput"])
            reseed_entropy = bytes.fromhex(fixture["reseedEntropy"])

        state = instantiate(entropy, nonce)
        _, state = generate(state, OUTPUT_BYTES)
        _, state = generate(state, OUTPUT_BYTES)
        self._stolen = (bytes(state[0]), bytes(state[1]), state[2])
        target_state = reseed(self._stolen, reseed_entropy) if mode == "reseeded" else self._stolen
        self._target, _ = generate(target_state, OUTPUT_BYTES, additional_input)
        self._additional_input = additional_input
        self._view_calls = 0
        self._closed = False
        self._failure = None

    def _check(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game has ended. Start a fresh game.")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def view(self, argument):
        self._check()
        if argument is not None:
            self._fail(VIEW_ARGUMENT)
        self._view_calls += 1
        if self._view_calls > 1:
            self._fail(VIEW_ONCE)
        return {
            "condition": self._mode,
            "k": bytes(self._stolen[0]),
            "v": bytes(self._stolen[1]),
            "reseed_counter": self._stolen[2],
            "additional_input": bytes(self._additional_input),
            "requested_bytes": OUTPUT_BYTES,
        }

    def finish(self, answer):
        """Judge the answer; True for a win. run_game.py turns bytearray into bytes first, as the page does."""
        self._check()
        if type(answer) is not bytes:
            self._fail(
                f"predict(scenario) must return bytes (a byte array of exactly {OUTPUT_BYTES} bytes), "
                f"but it returned {describe_answer(answer)}."
            )
        if len(answer) != OUTPUT_BYTES:
            self._fail(f"Wrong length: predict(scenario) must return exactly {OUTPUT_BYTES} bytes, but it returned {len(answer)}.")
        self._closed = True
        return hmac.compare_digest(answer, self._target)


def create_game(mode="continuous", fixture=None):
    return PredictionGame(mode, fixture)
