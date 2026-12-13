"""Native, dependency-free mirror of the DRBG Arena prediction contract."""

import hashlib
import hmac
import secrets

OUTPUT_BYTES = 32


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


class PredictionGame:
    def __init__(self, mode="continuous", fixture=None):
        if mode not in ("continuous", "reseeded"):
            raise GameError("mode must be continuous or reseeded")
        self.mode = mode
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
        self.stolen = (bytes(state[0]), bytes(state[1]), state[2])
        target_state = reseed(self.stolen, reseed_entropy) if mode == "reseeded" else self.stolen
        self.target, _ = generate(target_state, OUTPUT_BYTES, additional_input)
        self.additional_input = additional_input
        self._view_calls = 0
        self._closed = False
        self._failure = None

    def _check(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("this game has ended")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def view(self, argument):
        self._check()
        if argument is not None:
            self._fail("call view(None)")
        self._view_calls += 1
        if self._view_calls > 1:
            self._fail("view may be called once")
        return {
            "condition": self.mode,
            "k": bytes(self.stolen[0]),
            "v": bytes(self.stolen[1]),
            "reseed_counter": self.stolen[2],
            "additional_input": bytes(self.additional_input),
            "requested_bytes": OUTPUT_BYTES,
        }

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("predict(scenario) must return bytes")
        if len(answer) != OUTPUT_BYTES:
            self._fail(f"predict(scenario) must return exactly {OUTPUT_BYTES} bytes")
        self._closed = True
        return hmac.compare_digest(answer, self.target)


def create_game(mode="continuous", fixture=None):
    return PredictionGame(mode, fixture)
