import hashlib
import hmac


def _mac(key: bytes, data: bytes) -> bytes:
    # HMAC_DRBG uses HMAC-SHA-256 for every step.
    return hmac.new(key, data, hashlib.sha256).digest()


def _update(key: bytes, value: bytes, provided_data: bytes) -> tuple[bytes, bytes]:
    # HMAC_DRBG Update: mix provided_data into K and V.
    key = _mac(key, value + b"\x00" + provided_data)
    value = _mac(key, value)
    if provided_data:
        key = _mac(key, value + b"\x01" + provided_data)
        value = _mac(key, value)
    return key, value


def predict(scenario) -> bytes:
    view = scenario.view(None)
    key = view["k"]
    value = view["v"]
    additional_input = view["additional_input"]

    # Generate first mixes the additional input into K and V.
    if additional_input:
        key, value = _update(key, value, additional_input)

    # Then each output block is V = HMAC(K, V). No new randomness enters,
    # so the stolen K and V give exactly the generator's output.
    output = b""
    while len(output) < view["requested_bytes"]:
        value = _mac(key, value)
        output += value

    # Generate would now update K and V again for the next request.
    # The game checks only this request, so we can stop here.
    return output[:view["requested_bytes"]]
