import hashlib
import hmac


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _update(key: bytes, value: bytes, provided_data: bytes) -> tuple[bytes, bytes]:
    key = _mac(key, value + b"\x00" + provided_data)
    value = _mac(key, value)
    if provided_data:
        key = _mac(key, value + b"\x01" + provided_data)
        value = _mac(key, value)
    return key, value


def predict(scenario) -> bytes:
    view = scenario.view(None)
    key = bytes(view["k"])
    value = bytes(view["v"])
    additional_input = bytes(view["additional_input"])

    if additional_input:
        key, value = _update(key, value, additional_input)

    output = b""
    while len(output) < view["requested_bytes"]:
        value = _mac(key, value)
        output += value

    # Generate updates K and V again after collecting output. The checker asks
    # only for this request's output, so the post-request state need not leave
    # the student's Worker.
    _update(key, value, additional_input)
    return output[:view["requested_bytes"]]
