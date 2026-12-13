def predict(scenario) -> bytes:
    view = scenario.view(None)
    # TODO: advance view["k"] and view["v"] using HMAC_DRBG Generate.
    _ = view
    return bytes(32)
