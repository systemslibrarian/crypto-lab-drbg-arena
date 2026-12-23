def predict(scenario) -> bytes:
    view = scenario.view(None)  # call it only once; it returns a dict
    k = view["k"]                                # 32 bytes: the stolen key K
    v = view["v"]                                # 32 bytes: the stolen value V
    additional_input = view["additional_input"]  # 17 bytes: used by the next request
    print("K =", k.hex())
    print("V =", v.hex())
    print("additional_input =", additional_input.hex())
    # TODO: compute the next 32 output bytes of HMAC_DRBG Generate
    # from k, v and additional_input. The hmac and hashlib modules work here.
    return bytes(32)  # your answer: exactly 32 bytes
