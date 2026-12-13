# DRBG Arena Python kit

Write `def predict(scenario) -> bytes:` and run it against the same two-condition contract as the browser:

```bash
python3 run_game.py starters/predict.py --mode continuous --trials 20
python3 run_game.py solutions/predict_next.py --mode continuous --trials 20
python3 run_game.py solutions/predict_next.py --mode reseeded --trials 20
```

`scenario.view(None)` may be called once. It returns copied pre-reseed `k` and `v` bytes, the `reseed_counter`, the public `additional_input`, the requested width, and the selected condition. Return exactly 32 `bytes`; text, integers, lists, `bytearray`, and other widths fail closed.

`oracle.py` implements HMAC_DRBG with Python's standard-library `hmac` and `hashlib`. The browser independently uses its existing Web Crypto implementation. `fixtures/state-prediction.json` pins multi-step Instantiate, Generate, Reseed and additional-input values that both implementations reproduce.

The helpers `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, and `complement` are in scope. A successful continuous prediction demonstrates deterministic continuation from stolen state. The reseeded control assumes a successful independent fresh-entropy input; it does not certify an entropy source or model implementation side channels.
