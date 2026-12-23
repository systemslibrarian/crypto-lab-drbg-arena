# DRBG Arena Python kit

The same Challenge as the page, on your own computer. You need Python 3.10 or newer and nothing else.

## Start here

Write `def predict(scenario) -> bytes:` in a file, then run it:

```bash
python3 run_game.py starters/predict.py
python3 run_game.py solutions/predict_next.py --mode continuous --trials 20
python3 run_game.py solutions/predict_next.py --mode reseeded --trials 20
```

`--mode continuous` (the default) is exercise 1 on the page, "Stolen state: predict the next output".
`--mode reseeded` is exercise 2, "Control: a reseed after the theft". `--trials` is from 1 to 100 (default 20).

## The game

HMAC_DRBG keeps a secret state: two 32-byte values, K and V. Each game makes a new generator from 48 fresh random
bytes of entropy and a 16-byte nonce, and asks it for two 32-byte outputs. Then the state is stolen.

- `scenario.view(None)` returns a dict: `condition` (`"continuous"` or `"reseeded"`), `k` and `v` (32 bytes each),
  `reseed_counter` (3), `additional_input` (17 fresh random bytes, used by the next request) and `requested_bytes` (32).
- Call `view(None)` only once in each game, and only with `None`.
- Return exactly 32 bytes. You win if they equal the generator's next output: a Generate call for 32 bytes with that
  `additional_input`.
- In exercise 2 (`--mode reseeded`) the generator first reseeds with 48 fresh secret bytes that you never see, and
  then makes the same request. An answer made without those bytes matches only by chance, with probability about
  2^-256 in each game.

## Rules, as on the page

- Your program runs in a separate Python process. `scenario` has one method, `view`, and nothing else: the entropy,
  the reseed entropy and the correct answer stay in the other process.
- Each game may take at most 4 seconds.
- `bytes` and `bytearray` both count as bytes. A list of numbers, text, a number or any length other than 32 is an
  error.
- A broken rule (a second `view` call, a wrong argument, a wrong answer type or length) ends the game and the whole
  run, even when your program catches the error. It is never counted as a win or a loss.
- `print(...)` output appears in your terminal.

## What is in the kit

- `starters/predict.py`: the page's starter. It loses, because it returns 32 zero bytes.
- `solutions/predict_next.py`: the page's worked solution, with comments.
- `run_game.py`: plays fresh games against your program and prints the wins and the 95% Wilson interval.
- `oracle.py`: the game, written with Python's own `hmac` and `hashlib`. The page uses the lab's own HMAC_DRBG code
  instead; `fixtures/state-prediction.json` holds values that both must reproduce.
- `labkit/helpers.py`: the helpers that are also in scope on the page: `hex`, `xor`, `blocks`, `concat`, `equal`,
  `complement` and `fill`.
- `tests/test_kit.py`: the kit's own tests (`python3 -m unittest discover -s tests`).

This game assumes that the reseed entropy is fresh and secret. It does not test a weak entropy source, large
requests or side channels.
