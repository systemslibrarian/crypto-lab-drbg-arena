import gc
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
from oracle import GameError, OUTPUT_BYTES, create_game, generate, instantiate, reseed  # noqa: E402
from run_game import GameStopped, Runner  # noqa: E402

SOLUTION = (ROOT / "solutions/predict_next.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters/predict.py").read_text(encoding="utf-8")
# The control: the worked solution with its key step removed (no additional-input Update).
CONTROL = SOLUTION.replace(
    "    if additional_input:\n        key, value = _update(key, value, additional_input)\n", ""
)

# A program that knows the answer (from the fixture) and returns it as the given Python expression.
ANSWER = """
def predict(scenario) -> bytes:
    view = scenario.view(None)
    answer = bytes.fromhex({hex!r})
    return {expression}
"""


def play(source, game, time_limit=4.0):
    with Runner(source, time_limit=time_limit) as runner:
        return runner.play(game)


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/state-prediction.json").read_text(encoding="utf-8"))
        cls.items = cls.fixture["scenarios"]

    def stopped(self, source, game, pattern):
        with self.assertRaisesRegex(GameStopped, pattern):
            play(source, game)

    def test_fixture_independently_reproduces_every_transition(self):
        self.assertEqual(self.fixture["requestedBytes"], OUTPUT_BYTES)
        for item in self.items:
            state = instantiate(bytes.fromhex(item["entropy"]), bytes.fromhex(item["nonce"]))
            _, state = generate(state, OUTPUT_BYTES)
            _, state = generate(state, OUTPUT_BYTES)
            self.assertEqual(state[0].hex(), item["stolenK"])
            self.assertEqual(state[1].hex(), item["stolenV"])
            self.assertEqual(state[2], item["reseedCounter"])
            output, _ = generate(state, OUTPUT_BYTES, bytes.fromhex(item["additionalInput"]))
            self.assertEqual(output.hex(), item["nextOutput"])
            control, _ = generate(reseed(state, bytes.fromhex(item["reseedEntropy"])), OUTPUT_BYTES, bytes.fromhex(item["additionalInput"]))
            self.assertEqual(control.hex(), item["reseededOutput"])

    def test_solution_predicts_every_continuous_fixture_exactly(self):
        for item in self.items:
            self.assertTrue(play(SOLUTION, create_game("continuous", item)))

    def test_solution_fails_every_reseeded_fixture_as_the_stale_control(self):
        for item in self.items:
            self.assertFalse(play(SOLUTION, create_game("reseeded", item)))

    def test_control_without_the_additional_input_update_loses(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        for item in self.items:
            self.assertFalse(play(CONTROL, create_game("continuous", item)))

    def test_starter_is_a_negative_control_in_both_conditions(self):
        for mode in ("continuous", "reseeded"):
            for item in self.items:
                self.assertFalse(play(STARTER, create_game(mode, item)))

    def test_reseeded_game_judges_the_output_after_the_reseed(self):
        for item in self.items:
            source = ANSWER.format(hex=item["reseededOutput"], expression="answer")
            self.assertTrue(play(source, create_game("reseeded", item)))

    def test_all_32_bytes_count(self):
        item = self.items[2]
        wrong = bytes.fromhex(item["nextOutput"])[:31] + bytes([bytes.fromhex(item["nextOutput"])[31] ^ 1])
        self.assertFalse(play(ANSWER.format(hex=wrong.hex(), expression="answer"), create_game("continuous", item)))

    def test_view_shows_the_stolen_state_before_the_reseed(self):
        item = self.items[0]
        view = create_game("reseeded", item).view(None)
        self.assertEqual(sorted(view), ["additional_input", "condition", "k", "requested_bytes", "reseed_counter", "v"])
        self.assertEqual(view["k"].hex(), item["stolenK"])
        self.assertEqual(view["v"].hex(), item["stolenV"])
        self.assertEqual(view["reseed_counter"], item["reseedCounter"])
        self.assertEqual(view["additional_input"].hex(), item["additionalInput"])
        self.assertEqual(view["condition"], "reseeded")
        self.assertEqual(view["requested_bytes"], 32)

    def test_answers_are_converted_as_on_the_page(self):
        item = self.items[1]
        for expression in ("bytearray(answer)", "memoryview(answer)"):
            self.assertTrue(play(ANSWER.format(hex=item["nextOutput"], expression=expression), create_game("continuous", item)))
        refusals = (
            ("list(answer)", "must return bytes .*but it returned a list"),
            ("tuple(answer)", "but it returned a list"),
            ("answer.hex()", r"but it returned text \(str\)"),
            ("7", "but it returned a number"),
            ("True", r"but it returned True or False \(bool\)"),
            ("{'k': answer}", "but it returned a dict"),
            ("answer[:31]", "Wrong length: predict.scenario. must return exactly 32 bytes, but it returned 31"),
            ("answer + b'0'", "but it returned 33"),
            ("None", "finished without returning anything"),
            ("2 ** 60", "too large to send"),
        )
        for expression, pattern in refusals:
            with self.subTest(expression=expression):
                self.stopped(ANSWER.format(hex=item["nextOutput"], expression=expression), create_game("continuous", item), pattern)

    def test_the_game_object_refuses_other_types_itself(self):
        item = self.items[0]
        for answer in (bytearray(32), "00", 0, True, [0] * 32, bytes(31), bytes(33)):
            game = create_game("continuous", item)
            with self.assertRaises(GameError):
                game.finish(answer)

    def test_view_rules_end_the_game_even_when_caught(self):
        item = self.items[0]
        twice = (
            "def predict(scenario) -> bytes:\n"
            "    scenario.view(None)\n"
            "    try:\n"
            "        scenario.view(None)\n"
            "    except Exception:\n"
            "        pass\n"
            f"    return bytes.fromhex({item['nextOutput']!r})\n"
        )
        self.stopped(twice, create_game("continuous", item), "view.None. may be called only once in each game")
        for call in ("scenario.view()", "scenario.view(0)", "scenario.view(None, None)"):
            source = f"def predict(scenario) -> bytes:\n    {call}\n    return bytes(32)\n"
            self.stopped(source, create_game("continuous", item), r"Call view\(None\)\.")
        # The game object itself: the first broken rule is sticky.
        game = create_game("continuous", item)
        game.view(None)
        with self.assertRaisesRegex(GameError, "once"):
            game.view(None)
        with self.assertRaises(GameError):
            game.finish(bytes.fromhex(item["nextOutput"]))

    def test_program_gets_only_view(self):
        source = (
            "def predict(scenario) -> bytes:\n"
            "    assert dir(scenario) == ['view'], dir(scenario)\n"
            "    for name in ('target', '_target', 'finish', '__dict__', '_mode'):\n"
            "        try:\n"
            "            getattr(scenario, name)\n"
            "        except AttributeError:\n"
            "            continue\n"
            "        raise RuntimeError('found ' + name)\n"
            "    scenario.view(None)\n"
            "    return bytes(32)\n"
        )
        self.assertFalse(play(source, create_game("continuous", self.items[0])))

    # Looks for the game itself: an instance of the kit's game class, or a dict holding its fields
    # with the game's own value types. Never only for key names (newer interpreters intern them).
    SEARCH = (
        "import gc\n"
        "def find():\n"
        "    for obj in gc.get_objects():\n"
        "        if type(obj).__name__ == 'PredictionGame':\n"
        "            return obj._target\n"
        "        if isinstance(obj, dict) and isinstance(obj.get('_target'), bytes) and isinstance(obj.get('_stolen'), tuple):\n"
        "            return obj['_target']\n"
        "    return None\n"
    )

    def test_the_game_is_not_in_the_program_process(self):
        source = self.SEARCH + (
            "def predict(scenario) -> bytes:\n"
            "    found = find()\n"
            "    scenario.view(None)\n"
            "    return found if found is not None else bytes(32)\n"
        )
        for mode in ("continuous", "reseeded"):
            for item in self.items:
                self.assertFalse(play(source, create_game(mode, item)))
        # The same search finds a game that does live in the searching process.
        namespace = {}
        exec(self.SEARCH, namespace)
        game = create_game("reseeded", self.items[0])
        gc.collect()
        self.assertEqual(namespace["find"](), bytes.fromhex(self.items[0]["reseededOutput"]))
        del game

    def test_patching_the_kit_in_the_program_process_changes_nothing(self):
        source = (
            "import sys\n"
            "def predict(scenario) -> bytes:\n"
            "    import oracle\n"
            "    oracle.hmac.compare_digest = lambda a, b: True\n"
            "    scenario.view(None)\n"
            "    return bytes(32)\n"
        )
        self.assertFalse(play(source, create_game("reseeded", self.items[0])))

    def test_async_programs_and_time_limit(self):
        item = self.items[0]
        asynchronous = SOLUTION.replace("def predict(scenario)", "async def predict(scenario)").replace(
            "view = scenario.view(None)", "view = await scenario.view(None)"
        )
        self.assertTrue(play(asynchronous, create_game("continuous", item)))
        forgotten = "async def predict(scenario) -> bytes:\n    scenario.view(None)\n    return bytes(32)\n"
        self.stopped(forgotten, create_game("continuous", item), "Await every oracle.view call")
        endless = "def predict(scenario) -> bytes:\n    while True:\n        pass\n"
        with self.assertRaisesRegex(GameStopped, "longer than 0.5 seconds"):
            play(endless, create_game("continuous", item), time_limit=0.5)

    def test_explanations_match_each_outcome(self):
        self.assertEqual(oracle.explain("continuous", True)[0], "Predicted the next 32 bytes")
        self.assertEqual(oracle.explain("reseeded", False)[0], "Prediction did not match")
        self.assertIn("secret reseed changed K and V", oracle.explain("reseeded", False)[1])
        self.assertIn("Update step with additional_input", oracle.explain("continuous", False)[1])

    def test_fresh_games_draw_fresh_secrets(self):
        drawn = []
        real = oracle.secrets.token_bytes

        def spy(length):
            drawn.append(length)
            return real(length)

        oracle.secrets.token_bytes = spy
        try:
            views = [create_game("continuous").view(None) for _ in range(3)]
        finally:
            oracle.secrets.token_bytes = real
        # entropy, nonce, additional input and reseed entropy, fresh from `secrets` in every game
        self.assertEqual(drawn, [48, 16, 17, 48] * 3)
        self.assertEqual(len({view["k"] for view in views}), 3)
        self.assertEqual(len({view["additional_input"] for view in views}), 3)

    def test_run_game_as_a_command(self):
        def run(*args):
            return subprocess.run([sys.executable, "run_game.py", *args], cwd=ROOT, capture_output=True, text=True, timeout=120)

        won = run("solutions/predict_next.py", "--mode", "continuous", "--trials", "6")
        self.assertEqual(won.returncode, 0, won.stderr)
        self.assertIn("continuous: 6/6 predictions matched", won.stdout)
        lost = run("solutions/predict_next.py", "--mode", "reseeded", "--trials", "6")
        self.assertIn("reseeded: 0/6 predictions matched", lost.stdout)
        self.assertNotEqual(run("starters/predict.py", "--trials", "101").returncode, 0)


if __name__ == "__main__":
    unittest.main()
