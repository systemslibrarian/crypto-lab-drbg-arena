import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import GameError, OUTPUT_BYTES, create_game, generate, instantiate, reseed
from run_game import load_program


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/state-prediction.json").read_text(encoding="utf-8"))
        cls.solution = staticmethod(load_program(ROOT / "solutions/predict_next.py"))
        cls.starter = staticmethod(load_program(ROOT / "starters/predict.py"))

    def test_fixture_independently_reproduces_every_transition(self):
        self.assertEqual(self.fixture["requestedBytes"], OUTPUT_BYTES)
        for item in self.fixture["scenarios"]:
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
        for item in self.fixture["scenarios"]:
            game = create_game("continuous", item)
            self.assertTrue(game.finish(self.solution(game)()))

    def test_solution_fails_every_reseeded_fixture_as_the_stale_control(self):
        for item in self.fixture["scenarios"]:
            game = create_game("reseeded", item)
            self.assertFalse(game.finish(self.solution(game)()))

    def test_starter_is_a_negative_control_in_both_conditions(self):
        for mode in ("continuous", "reseeded"):
            for item in self.fixture["scenarios"]:
                game = create_game(mode, item)
                self.assertFalse(game.finish(self.starter(game)()))

    def test_schema_limits_and_sticky_errors_fail_closed(self):
        item = self.fixture["scenarios"][0]
        for answer in (bytearray(32), "00", 0, True, [0] * 32, bytes(31), bytes(33)):
            game = create_game("continuous", item)
            with self.assertRaises(GameError):
                game.finish(answer)
        game = create_game("continuous", item)
        game.view(None)
        with self.assertRaisesRegex(GameError, "once"):
            game.view(None)
        with self.assertRaises(GameError):
            game.finish(bytes(32))

    def test_fresh_native_games_keep_the_predicted_separation(self):
        for _ in range(6):
            continuous = create_game("continuous")
            self.assertTrue(continuous.finish(self.solution(continuous)()))
            reseeded = create_game("reseeded")
            self.assertFalse(reseeded.finish(self.solution(reseeded)()))


if __name__ == "__main__":
    unittest.main()
