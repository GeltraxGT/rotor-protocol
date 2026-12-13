import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class ScaffoldTest(unittest.TestCase):
    def test_contract_and_banner_present(self):
        contract = (ROOT / "CONTRACT.md").read_text()
        self.assertIn("RESEARCH TOY", contract)
        self.assertIn("Rotor Protocol", contract)


if __name__ == "__main__":
    unittest.main()
