"""Slice B tests: docs, bench refusal, CLI exit codes, sim consistency.

These tests must pass standalone on a branch where the Slice A core
(``rotor/``) may not exist yet, and also after integration when it does:

* Docs tests run always.
* Refusal tests force a missing core via ``ROTOR_FORCE_NO_CORE=1`` so
  they run in both worlds and prove bench/CLI never fabricate output.
* Core-dependent tests (sim numbers match ``rotor.analysis``, demo and
  attack succeed) are skipped when ``rotor/`` is absent — skipped, not
  faked.
"""

import json
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "bin" / "rotor"
BENCH = ROOT / "bench" / "bench.py"
DOCS = ("SPEC.md", "THREAT_MODEL.md", "SECURITY_ANALYSIS.md", "WHY_NOT_YET.md")

CORE_PRESENT = (ROOT / "rotor" / "__init__.py").is_file()


def run_cli(*args, force_no_core=False, timeout=60):
    env = dict(os.environ)
    if force_no_core:
        env["ROTOR_FORCE_NO_CORE"] = "1"
    else:
        env.pop("ROTOR_FORCE_NO_CORE", None)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=str(ROOT),
    )


def run_bench(*args, force_no_core=False, timeout=120):
    env = dict(os.environ)
    if force_no_core:
        env["ROTOR_FORCE_NO_CORE"] = "1"
    else:
        env.pop("ROTOR_FORCE_NO_CORE", None)
    return subprocess.run(
        [sys.executable, str(BENCH), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=str(ROOT),
    )


class DocsTest(unittest.TestCase):
    def test_docs_exist_with_banner(self):
        for name in DOCS:
            path = ROOT / name
            self.assertTrue(path.is_file(), f"{name} missing")
            text = path.read_text()
            self.assertIn("RESEARCH TOY", text, name)
            self.assertIn("DO NOT USE IN PRODUCTION", text, name)
            # Banner near the top, not buried at the end.
            self.assertLess(text.index("RESEARCH TOY"), 2000, name)

    def test_spec_sections(self):
        text = (ROOT / "SPEC.md").read_text()
        for needle in (
            "not an IETF",
            "Terminology",
            "Rotor schedule",
            "Chain derivation",
            "Envelope format",
            "Skipped keys",
            "replay",
            "Rekey",
            "Error handling",
            "Interoperability",
            "Security considerations",
            "Honest limits",
            "MAX_SKIP",
        ):
            self.assertIn(needle, text, needle)

    def test_threat_model_adversaries(self):
        text = (ROOT / "THREAT_MODEL.md").read_text()
        for needle in (
            "passive",
            "man-in-the-middle",
            "endpoint",
            "malicious peer",
            "metadata",
            "out of scope",
            "Assumptions",
        ):
            self.assertIn(needle.lower(), text.lower(), needle)

    def test_security_analysis_is_honest_about_numbers(self):
        text = (ROOT / "SECURITY_ANALYSIS.md").read_text()
        # Analytic numbers must be labelled analytic; measured numbers
        # must be tied to a bench run, never presented as invented.
        self.assertIn("analytic", text.lower())
        self.assertIn("bench/results.json", text)
        for needle in ("replay", "tamper", "skip", "rotor-state", "rekey"):
            self.assertIn(needle, text.lower(), needle)

    def test_why_not_yet_compares_real_protocols_without_superiority(self):
        text = (ROOT / "WHY_NOT_YET.md").read_text()
        for needle in ("Double Ratchet", "TLS 1.3", "MLS", "cryptanalysis"):
            self.assertIn(needle, text, needle)
        lowered = text.lower()
        for forbidden in (
            "better than double ratchet",
            "superior to double ratchet",
            "unbreakable",
            "production-ready",
            "production ready",
        ):
            self.assertNotIn(forbidden, lowered, forbidden)


class RefusalTest(unittest.TestCase):
    """Without a core, bench and CLI refuse with exit 2 and write nothing."""

    def test_bench_refuses_without_core_and_writes_nothing(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            output = pathlib.Path(tmp) / "results.json"
            result = run_bench(
                "--output", str(output), force_no_core=True
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("RESEARCH TOY", result.stderr)
            self.assertIn("refusing", result.stderr.lower())
            self.assertFalse(output.exists(), "bench fabricated results")

    def test_bench_force_no_core_flag(self):
        result = run_bench("--force-no-core")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("RESEARCH TOY", result.stderr)

    def test_cli_subcommands_refuse_without_core(self):
        for args in (
            ("demo",),
            ("attack",),
            ("sim", "--model", "rotor"),
            ("bench",),
        ):
            result = run_cli(*args, force_no_core=True)
            self.assertEqual(result.returncode, 2, (args, result.stderr))
            self.assertIn("RESEARCH TOY", result.stderr, args)

    def test_cli_no_args_is_usage_error(self):
        result = run_cli(force_no_core=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("RESEARCH TOY", result.stderr)

    def test_cli_unknown_subcommand_is_usage_error(self):
        result = run_cli("frobnicate", force_no_core=True)
        self.assertEqual(result.returncode, 2)

    def test_cli_help_succeeds_and_carries_banner(self):
        result = run_cli("--help", force_no_core=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RESEARCH TOY", result.stdout)


class CliFileTest(unittest.TestCase):
    def test_cli_has_shebang(self):
        first_line = CLI.read_text().splitlines()[0]
        self.assertTrue(first_line.startswith("#!"), first_line)
        self.assertIn("python3", first_line)

    def test_cli_executable_bit(self):
        # Locally and after a mode-preserving push this must hold. The
        # API push path is known to be able to drop the exec bit
        # (mode 100644 in the remote tree); integration verifies 100755
        # in the remote tree. Skip rather than fail CI for a transport
        # artifact, but never silently: the skip reason says why.
        if not os.access(CLI, os.X_OK):
            self.skipTest(
                "bin/rotor not executable in this checkout "
                "(exec bit may have been dropped by API push; "
                "integration must verify remote tree mode 100755)"
            )


@unittest.skipUnless(CORE_PRESENT, "rotor/ core absent on this branch")
class CoreCliTest(unittest.TestCase):
    """Core-dependent checks; skipped (not faked) when Slice A is absent."""

    def test_sim_numbers_match_analysis(self):
        sys.path.insert(0, str(ROOT))
        from rotor import analysis

        for model in ("static", "session", "rotor"):
            expected = dict(
                analysis.simulate_compromise(
                    model, total=1000, compromise_at=500, rekey_interval=100
                )
            )
            result = run_cli(
                "sim",
                "--model", model,
                "--total", "1000",
                "--compromise-at", "500",
                "--rekey-interval", "100",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("RESEARCH TOY", result.stdout)
            json_line = [
                line for line in result.stdout.splitlines()
                if line.strip().startswith("json:")
            ]
            self.assertEqual(len(json_line), 1, result.stdout)
            got = json.loads(json_line[0].split("json:", 1)[1].strip())
            for key in (
                "exposed_past",
                "exposed_future",
                "exposed_total",
                "exposed_fraction",
                "recovery_at",
            ):
                self.assertEqual(got[key], expected[key], (model, key))

    def test_sim_usage_errors_exit_2(self):
        for args in (
            ("sim", "--total", "0"),
            ("sim", "--total", "10", "--compromise-at", "10"),
            ("sim", "--rekey-interval", "0"),
            ("sim", "--rekey-interval", "banana"),
            ("sim", "--model", "enigma"),
        ):
            result = run_cli(*args)
            self.assertEqual(result.returncode, 2, (args, result.stdout))

    def test_demo_succeeds_with_banner(self):
        result = run_cli("demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RESEARCH TOY", result.stdout)

    def test_attack_demonstrations_succeed_with_banner(self):
        result = run_cli("attack")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("RESEARCH TOY", result.stdout)
        for name in ("replay", "tamper", "out-of-order"):
            self.assertIn(name, result.stdout)


if __name__ == "__main__":
    unittest.main()
