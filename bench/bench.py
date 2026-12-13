#!/usr/bin/env python3
"""Rotor Protocol benchmark harness.

RESEARCH TOY — DO NOT USE IN PRODUCTION. This harness measures a teaching
simulation of per-message key rotation built from Python standard-library
HMAC-SHA256. It is not an audited AEAD, not a production protocol, and its
timings say nothing about the security of any real system. Use audited
protocols (for example Signal's Double Ratchet) and reviewed libraries for
real communication.

Honesty rules enforced here:

* If the Slice A core (``rotor/``) is not importable, this script refuses
  with exit code 2 and writes nothing. It never fabricates numbers.
* ``ROTOR_FORCE_NO_CORE=1`` (or ``--force-no-core``) simulates a missing
  core so the refusal path can be tested even after integration.
* Every number written to ``bench/results.json`` comes either from
  ``rotor.analysis.simulate_compromise`` / ``overhead_bytes`` or from a
  timing loop / envelope length measured in the same run. Analytic
  expectations live in ``SECURITY_ANALYSIS.md``, labelled as analytic,
  and are not copied into the results file.
* Timings are machine- and load-dependent. They are reported with the
  Python version and platform so they are not mistaken for constants.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import sys
import time
from pathlib import Path

BANNER = (
    "RESEARCH TOY — DO NOT USE IN PRODUCTION. Rotor Protocol is a teaching "
    "simulation of per-message key rotation, not audited cryptography."
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results.json"

# Scenario grids. Kept small enough to run in a few seconds in CI-like
# environments while still covering the contract: compromise at several
# points, rekey intervals 10/100/1000/never, and message sizes for
# overhead percentages.
TOTAL = 1000
COMPROMISE_POINTS = (0, 99, 100, 500, 550, 900, 999)
REKEY_INTERVALS = (10, 100, 1000, None)  # None == "never" (no rekey in range)
MODELS = ("static", "session", "rotor")
MESSAGE_SIZES = (16, 64, 256, 1024, 4096)
TIMING_MESSAGES = 2000
TIMING_SIZE = 256


class CoreMissing(RuntimeError):
    """Raised when the Slice A core cannot be imported."""


def _forced_no_core(flag: bool = False) -> bool:
    return flag or os.environ.get("ROTOR_FORCE_NO_CORE") == "1"


def load_core(force_no_core: bool = False):
    """Import the Slice A core, or raise CoreMissing.

    Returns a dict with the pieces the bench needs. Importing is done
    lazily (not at module top) so that ``--help`` and the refusal path
    work on a branch where ``rotor/`` does not exist yet.
    """
    if _forced_no_core(force_no_core):
        raise CoreMissing(
            "core forced absent (ROTOR_FORCE_NO_CORE=1 / --force-no-core)"
        )
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    try:
        import rotor  # noqa: F401  (presence check)
        from rotor import analysis
        from rotor.session import RotorSession
    except Exception as exc:  # ImportError and any core import failure
        raise CoreMissing(f"rotor core not importable: {exc!r}") from exc
    if not hasattr(analysis, "simulate_compromise"):
        raise CoreMissing("rotor.analysis.simulate_compromise is missing")
    return {"analysis": analysis, "RotorSession": RotorSession}


def _simulate(analysis, model, total, compromise_at, rekey_interval):
    """Call simulate_compromise, translating 'never' for older cores.

    The contract does not pin down how 'never rekey' is spelled. Try
    ``None`` first; if the core rejects it, fall back to an interval
    larger than the whole run, which is equivalent within ``total``
    messages (no rekey boundary falls inside the range). The value
    actually passed is recorded by the caller.
    """
    try:
        return analysis.simulate_compromise(
            model,
            total=total,
            compromise_at=compromise_at,
            rekey_interval=rekey_interval,
        ), rekey_interval
    except (TypeError, ValueError):
        if rekey_interval is not None:
            raise
        fallback = total + 1
        return analysis.simulate_compromise(
            model,
            total=total,
            compromise_at=compromise_at,
            rekey_interval=fallback,
        ), fallback


def compromise_scenarios(analysis):
    """Compromise windows: every model x compromise point (interval 100),
    plus the rotor model across rekey intervals at compromise_at=500."""
    rows = []
    for model in MODELS:
        for point in COMPROMISE_POINTS:
            result, passed = _simulate(analysis, model, TOTAL, point, 100)
            rows.append(
                {
                    "scenario": "compromise_point",
                    "rekey_interval_label": "100",
                    "rekey_interval_passed": passed,
                    **dict(result),
                }
            )
    for interval in REKEY_INTERVALS:
        label = "never" if interval is None else str(interval)
        result, passed = _simulate(analysis, "rotor", TOTAL, 500, interval)
        rows.append(
            {
                "scenario": "rekey_interval",
                "rekey_interval_label": label,
                "rekey_interval_passed": passed,
                **dict(result),
            }
        )
    return rows


def overhead_scenarios(core):
    """Per-message overhead bytes and percentage by model and size.

    Prefers ``rotor.analysis.overhead_bytes(model)`` when the core
    provides it. For the rotor model the overhead is cross-checked
    against a real envelope: ``len(envelope.to_bytes()) - len(plaintext)``.
    Both values are recorded so a disagreement is visible, not hidden.
    """
    analysis = core["analysis"]
    RotorSession = core["RotorSession"]
    overhead_fn = getattr(analysis, "overhead_bytes", None)

    measured_rotor_overhead = None
    alice, _bob = RotorSession.pair(secrets.token_bytes(32))
    probe = alice.encrypt(b"x" * TIMING_SIZE)
    if hasattr(probe, "to_bytes"):
        measured_rotor_overhead = len(probe.to_bytes()) - TIMING_SIZE

    rows = []
    for model in MODELS:
        overhead = None
        source = None
        if overhead_fn is not None:
            try:
                overhead = int(overhead_fn(model))
                source = "rotor.analysis.overhead_bytes"
            except Exception:
                overhead = None
        if overhead is None and model == "rotor" and measured_rotor_overhead is not None:
            overhead = measured_rotor_overhead
            source = "len(envelope.to_bytes()) - len(plaintext)"
        for size in MESSAGE_SIZES:
            rows.append(
                {
                    "model": model,
                    "message_bytes": size,
                    "overhead_bytes": overhead,
                    "overhead_source": source,
                    "overhead_percent": (
                        round(100.0 * overhead / size, 3)
                        if overhead is not None
                        else None
                    ),
                    "measured_rotor_envelope_overhead_bytes": (
                        measured_rotor_overhead if model == "rotor" else None
                    ),
                }
            )
    return rows


def timing_scenarios(core):
    """Wall-clock encrypt/decrypt timing for sequential messages.

    Sequential delivery only: this measures the common path, not
    skipped-key handling. A fresh pair is used per direction so replay
    state never interferes. Results are labelled with message count and
    size; they are not comparable across machines.
    """
    RotorSession = core["RotorSession"]
    plaintext = b"m" * TIMING_SIZE

    alice, bob = RotorSession.pair(secrets.token_bytes(32))
    start = time.perf_counter()
    envelopes = [alice.encrypt(plaintext) for _ in range(TIMING_MESSAGES)]
    encrypt_seconds = time.perf_counter() - start

    start = time.perf_counter()
    for envelope in envelopes:
        recovered = bob.decrypt(envelope)
        if recovered != plaintext:
            raise RuntimeError("decrypt did not recover plaintext during bench")
    decrypt_seconds = time.perf_counter() - start

    def summarise(seconds):
        return {
            "messages": TIMING_MESSAGES,
            "message_bytes": TIMING_SIZE,
            "seconds": round(seconds, 6),
            "microseconds_per_message": round(seconds * 1e6 / TIMING_MESSAGES, 3),
            "messages_per_second": round(TIMING_MESSAGES / seconds, 1)
            if seconds > 0
            else None,
        }

    return {
        "encrypt": summarise(encrypt_seconds),
        "decrypt": summarise(decrypt_seconds),
        "note": (
            "Sequential delivery, single process, wall clock. Machine- and "
            "load-dependent; not a security property."
        ),
    }


def run_bench(core):
    """Run all scenarios against an imported core; return the results dict."""
    return {
        "banner": BANNER,
        "generated_by": "bench/bench.py",
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "total_messages_per_scenario": TOTAL,
        "compromise": compromise_scenarios(core["analysis"]),
        "overhead": overhead_scenarios(core),
        "timing": timing_scenarios(core),
    }


def print_table(results):
    print(BANNER)
    print()
    print("Compromise windows (total=1000, rekey_interval=100 unless noted)")
    print(
        f"{'model':<8} {'at':>5} {'past':>6} {'future':>7} "
        f"{'total_exp':>10} {'fraction':>9} {'recovery':>9}  scenario"
    )
    for row in results["compromise"]:
        recovery = row.get("recovery_at")
        print(
            f"{row.get('model', '?'):<8} {row.get('compromise_at', '?'):>5} "
            f"{row.get('exposed_past', '?'):>6} {row.get('exposed_future', '?'):>7} "
            f"{row.get('exposed_total', '?'):>10} "
            f"{row.get('exposed_fraction', '?'):>9} "
            f"{('never' if recovery is None else recovery):>9}  "
            f"{row['scenario']} interval={row['rekey_interval_label']}"
        )
    print()
    print("Per-message overhead")
    print(f"{'model':<8} {'msg_bytes':>10} {'overhead':>9} {'overhead_%':>11}  source")
    for row in results["overhead"]:
        overhead = row["overhead_bytes"]
        percent = row["overhead_percent"]
        print(
            f"{row['model']:<8} {row['message_bytes']:>10} "
            f"{('n/a' if overhead is None else overhead):>9} "
            f"{('n/a' if percent is None else percent):>11}  "
            f"{row['overhead_source'] or 'unavailable from core'}"
        )
    print()
    timing = results["timing"]
    for direction in ("encrypt", "decrypt"):
        entry = timing[direction]
        print(
            f"{direction}: {entry['messages']} x {entry['message_bytes']}B "
            f"in {entry['seconds']}s "
            f"({entry['microseconds_per_message']} us/msg, "
            f"{entry['messages_per_second']} msg/s)"
        )
    print(timing["note"])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="bench.py",
        description="Rotor Protocol bench. " + BANNER,
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="where to write results JSON (default: bench/results.json)",
    )
    parser.add_argument(
        "--force-no-core",
        action="store_true",
        help="simulate a missing rotor/ core (tests the refusal path)",
    )
    args = parser.parse_args(argv)

    try:
        core = load_core(force_no_core=args.force_no_core)
    except CoreMissing as exc:
        print(BANNER, file=sys.stderr)
        print(
            f"bench: refusing to run without the rotor core ({exc}). "
            "No results written; numbers are never fabricated.",
            file=sys.stderr,
        )
        return 2

    try:
        results = run_bench(core)
    except Exception as exc:  # a real failure, not a usage error
        print(BANNER, file=sys.stderr)
        print(f"bench: failed: {exc!r}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    print_table(results)
    print()
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
