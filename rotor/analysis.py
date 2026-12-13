"""Deterministic compromise models: static vs session vs rotor.

RESEARCH TOY -- DO NOT USE IN PRODUCTION.

These are arithmetic models of *key-compromise windows*, not proofs.
Assumptions, stated once and applying to every number here: the
attacker steals key/state at ``compromise_at`` (that message and its
key are exposed), HMAC-SHA256 behaves as a one-way PRF, deleted keys
are really gone (Python cannot guarantee erasure -- see
``rotor.ratchet``), rekey/session boundaries fall at multiples of
``rekey_interval``, and any fresh rekey secret is unknown to the
attacker. Endpoint compromise that *persists* defeats every model
while it lasts; this module models a one-time theft.

Semantics per model:

- ``static``: one key for everything. Theft exposes the past and the
  future; there is no recovery.
- ``session``: one key per session block of ``rekey_interval``
  messages. Theft exposes that whole block (past and future within
  it) and nothing outside it; recovery at the next block.
- ``rotor``: per-message keys from a one-way chain, rekeyed every
  ``rekey_interval`` messages. Theft exposes zero past messages and
  the future only until the next rekey; recovery at that rekey.
  Without rekey (``rekey_interval`` None or 0) the future exposure
  runs to the end -- the symmetric ratchet alone does not heal.

``exposed_future`` includes the compromise message itself;
``exposed_past`` counts messages strictly before it. ``recovery_at``
is the first index safe again, or ``None`` if there is none within
``total``.
"""

from __future__ import annotations

from .primitives import TAG_BYTES
from .session import HEADER_BYTES

__all__ = ["MODELS", "compare_models", "overhead_bytes", "simulate_compromise"]

MODELS = ("static", "session", "rotor")

# Per-message wire overhead beyond the ciphertext itself. The rotor
# header is the largest -- published, not hidden: 15-byte header
# (epoch/index/positions) + 32-byte tag. Static/session figures model
# a tag-only envelope and a 4-byte session-id + tag envelope.
_OVERHEAD = {
    "static": TAG_BYTES,
    "session": 4 + TAG_BYTES,
    "rotor": HEADER_BYTES + TAG_BYTES,
}


def _require_model(model: object) -> str:
    if model not in MODELS:
        raise ValueError(f"unknown model {model!r}; expected one of {MODELS}")
    return model  # type: ignore[return-value]


def _require_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    return value


def overhead_bytes(model: str) -> int:
    """Per-message header+tag overhead in bytes for ``model``.

    static=32 (tag only), session=36 (4-byte session id + tag),
    rotor=47 (15-byte header + 32-byte tag). Rotor pays the most
    bytes per message; that is the honest cost of carrying epoch,
    index, and rotor positions in every envelope.
    """
    return _OVERHEAD[_require_model(model)]


def simulate_compromise(
    model: str,
    total: int = 1000,
    compromise_at: int = 500,
    rekey_interval: int | None = 100,
) -> dict:
    """Model a one-time key/state theft at ``compromise_at``.

    Returns a JSON-friendly dict with ``model``, ``total``,
    ``compromise_at``, ``rekey_interval``, ``exposed_past``,
    ``exposed_future``, ``exposed_total``, ``exposed_fraction``,
    and ``recovery_at`` (first safe index again, or ``None``).

    ``rekey_interval`` is the session-block size for ``session`` and
    the rekey period for ``rotor``; ``None`` or ``0`` means "never"
    (one block / no rekey). It is ignored for ``static`` except that
    it is echoed back.
    """
    model = _require_model(model)
    total = _require_int("total", total)
    compromise_at = _require_int("compromise_at", compromise_at)
    if total <= 0:
        raise ValueError(f"total must be > 0, got {total}")
    if not 0 <= compromise_at < total:
        raise ValueError(
            f"compromise_at must be in [0, total), got {compromise_at} "
            f"for total={total}"
        )
    if rekey_interval is not None:
        rekey_interval = _require_int("rekey_interval", rekey_interval)
        if rekey_interval < 0:
            raise ValueError(
                f"rekey_interval must be >= 0 or None, got {rekey_interval}"
            )

    if model == "static":
        exposed_past = compromise_at
        exposed_future = total - compromise_at
        recovery_at = None
    else:
        if rekey_interval:
            block_start = (compromise_at // rekey_interval) * rekey_interval
            block_end = min(total, block_start + rekey_interval)
        else:  # never rekey / single session block
            block_start, block_end = 0, total
        if model == "session":
            exposed_past = compromise_at - block_start
        else:  # rotor: one-way chain, deleted past keys stay safe
            exposed_past = 0
        exposed_future = block_end - compromise_at
        recovery_at = block_end if block_end < total else None

    exposed_total = exposed_past + exposed_future
    return {
        "model": model,
        "total": total,
        "compromise_at": compromise_at,
        "rekey_interval": rekey_interval,
        "exposed_past": exposed_past,
        "exposed_future": exposed_future,
        "exposed_total": exposed_total,
        "exposed_fraction": exposed_total / total,
        "recovery_at": recovery_at,
    }


def compare_models(
    total: int = 1000,
    compromise_at: int = 500,
    rekey_interval: int | None = 100,
) -> list[dict]:
    """``simulate_compromise`` for every model, each row plus overhead."""
    rows = []
    for model in MODELS:
        row = simulate_compromise(model, total, compromise_at, rekey_interval)
        row["overhead_bytes"] = overhead_bytes(model)
        rows.append(row)
    return rows
