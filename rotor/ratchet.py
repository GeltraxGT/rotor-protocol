"""Symmetric chain ratchet: one fresh message key per message.

RESEARCH TOY -- DO NOT USE IN PRODUCTION.

Each step derives, from the current chain key, a message key and the
next chain key under distinct HMAC labels, with the public rotor
label for that index mixed in as domain separation:

- ``message_key    = HMAC-SHA256(chain_key, b"rotor-mk\\x00"    || rotor_label)``
- ``next_chain_key = HMAC-SHA256(chain_key, b"rotor-chain\\x00" || rotor_label)``

The old chain key reference is overwritten in the object after each
step. Caveat, stated plainly: Python ``bytes`` are immutable and the
interpreter may keep copies of overwritten keys in memory; this toy
cannot guarantee memory erasure of deleted keys. "Deleted" in this
codebase means "no longer referenced by the protocol objects", not
"provably wiped from RAM".

Model properties (under the assumption HMAC-SHA256 behaves as a
one-way PRF): a stolen chain state at message *n* does not yield
earlier message keys in the epoch (forward secrecy for the past), but
does yield every later message key in the epoch until a rekey mixes
in a fresh secret (see ``rotor.session.RotorSession.rekey``). The
symmetric ratchet alone does not heal after compromise.
"""

from __future__ import annotations

from .primitives import RotorError, hmac_sha256
from .schedule import RotorSchedule

__all__ = [
    "MAX_SKIP",
    "ReceiverChain",
    "ReplayError",
    "SenderChain",
    "SkipLimitError",
    "derive_step",
]

#: Maximum number of skipped message keys a receiver will derive and
#: store for out-of-order delivery. Gaps beyond this fail closed
#: (SkipLimitError) without advancing state, which also bounds the
#: work an attacker can force with a huge forged index.
MAX_SKIP = 100

_CHAIN_KEY_BYTES = 32


class ReplayError(RotorError):
    """An already-consumed (or never-retained past) index was replayed."""


class SkipLimitError(RotorError):
    """The index gap exceeds MAX_SKIP; refused without advancing."""


def _require_chain_key(chain_key: object) -> bytes:
    if isinstance(chain_key, (bytearray, memoryview)):
        chain_key = bytes(chain_key)
    if not isinstance(chain_key, bytes):
        raise TypeError("chain_key must be bytes")
    if len(chain_key) != _CHAIN_KEY_BYTES:
        raise ValueError(
            f"chain_key must be {_CHAIN_KEY_BYTES} bytes, got {len(chain_key)}"
        )
    return chain_key


def _require_epoch(epoch: object) -> int:
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        raise TypeError("epoch must be an int")
    if epoch < 0:
        raise ValueError(f"epoch must be >= 0, got {epoch}")
    return epoch


def derive_step(
    chain_key: bytes, context: bytes = b""
) -> tuple[bytes, bytes]:
    """Derive ``(message_key, next_chain_key)`` from ``chain_key``.

    ``context`` is public domain-separation data (the rotor label for
    the index); it is not secret and adds no entropy.
    """
    chain_key = _require_chain_key(chain_key)
    if isinstance(context, (bytearray, memoryview)):
        context = bytes(context)
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    message_key = hmac_sha256(chain_key, b"rotor-mk\x00" + context)
    next_chain_key = hmac_sha256(chain_key, b"rotor-chain\x00" + context)
    return message_key, next_chain_key


class SenderChain:
    """Sending side of one epoch: epoch, index, encrypt step."""

    def __init__(self, chain_key: bytes, epoch: int = 0, index: int = 0) -> None:
        self._chain_key = _require_chain_key(chain_key)
        self._epoch = _require_epoch(epoch)
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError("index must be an int")
        if index < 0:
            raise ValueError(f"index must be >= 0, got {index}")
        self._index = index

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def index(self) -> int:
        """Index the next sent message will use."""
        return self._index

    # Alias matching ReceiverChain's vocabulary.
    next_index = index

    def step(self) -> tuple[int, tuple[int, int, int], bytes]:
        """Advance one message.

        Returns ``(index, positions, message_key)`` for the message
        being sent and overwrites the old chain key in this object
        (see the module docstring for the erasure caveat). The caller
        owns the message key and should drop it after use.
        """
        index = self._index
        positions = RotorSchedule.positions(index)
        message_key, next_chain_key = derive_step(
            self._chain_key, RotorSchedule.label_for_positions(positions)
        )
        # Overwrite the old chain key reference before returning.
        self._chain_key = next_chain_key
        self._index = index + 1
        return index, positions, message_key

    # Contract wording: "SenderChain (epoch, index, encrypt step)".
    encrypt_step = step


class ReceiverChain:
    """Receiving side of one epoch, with a bounded skipped-key store.

    State handling is deliberately two-phase so that tamper cannot
    consume keys: :meth:`peek` derives candidate keys *without*
    mutating state, and the session calls :meth:`commit` only after
    the envelope's tag has verified. A forged or tampered envelope
    therefore leaves the chain exactly as it was, and a later genuine
    copy still decrypts.
    """

    def __init__(
        self,
        chain_key: bytes,
        epoch: int = 0,
        next_index: int = 0,
        max_skip: int = MAX_SKIP,
    ) -> None:
        self._chain_key = _require_chain_key(chain_key)
        self._epoch = _require_epoch(epoch)
        if isinstance(next_index, bool) or not isinstance(next_index, int):
            raise TypeError("next_index must be an int")
        if next_index < 0:
            raise ValueError(f"next_index must be >= 0, got {next_index}")
        if isinstance(max_skip, bool) or not isinstance(max_skip, int):
            raise TypeError("max_skip must be an int")
        if max_skip < 0:
            raise ValueError(f"max_skip must be >= 0, got {max_skip}")
        self._next_index = next_index
        self._max_skip = max_skip
        self._skipped: dict[int, bytes] = {}

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def next_index(self) -> int:
        """Smallest index not yet derived past (skipped keys aside)."""
        return self._next_index

    @property
    def max_skip(self) -> int:
        return self._max_skip

    @property
    def skipped(self) -> dict[int, bytes]:
        """Copy of the skipped-key store, ``{index: message_key}``."""
        return dict(self._skipped)

    @property
    def skipped_count(self) -> int:
        return len(self._skipped)

    def skipped_message_key(self, index: int) -> bytes | None:
        """Stored skipped key for ``index``, or None. Does not consume it."""
        return self._skipped.get(index)

    def discard_skipped(self, index: int) -> None:
        """Remove a skipped key (call only after successful decrypt)."""
        self._skipped.pop(index, None)

    def peek(
        self, index: int
    ) -> tuple[bytes, dict[int, bytes], bytes]:
        """Derive candidate keys for ``index`` without mutating state.

        Returns ``(message_key, skipped_candidates, next_chain_key)``
        where ``skipped_candidates`` maps each jumped-over index to
        its message key. Raises :class:`ReplayError` if ``index`` is
        already consumed (below ``next_index``; the session checks the
        skipped store before calling this) and
        :class:`SkipLimitError` if the gap exceeds ``max_skip`` --
        in both cases state is untouched, so a huge forged index
        cannot force unbounded derivation work or burn the chain.
        """
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError("index must be an int")
        if index < self._next_index:
            raise ReplayError(
                f"index {index} already consumed (next_index={self._next_index})"
            )
        gap = index - self._next_index
        if gap > self._max_skip:
            raise SkipLimitError(
                f"index gap {gap} exceeds MAX_SKIP={self._max_skip}; "
                "refusing without advancing"
            )
        chain_key = self._chain_key
        skipped: dict[int, bytes] = {}
        for skipped_index in range(self._next_index, index):
            message_key, chain_key = derive_step(
                chain_key, RotorSchedule.label(skipped_index)
            )
            skipped[skipped_index] = message_key
        message_key, next_chain_key = derive_step(
            chain_key, RotorSchedule.label(index)
        )
        return message_key, skipped, next_chain_key

    def commit(
        self, index: int, skipped: dict[int, bytes], next_chain_key: bytes
    ) -> None:
        """Commit a successful :meth:`peek`: store skipped keys, advance.

        Must be called only after the envelope at ``index`` has
        authenticated. Overwrites the old chain key reference (see
        the erasure caveat in the module docstring).
        """
        if index < self._next_index:
            raise ReplayError(
                f"index {index} already consumed (next_index={self._next_index})"
            )
        self._skipped.update(skipped)
        self._chain_key = _require_chain_key(next_chain_key)
        self._next_index = index + 1
