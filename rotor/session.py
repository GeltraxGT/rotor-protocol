"""Session layer: headers, envelopes, paired sessions, rekey.

RESEARCH TOY -- DO NOT USE IN PRODUCTION. A teaching simulation of
per-message key rotation; not audited cryptography. Real systems
should use audited protocols (e.g. Signal's Double Ratchet with
X3DH/PQXDH) and reviewed libraries.

Envelope wire format (all integers big-endian)::

    header     15 bytes: epoch uint32 || index uint64 || positions 3 bytes
    tag        32 bytes: HMAC-SHA256 tag (see rotor.primitives)
    ciphertext rest:     same length as plaintext (toy XOR keystream)

The header is public (positions are public scheduling state, not
entropy) but authenticated: it is an input to the tag, so flipping
any header byte fails verification -- subject to the ordering rules
below, where replay/skip checks necessarily run before derivation.

State-handling rules that the tests pin down:

- Tamper must not consume a key. Decryption derives candidate keys
  without mutating state and commits (advances the chain, stores
  skipped keys, or deletes a skipped key) only after the tag
  verifies. A tampered copy followed by a genuine copy still
  decrypts the genuine copy.
- Replay: an index already consumed, or below ``next_index`` and not
  in the skipped-key store, raises :class:`ReplayError`.
- Skip: out-of-order delivery within ``MAX_SKIP`` works; a larger
  gap raises :class:`SkipLimitError` without advancing (this also
  bounds work forced by a forged huge index).
- Epochs: on :meth:`RotorSession.rekey` the old receiver *chain key*
  is discarded and only already-derived skipped message keys from
  the immediately previous epoch are retained (at most ``MAX_SKIP``
  of them). A previous-epoch envelope therefore decrypts only if it
  was skipped over before the rekey; anything else from an old epoch
  -- and anything from a future epoch -- fails closed with
  :class:`EpochError`. Retained keys are dropped at the next rekey.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .primitives import (
    TAG_BYTES,
    AuthenticationError,
    RotorError,
    hkdf,
    toy_decrypt,
    toy_encrypt,
)
from .ratchet import MAX_SKIP, ReceiverChain, ReplayError, SenderChain, SkipLimitError
from .schedule import RotorSchedule

__all__ = [
    "HEADER_BYTES",
    "MAX_SKIP",
    "AuthenticationError",
    "Envelope",
    "EpochError",
    "Header",
    "ReplayError",
    "RotorError",
    "RotorSession",
    "SkipLimitError",
]

_HEADER_STRUCT = struct.Struct(">IQ3B")  # epoch, index, positions
HEADER_BYTES = _HEADER_STRUCT.size  # 15
_MAX_EPOCH = 0xFFFFFFFF
_MAX_INDEX = 0xFFFFFFFFFFFFFFFF


class EpochError(AuthenticationError):
    """Envelope epoch is not decryptable in the current state.

    Raised for future-epoch envelopes and for previous-epoch
    envelopes whose skipped key was not retained. It subclasses
    :class:`AuthenticationError` because, from the receiver's side,
    an epoch it cannot authenticate is an authentication failure --
    including a header whose epoch byte was flipped in transit.
    """


def _require_int(name: str, value: object, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be in [0, {maximum}], got {value}")
    return value


def _require_bytes(name: str, value: object) -> bytes:
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    return value


@dataclass(frozen=True)
class Header:
    """Public, authenticated envelope header."""

    epoch: int
    index: int
    positions: tuple[int, int, int]

    def __post_init__(self) -> None:
        _require_int("epoch", self.epoch, _MAX_EPOCH)
        _require_int("index", self.index, _MAX_INDEX)
        # Validates length, types, and each position < its period.
        RotorSchedule.label_for_positions(self.positions)
        object.__setattr__(self, "positions", tuple(self.positions))

    def to_bytes(self) -> bytes:
        """15 bytes: epoch uint32 || index uint64 || positions 3 bytes."""
        return _HEADER_STRUCT.pack(self.epoch, self.index, *self.positions)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Header":
        """Parse exactly ``HEADER_BYTES`` bytes; strict length check."""
        data = _require_bytes("data", data)
        if len(data) != HEADER_BYTES:
            raise ValueError(
                f"header must be exactly {HEADER_BYTES} bytes, got {len(data)}"
            )
        epoch, index, p0, p1, p2 = _HEADER_STRUCT.unpack(data)
        # Header.__post_init__ rejects positions >= 26.
        return cls(epoch=epoch, index=index, positions=(p0, p1, p2))


@dataclass(frozen=True)
class Envelope:
    """One encrypted message: header, ciphertext, tag."""

    header: Header
    ciphertext: bytes
    tag: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.header, Header):
            raise TypeError("header must be a Header")
        object.__setattr__(
            self, "ciphertext", _require_bytes("ciphertext", self.ciphertext)
        )
        tag = _require_bytes("tag", self.tag)
        if len(tag) != TAG_BYTES:
            raise ValueError(f"tag must be {TAG_BYTES} bytes, got {len(tag)}")
        object.__setattr__(self, "tag", tag)

    @property
    def header_bytes(self) -> bytes:
        return self.header.to_bytes()

    def to_bytes(self) -> bytes:
        """``header (15) || tag (32) || ciphertext``."""
        return self.header_bytes + self.tag + self.ciphertext

    @classmethod
    def from_bytes(cls, data: bytes) -> "Envelope":
        """Parse an envelope; strict minimum-length and header checks.

        Raises ValueError on truncated input (shorter than header+tag)
        or an invalid header (e.g. a position byte >= 26).
        """
        data = _require_bytes("data", data)
        minimum = HEADER_BYTES + TAG_BYTES
        if len(data) < minimum:
            raise ValueError(
                f"envelope must be at least {minimum} bytes, got {len(data)}"
            )
        header = Header.from_bytes(data[:HEADER_BYTES])
        tag = data[HEADER_BYTES:minimum]
        ciphertext = data[minimum:]
        return cls(header=header, ciphertext=ciphertext, tag=tag)


def _chain_key(root: bytes, direction: bytes, epoch: int) -> bytes:
    """Domain-separated directional chain key for one epoch."""
    return hkdf(
        root,
        info=b"rotor-chain\x00" + direction + b"\x00epoch=%d" % epoch,
        length=32,
    )


_ALICE_TO_BOB = b"alice->bob"
_BOB_TO_ALICE = b"bob->alice"


class RotorSession:
    """One side of a paired session. Create via :meth:`pair`.

    RESEARCH TOY: the shared secret's establishment and
    authentication are assumed, not provided. Whoever holds the
    shared secret (or a chain state) can impersonate a side in this
    model; there is no identity authentication, no metadata
    protection, and no multi-device sync.
    """

    def __init__(
        self,
        root: bytes,
        send_direction: bytes,
        receive_direction: bytes,
        epoch: int = 0,
    ) -> None:
        self._root = root
        self._send_direction = send_direction
        self._receive_direction = receive_direction
        self._sender = SenderChain(_chain_key(root, send_direction, epoch), epoch)
        self._receiver = ReceiverChain(
            _chain_key(root, receive_direction, epoch), epoch
        )
        # {(epoch, index): message_key} retained from previous epoch.
        self._retained_skipped: dict[tuple[int, int], bytes] = {}

    @classmethod
    def pair(cls, shared_secret: bytes) -> tuple["RotorSession", "RotorSession"]:
        """Create the (alice, bob) pair from a shared secret.

        Directional chains are domain-separated (``alice->bob`` vs
        ``bob->alice``), so a message reflected back to its sender
        does not decrypt. Callers should supply at least 32 bytes of
        secret randomness from an authenticated key exchange -- which
        this toy does not provide; establishment is assumed.
        """
        shared_secret = _require_bytes("shared_secret", shared_secret)
        if not shared_secret:
            raise ValueError("shared_secret must not be empty")
        root = hkdf(
            shared_secret, salt=b"rotor-protocol-v1", info=b"rotor-root", length=32
        )
        alice = cls(root, _ALICE_TO_BOB, _BOB_TO_ALICE)
        bob = cls(root, _BOB_TO_ALICE, _ALICE_TO_BOB)
        return alice, bob

    @property
    def epoch(self) -> int:
        return self._sender.epoch

    @property
    def send_index(self) -> int:
        """Index the next encrypted message will use."""
        return self._sender.index

    @property
    def receive_next_index(self) -> int:
        """Smallest not-yet-derived-past receive index, current epoch."""
        return self._receiver.next_index

    @property
    def skipped_count(self) -> int:
        """Skipped keys held (current epoch plus retained previous)."""
        return self._receiver.skipped_count + len(self._retained_skipped)

    def encrypt(self, plaintext: bytes) -> Envelope:
        """Encrypt one message under a fresh per-message key."""
        plaintext = _require_bytes("plaintext", plaintext)
        index, positions, message_key = self._sender.step()
        header = Header(epoch=self.epoch, index=index, positions=positions)
        try:
            ciphertext, tag = toy_encrypt(message_key, header.to_bytes(), plaintext)
        finally:
            # Drop our reference; Python cannot guarantee erasure.
            del message_key
        return Envelope(header=header, ciphertext=ciphertext, tag=tag)

    def decrypt(self, envelope: Envelope) -> bytes:
        """Decrypt one envelope, enforcing replay/skip/epoch rules.

        Raises ReplayError, SkipLimitError, or AuthenticationError
        (including EpochError). On any error, receiver state is
        unchanged: no key is consumed by a failed attempt.
        """
        if not isinstance(envelope, Envelope):
            raise TypeError("envelope must be an Envelope")
        header = envelope.header

        # Positions are a public function of index; a mismatch means
        # the header was tampered with (or the sender is not speaking
        # this protocol). Reject before deriving anything.
        if header.positions != RotorSchedule.positions(header.index):
            raise AuthenticationError(
                "header positions do not match schedule for index "
                f"{header.index} (tampered header)"
            )

        if header.epoch == self.epoch:
            return self._decrypt_current_epoch(envelope)
        if header.epoch < self.epoch:
            return self._decrypt_retained(envelope)
        raise EpochError(
            f"envelope epoch {header.epoch} is ahead of session epoch "
            f"{self.epoch}; rekey both sides first"
        )

    def _decrypt_current_epoch(self, envelope: Envelope) -> bytes:
        index = envelope.header.index
        skipped_key = self._receiver.skipped_message_key(index)
        if skipped_key is not None:
            # Verify first; delete the skipped key only on success so
            # a tampered copy cannot burn it.
            plaintext = toy_decrypt(
                skipped_key, envelope.header_bytes, envelope.ciphertext, envelope.tag
            )
            self._receiver.discard_skipped(index)
            return plaintext
        if index < self._receiver.next_index:
            raise ReplayError(
                f"index {index} already consumed "
                f"(next_index={self._receiver.next_index})"
            )
        # Two-phase: peek derives candidates without mutating state
        # (and enforces MAX_SKIP); commit only after the tag verifies.
        message_key, skipped, next_chain_key = self._receiver.peek(index)
        plaintext = toy_decrypt(
            message_key, envelope.header_bytes, envelope.ciphertext, envelope.tag
        )
        self._receiver.commit(index, skipped, next_chain_key)
        return plaintext

    def _decrypt_retained(self, envelope: Envelope) -> bytes:
        header = envelope.header
        key = self._retained_skipped.get((header.epoch, header.index))
        if key is None:
            raise EpochError(
                f"no retained skipped key for epoch {header.epoch} "
                f"index {header.index}; old-epoch envelopes decrypt "
                "only if they were skipped over before the rekey "
                "(bounded retention: previous epoch only, "
                f"at most MAX_SKIP={MAX_SKIP} keys)"
            )
        plaintext = toy_decrypt(
            key, envelope.header_bytes, envelope.ciphertext, envelope.tag
        )
        # Consume only after successful authentication.
        del self._retained_skipped[(header.epoch, header.index)]
        return plaintext

    def rekey(self, fresh_secret: bytes) -> int:
        """Mix a fresh secret into the root; start a new epoch.

        Simulates a DH-ratchet step. Both sides must call this with
        the *same* fresh secret; the fresh secret must come from an
        authenticated key exchange this toy does not provide. If an
        attacker stole the old chain state but does not know the
        fresh secret, they cannot derive new-epoch keys in the model
        (break-in recovery); without a rekey there is no healing.

        Increments the epoch, resets send/receive indices to 0,
        discards the old receiver chain key, and retains only the
        previous epoch's already-derived skipped keys (bounded:
        previous epoch only, at most MAX_SKIP). Returns the new epoch.
        """
        fresh_secret = _require_bytes("fresh_secret", fresh_secret)
        if not fresh_secret:
            raise ValueError("fresh_secret must not be empty")
        old_epoch = self.epoch
        new_epoch = old_epoch + 1
        if new_epoch > _MAX_EPOCH:
            raise RotorError("epoch space exhausted")
        # HKDF with the old root as salt and the fresh secret as IKM:
        # deriving the new root requires knowing both.
        new_root = hkdf(
            fresh_secret,
            salt=self._root,
            info=b"rotor-rekey epoch=%d" % new_epoch,
            length=32,
        )
        retained = {
            (old_epoch, index): key
            for index, key in self._receiver.skipped.items()
        }
        self._root = new_root
        self._sender = SenderChain(
            _chain_key(new_root, self._send_direction, new_epoch), new_epoch
        )
        self._receiver = ReceiverChain(
            _chain_key(new_root, self._receive_direction, new_epoch), new_epoch
        )
        # Replace (not extend) retention: keys from two epochs ago go.
        self._retained_skipped = retained
        return new_epoch
