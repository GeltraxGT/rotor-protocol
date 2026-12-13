"""Rotor schedule: public odometer-style stepping state.

RESEARCH TOY -- DO NOT USE IN PRODUCTION.

The three rotor positions are public scheduling / domain-separation
state, modelled on Enigma rotors stepping between letters. They are
**not** secret and add **no entropy**: anyone who knows the message
index knows the positions. Secrecy in the model comes only from the
secret chain keys in ``rotor.ratchet``. The positions are bound into
message-key derivation and into the authenticated header purely as
domain separation, so a key derived for one index cannot be confused
with a key for another.
"""

from __future__ import annotations

__all__ = ["PERIODS", "RotorSchedule"]

#: Rotor periods: rotor 0 steps every message, rotor 1 every 26,
#: rotor 2 every 676 (26 * 26), like an odometer.
PERIODS: tuple[int, int, int] = (26, 26, 26)


def _require_index(index: object) -> int:
    if isinstance(index, bool) or not isinstance(index, int):
        raise TypeError(f"index must be an int, got {type(index).__name__}")
    if index < 0:
        raise ValueError(f"index must be >= 0, got {index}")
    return index


class RotorSchedule:
    """Stateless schedule mapping a message index to rotor positions.

    All methods are static: the schedule holds no state and no secret.
    ``RotorSchedule.positions(27) == (1, 1, 0)``.
    """

    periods = PERIODS

    @staticmethod
    def positions(index: int) -> tuple[int, int, int]:
        """Rotor positions for ``index`` (odometer stepping, period 26 each).

        positions(0) = (0, 0, 0); positions(25) = (25, 0, 0);
        positions(26) = (0, 1, 0); positions(676) = (0, 0, 1);
        positions(17576) = (0, 0, 0) again (26**3 cycle). The cycle
        repeating is fine: positions are not entropy, and the chain
        key underneath never repeats in the model.
        """
        index = _require_index(index)
        p0, p1, p2 = PERIODS
        return (
            index % p0,
            (index // p0) % p1,
            (index // (p0 * p1)) % p2,
        )

    @staticmethod
    def label_for_positions(positions: tuple[int, int, int]) -> bytes:
        """Domain-separation label for a positions tuple.

        Raises ValueError unless ``positions`` is three ints each in
        ``[0, 26)``.
        """
        try:
            values = tuple(positions)
        except TypeError:
            raise TypeError("positions must be a tuple of three ints") from None
        if len(values) != 3:
            raise ValueError(f"positions must have length 3, got {len(values)}")
        for value, period in zip(values, PERIODS):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError("each position must be an int")
            if not 0 <= value < period:
                raise ValueError(f"position {value} out of range [0, {period})")
        return b"rotor-pos:%d-%d-%d" % values

    @staticmethod
    def label(index: int) -> bytes:
        """Domain-separation label for the positions at ``index``."""
        return RotorSchedule.label_for_positions(RotorSchedule.positions(index))
