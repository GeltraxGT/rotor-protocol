"""Rotor Protocol: rotatory per-message key rotation, as a model.

RESEARCH TOY -- DO NOT USE IN PRODUCTION. A teaching simulation of
per-message key rotation built only from Python standard-library
``hashlib``/``hmac`` primitives. Not audited, no cryptanalysis, not
production cryptography. Real systems should use audited protocols
(for example Signal's Double Ratchet with X3DH/PQXDH) and reviewed
libraries.

Rotor positions are public scheduling/domain-separation state, not
entropy. Secrecy in the model comes only from secret chain keys
advanced one-way with HMAC-SHA256 and dropped after use (Python
cannot guarantee memory erasure).
"""

from .analysis import MODELS, compare_models, overhead_bytes, simulate_compromise
from .primitives import (
    TAG_BYTES,
    AuthenticationError,
    RotorError,
    constant_time_equal,
    hkdf,
    hkdf_expand,
    hkdf_extract,
    hmac_sha256,
    toy_decrypt,
    toy_encrypt,
)
from .ratchet import (
    MAX_SKIP,
    ReceiverChain,
    ReplayError,
    SenderChain,
    SkipLimitError,
    derive_step,
)
from .schedule import PERIODS, RotorSchedule
from .session import HEADER_BYTES, Envelope, EpochError, Header, RotorSession

RESEARCH_TOY = (
    "RESEARCH TOY -- DO NOT USE IN PRODUCTION. Rotor Protocol is a "
    "teaching simulation of per-message key rotation, not audited "
    "cryptography. Use audited protocols (e.g. Signal Double Ratchet) "
    "and reviewed libraries for real communication."
)

__all__ = [
    "HEADER_BYTES",
    "MAX_SKIP",
    "MODELS",
    "PERIODS",
    "RESEARCH_TOY",
    "TAG_BYTES",
    "AuthenticationError",
    "Envelope",
    "EpochError",
    "Header",
    "ReceiverChain",
    "ReplayError",
    "RotorError",
    "RotorSchedule",
    "RotorSession",
    "SenderChain",
    "SkipLimitError",
    "compare_models",
    "constant_time_equal",
    "derive_step",
    "hkdf",
    "hkdf_expand",
    "hkdf_extract",
    "hmac_sha256",
    "overhead_bytes",
    "simulate_compromise",
    "toy_decrypt",
    "toy_encrypt",
]
