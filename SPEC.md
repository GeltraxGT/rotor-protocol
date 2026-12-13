# Rotor Protocol — Specification

> **RESEARCH TOY — DO NOT USE IN PRODUCTION.** Rotor Protocol is a
> teaching simulation of per-message key rotation. It is built only from
> Python standard-library `hashlib`/`hmac` primitives to model *key
> scheduling*, not to provide production cryptography. Nothing here has
> had cryptanalysis or audit. Real systems should use audited protocols
> (for example Signal's Double Ratchet with X3DH/PQXDH) and reviewed
> libraries.

This document is written in an RFC-like style for readability. It is
**not an IETF document**, has no RFC number, was not reviewed by any
standards body, and must not be cited as a standard. It specifies the
behaviour of the teaching implementation in this repository
(`CONTRACT.md` is the binding slice contract; this file is the Slice B
specification of the same design).

**Authoring note (honesty).** This specification was written on a branch
where the Slice A core (`rotor/`) was not present. Every statement that
comes directly from `CONTRACT.md` is stated as fact about the design.
Exact byte widths and exact HMAC label strings for chain derivation are
specified below as the *intended* format, but integration must verify
them against `rotor/session.py` / `rotor/ratchet.py` (`to_bytes()` /
`from_bytes()` and the derivation labels) and amend this file if the
core chose different constants, before anyone claims wire compatibility
with anything. Items needing that check are marked **[verify at
integration]**. No measured numbers appear in this document; measured
numbers belong to a real `bench/bench.py` run recorded in
`bench/results.json` (see `SECURITY_ANALYSIS.md`).

## 1. Terminology

The key words "must", "must not", "should", and "may" below describe
the teaching implementation's intended behaviour only. They carry no
standards authority.

- **Initial shared secret** — a secret byte string both parties already
  hold before message 0. How they got it, and whether the other party
  is who they claim to be, is *assumed, not provided* (Section 4).
- **Root key** — secret state from which directional chains are derived
  for an epoch. Rekey mixes a fresh secret into the root (Section 10).
- **Chain key** — secret state for one direction in one epoch. Each
  send/receive step derives a message key and the next chain key from
  it, then overwrites the old chain key in the object.
- **Message key** — a fresh secret used for exactly one message, then
  deleted (subject to the Python memory-erasure caveat, Section 14).
- **Epoch** — a generation of the session. Starts at 0, increments on
  every rekey. Message index resets to 0 in a new epoch.
- **Index** — per-direction, per-epoch message counter starting at 0.
- **Rotor positions** — a public triple `(r0, r1, r2)`, each in
  `0..25`, derived deterministically from the index (Section 5). They
  are scheduling/domain-separation state. They are **not secret** and
  add **no entropy**.
- **Header** — public per-message metadata: epoch, index, positions.
- **Envelope** — header + ciphertext + authentication tag, the unit
  that travels over the (simulated) network.
- **Skipped key** — a message key derived early for an out-of-order
  envelope and stored, bounded, until that envelope arrives.
- **Compromise** — an attacker learns a party's chain state at a point
  in time. Modelled in `rotor/analysis.py` and `SECURITY_ANALYSIS.md`.
- **Rekey / break-in recovery** — mixing a fresh secret the attacker
  does not know into the root, so future message keys stop being
  derivable from stolen state. The symmetric ratchet alone does not
  heal (Section 10).

## 2. Architecture / modules

Python standard library only (`hashlib`, `hmac`, `dataclasses`,
`struct`, and `secrets` for demo secrets only). No third-party
cryptography, by design: the point is to model key scheduling with
primitives a reader can inspect, not to ship a cipher.

| Module | Responsibility |
| --- | --- |
| `rotor/primitives.py` | HKDF-SHA256 (extract/expand), HMAC helpers, constant-time compare via `hmac.compare_digest`, and the labelled toy encrypt-then-MAC construction (Section 7). Module docstring carries the RESEARCH TOY banner and states this is not an audited AEAD. |
| `rotor/schedule.py` | `RotorSchedule`: three rotors, periods 26/26/26, odometer stepping; `positions(index) -> tuple[int, int, int]`; domain-separation label from positions. Positions are public. |
| `rotor/ratchet.py` | Chain state. From a chain key, derive `(message_key, next_chain_key)` with distinct HMAC labels; old chain key overwritten in the object. `SenderChain` (epoch, index, encrypt step) and `ReceiverChain` (next index, bounded skipped-key store, `MAX_SKIP = 100`, replay rejection). |
| `rotor/session.py` | `Header` and `Envelope` dataclasses with `to_bytes()`/`from_bytes()` and strict length checks; `RotorSession.pair(shared_secret) -> (alice, bob)` with directional chains domain-separated; `encrypt` / `decrypt`; `rekey(fresh_secret)`. Errors: `RotorError`, `ReplayError`, `SkipLimitError`, `AuthenticationError`, all exported. |
| `rotor/analysis.py` | Deterministic compromise models (`static`, `session`, `rotor`), JSON-friendly; per-message overhead per model. Unknown model raises `ValueError`. |
| `rotor/__init__.py` | Re-exports public names plus the `RESEARCH_TOY` banner string. |
| `bench/bench.py` (Slice B) | Compromise/overhead/timing scenarios against the core; refuses (exit 2) without the core. |
| `bin/rotor` (Slice B) | CLI: `demo`, `bench`, `sim`, `attack`. Exit 0 success / 2 usage-or-missing-core / 1 failure. Every output that shows crypto carries the RESEARCH TOY line. |

## 3. Design summary in one paragraph

Every message gets a fresh message key. A per-direction chain key
advances one-way with HMAC-SHA256 at each step: one labelled HMAC
output becomes the message key, a differently labelled output becomes
the next chain key, and the old chain key is overwritten. Because the
advance is one-way, stolen chain state at message *n* does not yield
earlier message keys in the epoch (if they were deleted and HMAC
behaves as a one-way PRF) — but it *does* yield every future message
key in the epoch until a rekey mixes in a fresh secret. The three
"rotors" step like an odometer over the message index and feed a
domain-separation label; they are the Enigma-flavoured scheduling
visualisation, not a secrecy mechanism. Anyone who knows the index
knows the positions.

## 4. Initial secret establishment (assumed, not provided)

`RotorSession.pair(shared_secret)` takes a shared secret that both
parties already hold and derives two directional chains from it with
domain separation (Alice→Bob and Bob→Alice chains must not be the same
key material, or reflection/replay across directions becomes possible
in the model).

This protocol provides **no** key exchange and **no** identity
authentication:

- There is no Diffie–Hellman, no X3DH/PQXDH-style prekey agreement, no
  certificates, no safety numbers, no trust-on-first-use. Nothing binds
  the shared secret to an identity.
- If the initial secret was established over a channel an attacker
  controlled, the attacker knows it, and every guarantee in this
  document is void from message 0. The toy cannot detect this.
- The CLI demo generates a demo secret with `secrets.token_bytes` and
  hands it to both sides in-process. That models "the secret somehow
  exists"; it is not a key-exchange protocol and must not be read as
  one.

A credible system needs an authenticated key exchange in front of a
ratchet. See `WHY_NOT_YET.md`.

## 5. Rotor schedule

Three rotors, each period 26, stepping like an odometer over the
per-epoch message index:

```
positions(index) = (index mod 26,
                    (index // 26) mod 26,
                    (index // 676) mod 26)
```

- Rotor 0 steps every message, rotor 1 every 26 messages, rotor 2
  every 676 messages. The triple repeats with period 26³ = 17,576
  messages within an epoch.
- Positions are a deterministic function of the public index. They are
  carried in the header for visualisation and used to derive a
  domain-separation label; they must not be presented as adding
  entropy, secrecy, or "rotor wiring" strength. There is no secret
  rotor wiring, no plugboard, and no reflector in this design — the
  Enigma analogy ends at "state steps between messages".
- A receiver must be able to recompute `positions(index)` and should
  treat a header whose positions do not match its index as malformed /
  unauthenticated input (the tag also covers the header, Section 7, so
  a forged positions field fails authentication regardless).
  **[verify at integration]** whether the core rejects mismatched
  positions explicitly or relies on tag failure alone; either fails
  closed, but the error type differs.

## 6. Chain derivation

Per direction, per epoch:

1. The epoch root key and a direction label derive the initial chain
   key (HKDF-SHA256 with distinct info strings per direction)
   **[verify at integration: exact info strings]**.
2. Each step, from chain key `CK`:
   - `message_key = HMAC-SHA256(CK, <message-key label>)`
   - `next_chain_key = HMAC-SHA256(CK, <next-chain label>)`
   with **distinct** labels, so the message key and the next chain key
   are independent outputs. Intended label spellings are
   `b"rotor-message-key"` and `b"rotor-next-chain"`
   **[verify at integration]**.
3. The old chain key is overwritten in the object with
   `next_chain_key`. Python cannot guarantee the old bytes are erased
   from memory (Section 14); "deleted" in this document means
   "no longer referenced by the chain object", nothing stronger.
4. Where the rotor label and epoch/index enter derivation (as HMAC
   input suffix, HKDF info, or only via the header/tag) is an
   implementation detail that must be documented from the core at
   integration **[verify at integration]**. The security-relevant
   requirement is only that distinct (epoch, direction, index) steps
   never reuse a message key, which the one-way chain already
   provides; the rotor label is domain separation, not entropy.

Consequences, as model statements under the assumption that
HMAC-SHA256 behaves as a one-way PRF:

- **Past:** message keys before the current chain state are not
  derivable from it, provided they were deleted. (Forward secrecy for
  the past, in the model.)
- **Future:** every future message key in the epoch *is* derivable
  from stolen chain state, by simply running the chain forward. There
  is no healing until rekey (Section 10). This is the central honest
  limitation of a symmetric-only ratchet.

## 7. Message protection (toy encrypt-then-MAC)

Per `CONTRACT.md`, `rotor/primitives.py` implements a clearly labelled
toy construction — **not an audited AEAD**:

- Keystream blocks: `HMAC-SHA256(mk, b"rotor-enc" || counter)` for
  counter = 0, 1, 2, … XORed with the plaintext. Ciphertext length
  equals plaintext length; there is no padding, so message length leaks
  exactly (metadata, Section 14).
- Tag: `HMAC-SHA256(mk, b"rotor-mac" || header_bytes || ciphertext)`,
  compared with `hmac.compare_digest`.
- Encrypt-then-MAC: the tag covers the header and the ciphertext, so
  flipping any header, ciphertext, or tag byte fails authentication.

Why this is a toy and not an AEAD: it has had no cryptanalysis as a
construction, no nonce-misuse analysis, no formal proof, no
side-channel hardening, and it is implemented in Python where timing
and memory behaviour are not controlled. The fact that the shape
resembles encrypt-then-MAC is not evidence of security. Production
systems use reviewed AEADs (for example ChaCha20-Poly1305 or AES-GCM
via a reviewed library) inside audited protocols.

## 8. Envelope format (byte layout)

Logical format: `Header(epoch, index, positions)` plus `ciphertext`
plus `tag`. Intended wire layout **[verify at integration against
`Envelope.to_bytes()`]**:

```
 offset  size  field
 ------  ----  ------------------------------------------------
 0       4     epoch, unsigned big-endian
 4       8     index, unsigned big-endian
 12      3     rotor positions r0, r1, r2 (one byte each, 0..25)
 15      n     ciphertext (same length as plaintext)
 15+n    32    tag, full HMAC-SHA256 output
```

- Per-message overhead under this layout is 47 bytes (15 header + 32
  tag), independent of message size. That is larger than a static-key
  or session-key scheme with a bare tag, and the bench publishes the
  comparison rather than hiding it (`rotor.analysis.overhead_bytes`,
  cross-checked against a real envelope length in `bench/bench.py`).
  If the core chose different field widths, the overhead number
  changes and this section plus `SECURITY_ANALYSIS.md` must be updated
  with the real value at integration — not the other way round.
- `from_bytes()` must do strict length checks: input shorter than
  header+tag, or otherwise malformed, is rejected with a clear error,
  never partially parsed. Trailing-garbage handling (reject vs ignore)
  must be whatever the core does, documented here after verification;
  rejecting is the fail-closed choice.
- There is no version field, no algorithm negotiation, and no
  associated-data field. A real protocol needs all three; their
  absence is listed in `WHY_NOT_YET.md`, not papered over.
- The header is plaintext. Epoch, index, and positions leak to any
  observer, along with exact message length and timing. There is no
  header encryption (compare Double Ratchet's header-encryption
  variant, `WHY_NOT_YET.md`).

## 9. Encrypt / decrypt procedures

### 9.1 Encrypt (sender)

1. Take the current chain key for this direction/epoch; derive
   `(message_key, next_chain_key)` (Section 6); overwrite the chain
   key; increment the index for the next message.
2. Build the header `(epoch, index, positions(index))`.
3. Encrypt-then-MAC under the message key (Section 7); delete the
   message key reference.
4. Emit `Envelope(header, ciphertext, tag)`. Serialisation is
   `to_bytes()` (Section 8).

Same plaintext encrypted twice must produce different ciphertext and
tag, because the message key differs per index. (This is a correctness
test in Slice A, and the CLI demo shows indices/positions stepping.)

### 9.2 Decrypt (receiver)

1. Parse and length-check the envelope. Malformed input fails closed.
2. Check epoch: current epoch, or a previous epoch whose skipped keys
   were retained (bounded retention, Section 10.2). Otherwise fail
   closed with a clear error.
3. Locate the message key: if the index is the next expected index,
   derive it by stepping the receiver chain; if it is ahead within
   `MAX_SKIP`, derive and store the intervening skipped keys, then
   derive this one; if it was already consumed, or is below the next
   index and not in the skipped store, raise `ReplayError`
   (Section 10.1).
4. Verify the tag with `hmac.compare_digest` **before** releasing
   plaintext. On failure raise `AuthenticationError` and **do not
   consume the message key**: a later genuine copy of the same
   envelope must still decrypt. State handling must be designed so a
   tampered copy cannot burn the key or advance the chain past a
   message that never authenticated.
5. On success, decrypt, delete the message key (and remove it from the
   skipped store if it came from there), and return the plaintext.

### 9.3 Ordering guarantee

There is none beyond the skip window: the protocol tolerates
reordering within `MAX_SKIP` messages and fails closed beyond it. It
does not provide delivery, acknowledgement, or retransmission; a lost
envelope is simply a skipped key waiting in the store until it arrives
or the epoch ends.

## 10. Skipped keys, replay, and rekey

### 10.1 Skipped keys and replay

- `MAX_SKIP = 100`. A receiver asked to jump more than 100 indices
  ahead raises `SkipLimitError` **without advancing** its state. This
  bound is a denial-of-service control: without it, a single forged
  envelope with an enormous index would make the receiver derive and
  store an unbounded number of keys (see `SECURITY_ANALYSIS.md`).
- The skipped-key store is bounded by the same window. Stored skipped
  keys are live secrets: stealing receiver state steals them too, and
  they decrypt their (past-index, not-yet-delivered) messages. The
  compromise model counts exposure from the compromise point; retained
  skipped keys for earlier indices are an additional, real exposure
  that the simple model does not count, and `SECURITY_ANALYSIS.md`
  says so explicitly.
- Replay: an index already consumed, or below the next expected index
  and not in the skipped store, raises `ReplayError`. A replayed
  envelope is therefore rejected even though its tag is genuine —
  authenticity is necessary, not sufficient; freshness comes from the
  index state.

### 10.2 Rekey / break-in recovery

`rekey(fresh_secret)` on both sides:

1. Mixes `fresh_secret` into the root key (HKDF), increments the
   epoch, resets the index to 0, and derives fresh directional chains.
2. After rekey, chain state stolen *before* the rekey no longer
   derives future message keys, **provided** the fresh secret is one
   the attacker does not know. That proviso is the whole ballgame:
   the fresh secret must come from an authenticated key exchange
   (in Double Ratchet, a Diffie–Hellman ratchet step), which this toy
   does not provide. The CLI demo invents the fresh secret in-process;
   that models the *effect* of a DH step, not its security.
3. Envelopes from a previous epoch decrypt only if their skipped keys
   were retained (bounded retention); otherwise they fail closed.
   Retention is a trade-off: keeping old-epoch skipped keys tolerates
   late delivery but keeps old secrets alive longer. The bound and
   eviction behaviour must be read from the core at integration and
   recorded here **[verify at integration]**.
4. Rekey is manual and symmetric: both sides must call it with the
   same fresh secret, out of band. There is no in-band rekey message,
   no negotiation, and no recovery if the two sides disagree — they
   simply stop being able to decrypt each other (authentication
   failures), which is fail-closed but not user-friendly. Real
   protocols solve this with the DH ratchet and header state; see
   `WHY_NOT_YET.md`.

## 11. Error handling

| Error | Raised when | State after |
| --- | --- | --- |
| `RotorError` | Base class for protocol errors. | — |
| `ReplayError` | Index already consumed, or below next index and not in skipped store. | Unchanged; envelope rejected. |
| `SkipLimitError` | Index more than `MAX_SKIP = 100` ahead of next expected. | Receiver does not advance. |
| `AuthenticationError` | Tag mismatch: tampered header/ciphertext/tag, or wrong secret/chain. | Message key not consumed; genuine copy still decrypts. |
| `ValueError` | Unknown compromise model in `rotor.analysis`; malformed serialisation input as specified by the core **[verify at integration]**. | — |

Rules: fail closed, never release plaintext before tag verification,
never advance state on unauthenticated input, and never distinguish
error cases in a way that helps an attacker oracle beyond what this
table already states. (In a networked production system even this
table would need care; here it is documentation for a local toy.)

CLI exit codes (`bin/rotor`, `bench/bench.py`): 0 success, 2 usage
error or missing core, 1 failure. Bench and CLI refuse with exit 2
when `rotor/` is absent rather than fabricating output.

## 12. Interoperability notes

- There is exactly one implementation (this repository, Python
  stdlib). There are no test vectors yet; publishing deterministic
  test vectors (fixed secret, fixed messages, expected envelopes) is
  a prerequisite for any second implementation and is listed as
  future work in `WHY_NOT_YET.md`, not claimed here.
- Byte layout, label strings, and HKDF info strings are the interop
  surface. Until integration verifies Section 6/8 constants against
  the core, no interop claim of any kind is made.
- No versioning or negotiation exists, so any future format change is
  a breaking change by definition. A real protocol would need a
  version field and a downgrade-resistance story from day one.

## 13. Security considerations summary

Allowed model statements (from `CONTRACT.md`, under stated
assumptions):

- Stolen sender chain state at message *n* in an epoch does not yield
  earlier message keys in that epoch, provided they were deleted and
  HMAC behaves as a one-way PRF.
- Future messages in the same epoch **are** derivable from stolen
  chain state until a rekey mixes in a fresh secret the attacker does
  not know. The symmetric ratchet alone does not heal.
- Replay of a consumed envelope is rejected; out-of-order delivery
  within the bounded skip window works; gaps beyond the window fail
  closed.
- Rotor positions are public. Stealing them alone gives an attacker
  nothing they could not compute from the index.

Not claimed: that this is "secure" in any production sense, resistance
to endpoint compromise, metadata protection, identity authentication,
multi-device sync, side-channel resistance, or anything about
post-quantum security. See `THREAT_MODEL.md` for adversaries and
`SECURITY_ANALYSIS.md` for attack-by-attack results, including the
ones the toy loses.

## 14. Honest limits

- **Python memory erasure.** Deleted keys are unreferenced, not
  provably erased. Copies may linger in freed memory, tracebacks,
  core dumps, or swap. Forward secrecy in the model assumes deletion
  works; on a real endpoint it is best-effort.
- **Side channels.** Python-level HMAC/XOR loops are not constant-time
  in any audited sense. `hmac.compare_digest` is used for tag
  comparison, which is necessary and nowhere near sufficient.
- **Endpoint compromise defeats everything while it lasts.** An
  attacker on the device reads plaintext before encryption and after
  decryption, and can steal current chain state and skipped keys.
- **Metadata is unprotected.** Epoch, index, positions, exact length,
  timing, and (in any real deployment) network identifiers all leak.
- **No identity, no key exchange, no multi-device.** Sections 4 and
  10.2. The initial secret and every rekey secret arrive by magic.
- **No healing without rekey.** Section 6. A symmetric ratchet gives
  forward secrecy for the past and nothing for the future.
- **Toy message protection.** Section 7. No cryptanalysis, no proof,
  no audit, no standardisation. Years of each would be needed before
  production use could even be discussed (`WHY_NOT_YET.md`).
- **Overhead.** Per-message header+tag overhead is larger than the
  static/session baselines and is published, not hidden (Section 8,
  bench results).
