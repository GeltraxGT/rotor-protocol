# Rotor Protocol — Security Analysis

> **RESEARCH TOY — DO NOT USE IN PRODUCTION.** Rotor Protocol is a
> teaching simulation of per-message key rotation built from Python
> standard-library `hashlib`/`hmac` primitives. It has had no
> cryptanalysis or audit. This document analyses attacks against the
> *model*, including the ones the toy loses. It is not evidence that
> any real system is safe. Use audited protocols (for example Signal's
> Double Ratchet) and reviewed libraries for real communication.

## 0. Where the numbers in this document come from (read this first)

This analysis was authored on the Slice B branch, where the Slice A
core (`rotor/`) was not present. Therefore:

- **Analytic numbers** below are computed by hand from the contract
  semantics in `CONTRACT.md` (static key exposes everything; session
  key exposes its session block; rotor chain exposes from compromise
  until the next rekey, zero past). Every such table is labelled
  **analytic**. They are model outputs under stated assumptions, not
  measurements of running code.
- **Measured numbers** (timings, real envelope overhead, attack
  demonstration outcomes against the core) do not exist yet on this
  branch and are **not invented here**. Section 8 provides the table
  structure integration must fill from a real `bench/bench.py` run
  (`bench/results.json`) and from `bin/rotor attack`. The bench and
  CLI refuse with exit 2 when the core is absent, precisely so that
  nobody fills these tables with fabricated values.
- If a measured/model value from `rotor.analysis.simulate_compromise`
  disagrees with an analytic value below, the discrepancy must be
  investigated and this document corrected — conventions for edge
  cases (compromise exactly on a block boundary; `recovery_at` at or
  beyond `total`) are flagged where they can bite.

Conventions for the analytic tables: messages are indexed
`0 .. total-1`; compromise at index *n* means the attacker learns the
relevant state just before message *n* is protected, so message *n*
itself is exposed; `exposed_past` counts exposed indices `< n`,
`exposed_future` counts exposed indices `>= n`; `recovery_at` is the
first index that is safe again (the next rekey/session boundary), or
"never" if there is no such index. A boundary exactly at `total`
means recovery would happen only after the run ends; the core may
report that as `total` or as `None` **[verify at integration]** and
the bench records whichever it returns.

## 1. Key-compromise window by model

**Setup.** `total = 1000` messages, one direction. Three models:
`static` (one key for everything), `session` (one key per block of
`rekey_interval` messages; stealing it exposes the whole block, past
and future within the block), `rotor` (per-message keys from a
one-way chain; stealing chain state exposes the future until the next
rekey, zero past — provided past keys were deleted and HMAC behaves
as a one-way PRF).

**Result (analytic, `rekey_interval = 100`).**

| compromise_at | model | exposed_past | exposed_future | exposed_total | exposed_fraction | recovery_at |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0 | static | 0 | 1000 | 1000 | 1.000 | never |
| 0 | session | 0 | 100 | 100 | 0.100 | 100 |
| 0 | rotor | 0 | 100 | 100 | 0.100 | 100 |
| 99 | static | 99 | 901 | 1000 | 1.000 | never |
| 99 | session | 99 | 1 | 100 | 0.100 | 100 |
| 99 | rotor | 0 | 1 | 1 | 0.001 | 100 |
| 100 | static | 100 | 900 | 1000 | 1.000 | never |
| 100 | session | 0 | 100 | 100 | 0.100 | 200 |
| 100 | rotor | 0 | 100 | 100 | 0.100 | 200 |
| 500 | static | 500 | 500 | 1000 | 1.000 | never |
| 500 | session | 0 | 100 | 100 | 0.100 | 600 |
| 500 | rotor | 0 | 100 | 100 | 0.100 | 600 |
| 550 | static | 550 | 450 | 1000 | 1.000 | never |
| 550 | session | 50 | 50 | 100 | 0.100 | 600 |
| 550 | rotor | 0 | 50 | 50 | 0.050 | 600 |
| 900 | static | 900 | 100 | 1000 | 1.000 | never |
| 900 | session | 0 | 100 | 100 | 0.100 | 1000 (end of run) |
| 900 | rotor | 0 | 100 | 100 | 0.100 | 1000 (end of run) |
| 999 | static | 999 | 1 | 1000 | 1.000 | never |
| 999 | session | 99 | 1 | 100 | 0.100 | 1000 (end of run) |
| 999 | rotor | 0 | 1 | 1 | 0.001 | 1000 (end of run) |

Reading the table honestly:

- The headline comparison is **mid-block** (for example
  compromise_at = 550): static loses all 1000, session loses its
  100-message block (50 past + 50 future), rotor loses 50 future and
  0 past. That is the entire value proposition of per-message key
  rotation in this model, and it is real *as a model statement*.
- Compromise exactly on a block boundary (0, 100, 500, 900) makes
  session and rotor look identical, because there is no past within
  the new block to protect. Anyone quoting only boundary numbers is
  flattering the session model; anyone quoting only
  compromise_at = 99 is flattering rotor. The bench therefore runs
  several compromise points, including 99 and 550, and publishes all
  of them.
- Rotor's worst case within an epoch is compromise just after a
  rekey: the whole interval (100 messages here) is exposed. Average
  future exposure over a uniform compromise point in an interval of
  length *L* is about *L*/2; the maximum is *L*. Shorter intervals
  shrink the window and cost more rekeys (Section 7).
- **What this does not prove:** anything about a real endpoint. The
  model assumes past keys are unrecoverable (Python cannot guarantee
  erasure), that no skipped keys for earlier indices are sitting in
  the receiver store (Section 4), that the initial/rekey secrets were
  established safely (the toy provides no way to do so), and that the
  attacker leaves. Ongoing endpoint compromise exposes everything
  while it lasts, in every model.

**Rekey-interval sensitivity (analytic, rotor, compromise_at = 500,
total = 1000).**

| rekey_interval | exposed_past | exposed_future | exposed_total | exposed_fraction | recovery_at |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 0 | 10 | 10 | 0.010 | 510 |
| 100 | 0 | 100 | 100 | 0.100 | 600 |
| 1000 | 0 | 500 | 500 | 0.500 | 1000 (end of run) |
| never | 0 | 500 | 500 | 0.500 | never |

With no rekey, rotor still protects the past (0 of 500) but the
future is exposed for the rest of the run: forward secrecy without
break-in recovery. That asymmetry is the symmetric ratchet's defining
limitation, and no choice of rotor schedule changes it, because
positions are public and add no entropy.

## 2. Replay

**Setup.** Attacker records a genuine envelope and delivers it again
after the receiver consumed it. Demonstrated by `bin/rotor attack`
against the core at integration; specified behaviour here.

**Expected result.** Second delivery raises `ReplayError`: the index
is already consumed and not in the skipped-key store. A genuine tag
is not sufficient; freshness comes from receiver index state.

**What it does and does not prove.** It proves the model rejects
exact replays to the same receiver state. It does not prove anything
about replay after state rollback (restoring a session from backup
can resurrect consumed indices and reuse message keys — assumption
A6 in `THREAT_MODEL.md`), replay to a different device (multi-device
does not exist here), or replay of the *first* delivery racing the
original (whichever arrives first is accepted; the other is the
replay).

## 3. Out-of-order delivery and skip exhaustion (DoS via huge index)

**Setup.** (a) Legitimate reordering: envelopes 0, 1, 2 delivered as
2, 0, 1. (b) Attack: a forged envelope claiming an index far in the
future (for example next-expected + 10⁹), hoping the receiver derives
and stores a key for every skipped index.

**Expected result.** (a) All three decrypt: the receiver derives and
stores skipped keys for 0 and 1 when 2 arrives, then consumes them.
`bin/rotor attack` demonstrates this ordering. (b) The receiver
raises `SkipLimitError` when the gap exceeds `MAX_SKIP = 100`,
**without advancing state** and without deriving/storing unbounded
keys. The bound must be checked before derivation (assumption A8).

**Costs that remain.** Each stored skipped key is a live secret
(Section 4). An attacker who can delay genuine messages keeps skipped
keys alive longer. Flooding with in-window forged envelopes still
costs a tag verification each; the skip bound limits memory/state
exhaustion, not CPU or bandwidth. Availability against a flooding
network attacker is out of scope.

**What it does and does not prove.** Bounded state under index
forgery, and reordering tolerance within the window. Not delivery
guarantees, not fairness, not resistance to transport-level flooding.

## 4. Rotor-state theft vs chain-state theft

**Setup.** Two thefts at message *n*: (a) attacker learns only the
rotor positions; (b) attacker learns the chain state.

**Result (analytic / by construction).** (a) Positions are
`positions(index)`, a public deterministic function carried in the
plaintext header. Stealing them gives the attacker exactly what any
passive observer already has: nothing toward deriving message keys.
Any design in which positions *were* secret would be a different,
Enigma-like design with a tiny, brute-forceable state space
(26³ = 17,576 triples) — which is why this design does not pretend
positions are secret. (b) Chain state is the real secret: past keys
in the epoch are not derivable in the model, future keys until rekey
are fully derivable by running the chain forward (Section 1 numbers).
Receiver chain state additionally includes the skipped-key store:
each stored skipped key exposes its not-yet-delivered message, whose
index is in the "past" relative to the receiver's next index. The
Section 1 model does not count those, so real receiver-state
exposure is **larger** than the table, by up to the number of stored
skipped keys (bounded by `MAX_SKIP = 100`, plus any retained
previous-epoch keys).

**What it does and does not prove.** The rotor visualisation is not
a security mechanism and must never be marketed as one. The chain is
the mechanism, with the stated past/future asymmetry.

## 5. Tamper detection

**Setup.** Flip one bit in, respectively: header (epoch / index /
positions), ciphertext, tag. Then deliver the genuine envelope.
Demonstrated for ciphertext by `bin/rotor attack`; the other fields
are covered by the same tag input
(`HMAC(mk, b"rotor-mac" || header_bytes || ciphertext)`) and by
Slice A tests.

**Expected result.** Each tampered copy raises
`AuthenticationError`; plaintext is not released; the message key is
**not consumed**, so the genuine copy still decrypts afterwards.
This last property matters: if tampering burned the key, a network
attacker could destroy any message by racing a corrupted copy ahead
of the genuine one.

**What it does and does not prove.** Integrity/authenticity of an
envelope *given* the message key is secret and HMAC behaves as
expected, with constant-time tag comparison
(`hmac.compare_digest`). It does not prove the toy encrypt-then-MAC
construction is a secure AEAD (no cryptanalysis, no proof, Python
timing uncontrolled), does not authenticate *identity* (anyone with
chain state can forge), and does not prevent dropping/delaying
genuine envelopes.

## 6. Wrong secret / desynchronisation

**Setup.** Receiver created from a different initial secret, or the
two sides rekey with different fresh secrets, or one side rekeys and
the other does not.

**Expected result.** Authentication failures; no plaintext; fail
closed. There is no in-band recovery, renegotiation, or error message
that resynchronises the parties — recovery means re-establishing a
shared secret out of band, through the channel this toy does not
provide. Fail-closed is the safe failure mode and a poor user
experience; real protocols (Double Ratchet headers, MLS epochs with
commit messages) exist largely to avoid exactly this brittleness.

## 7. Rekey recovery

**Setup.** Chain state stolen at message 500; both parties then rekey
at the next boundary with a fresh secret the attacker does not know.

**Result (analytic).** Exposure stops at the boundary: with interval
100, messages 500–599 are exposed and 600 onward are safe again
(`recovery_at = 600`, Section 1). With interval 10, exposure is
500–509. The recovery is entirely attributable to the fresh secret,
not to the ratchet: if the fresh secret is known to the attacker
(intercepted establishment, stolen with the state, low entropy),
exposure continues indefinitely and the model numbers are void.
Previous-epoch envelopes arriving after rekey decrypt only if their
skipped keys were retained (bounded); otherwise they fail closed —
retention trades late-delivery tolerance against keeping old secrets
alive.

**What it does and does not prove.** Break-in recovery *conditional
on* a fresh secret arriving by magic. Double Ratchet gets the same
effect from a Diffie–Hellman ratchet step on every round trip,
without magic; this toy cannot, which is a headline item in
`WHY_NOT_YET.md`.

## 8. Overhead and timing — measured table to fill at integration

**Analytic overhead (from the SPEC byte layout, verify at
integration).** Header 15 bytes (epoch 4 + index 8 + positions 3)
plus 32-byte tag = **47 bytes per message**, independent of message
size. As a percentage of plaintext:

| message_bytes | rotor overhead (analytic, 47 B) | overhead % | tag-only baseline (32 B) | baseline % |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 47 | 293.8% | 32 | 200.0% |
| 64 | 47 | 73.4% | 32 | 50.0% |
| 256 | 47 | 18.4% | 32 | 12.5% |
| 1024 | 47 | 4.6% | 32 | 3.1% |
| 4096 | 47 | 1.1% | 32 | 0.8% |

The rotor header costs 15 bytes more per message than a bare-tag
baseline under this layout, and for short messages the overhead
dwarfs the payload in every model. That is an honest loss to publish,
not to hide: per-message rotation with a plaintext header is not
free. If the core's `overhead_bytes(model)` or a real envelope length
disagrees with 47, the core's number wins and this table is corrected
at integration; `bench/bench.py` records both the analysis value and
the measured envelope overhead so a disagreement is visible.

**Measured results (integration fills this in; do not edit by hand).**

| Quantity | Value | Source |
| --- | --- | --- |
| Compromise windows (all bench scenarios) | _to be filled_ | `bench/results.json` → `compromise` |
| Overhead bytes by model | _to be filled_ | `bench/results.json` → `overhead` |
| Encrypt timing (µs/msg, msg/s) | _to be filled_ | `bench/results.json` → `timing.encrypt` |
| Decrypt timing (µs/msg, msg/s) | _to be filled_ | `bench/results.json` → `timing.decrypt` |
| Python version / platform for timings | _to be filled_ | `bench/results.json` |
| Replay / tamper / out-of-order outcomes | _to be filled_ | `bin/rotor attack` output |

Timings, when they exist, will be single-process Python wall-clock
numbers on one machine. They describe this teaching implementation's
speed and nothing about security; a faster toy would not be a safer
toy.

## 9. Summary of losses (published on purpose)

1. Future exposure after state theft until rekey; no self-healing.
2. Receiver skipped-key store widens real exposure beyond the simple
   model, by up to `MAX_SKIP` messages plus retained old-epoch keys.
3. No identity authentication or key exchange; setup/rekey secrets
   arrive by magic, and compromise there is total and undetectable.
4. Metadata fully exposed: epoch, index, positions, exact length,
   timing, count.
5. Toy encrypt-then-MAC, no cryptanalysis/proof/audit, Python memory
   erasure and timing uncontrolled.
6. Per-message overhead larger than static/session baselines,
   especially punishing for short messages.
7. Desynchronisation is fail-closed silence with no in-band recovery.
8. State rollback (backup/restore, cloned session) can reuse message
   keys and resurrect replay state; no defence in the toy.

None of these are reasons the teaching model is useless — the
past/future asymmetry in Section 1 is exactly what a ratchet is for —
but together they are why this is a research toy and why industry
uses the protocols in `WHY_NOT_YET.md`.
