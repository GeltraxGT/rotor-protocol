# Rotor Protocol

> **RESEARCH TOY — DO NOT USE IN PRODUCTION.** A teaching simulation of
> rotatory, per-message key rotation, built only from Python
> standard-library `hashlib`/`hmac` primitives to model *key scheduling*.
> It has had no cryptanalysis or audit and is not production
> cryptography. Real systems should use audited protocols (for example
> Signal's Double Ratchet with X3DH/PQXDH, TLS 1.3, or MLS) and reviewed
> libraries. See [`WHY_NOT_YET.md`](WHY_NOT_YET.md).

**Live demo:** https://geltraxgt.github.io/rotor-protocol/ — visual
simulation only; the JavaScript implements no cryptography.

![Demo](docs/screenshots/demo.png)
![Rotors stepping](docs/screenshots/rotors.gif)

## Idea

Every message gets a fresh key, like Enigma rotors stepping between
letters crossed with a modern symmetric ratchet. Three public rotors
step odometer-style (every 1 / 26 / 676 messages) as
domain-separation state; secrecy in the model comes only from secret
chain keys advanced one-way with HMAC-SHA256 and deleted after use.
Rotor positions are public and add **no entropy** — there is no secret
wiring, plugboard, or reflector. The interesting question is not "is
the cipher strong" but "what does a state theft actually expose, and
when does it heal?"

## Design (modular)

- `rotor/primitives.py` — HKDF-SHA256, HMAC helpers, labelled toy
  encrypt-then-MAC (keystream `HMAC(mk, b"rotor-enc"||counter)`, tag
  `HMAC(mk, b"rotor-mac"||header||ciphertext)`). Not an audited AEAD.
- `rotor/schedule.py` — rotor positions and domain-separation label.
- `rotor/ratchet.py` — chain derivation (`rotor-mk` / `rotor-chain`
  labels), sender/receiver chains, bounded skipped-key store
  (`MAX_SKIP = 100`), replay rejection.
- `rotor/session.py` — header/envelope (15 B header + 32 B tag +
  ciphertext), paired directional sessions, rekey epochs, bounded
  previous-epoch retention. Tamper never consumes a key: state commits
  only after the tag verifies, so a genuine copy still decrypts.
- `rotor/analysis.py` — deterministic compromise models
  (static / session / rotor) and per-message overhead.

Docs: [`SPEC.md`](SPEC.md) (RFC-style, explicitly not an IETF document),
[`THREAT_MODEL.md`](THREAT_MODEL.md),
[`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) (attack simulations),
[`WHY_NOT_YET.md`](WHY_NOT_YET.md) (why industry uses Double Ratchet /
TLS 1.3 / MLS, and what years of cryptanalysis and standardisation a
credible successor would need), [`CONTRACT.md`](CONTRACT.md).

## Benchmark (real run, `bench/results.json`)

Compromise at message 550 of 1000, rekey/session interval 100:

| model | exposed past | exposed future | exposed total | recovery |
| --- | ---: | ---: | ---: | --- |
| static key | 550 | 450 | **1000 (100%)** | never |
| session key | 50 | 50 | 100 (10%) | 600 |
| rotor ratchet | **0** | 50 | **50 (5%)** | 600 |

Rotor rekey interval, compromise at 500: every 10 → 10 exposed;
every 100 → 100; every 1000 or never → 500 (past still 0, future
exposed to the end — forward secrecy without break-in recovery).

Per-message overhead: static 32 B, session 36 B, **rotor 47 B
(largest)** — 293.8% of a 16-byte message, 18.4% of 256 B, 1.1% of
4 KiB. Timing (single-process Python, machine-dependent, not a
security property): encrypt 108.8 µs/msg, decrypt 135.5 µs/msg at
256 B. Attack demonstrations (`./bin/rotor attack`): replay rejected,
tamper rejected with genuine copy still decrypting, out-of-order
2,0,1 all decrypt within the skip window.

Honest reading: per-message rotation buys a bounded compromise window
and zero past exposure in the model, at the largest overhead and with
**no healing until a rekey mixes in a fresh secret** — and that fresh
secret must come from an authenticated key exchange this toy does not
provide. Double Ratchet gets healing from a DH step every round trip;
this symmetric-only design cannot.

## Run it

```sh
./bin/rotor demo
./bin/rotor sim --model rotor --total 1000 --compromise-at 550 --rekey-interval 100
./bin/rotor attack
./bin/rotor bench
python3 -m unittest discover -s tests -v
```

## Honest limits

- Research toy: no cryptanalysis, proof, audit, or side-channel
  hardening; toy encrypt-then-MAC construction.
- No identity authentication or key exchange — initial and rekey
  secrets are assumed, arriving "by magic"; compromise there is total.
- No metadata protection: epoch, index, positions, exact length and
  timing leak. No header encryption, no padding.
- Python cannot guarantee memory erasure of deleted keys; "deleted"
  means unreferenced.
- Receiver skipped-key store (≤100) plus retained previous-epoch keys
  widen real exposure beyond the simple model.
- State rollback/cloning can reuse message keys and resurrect replay
  state. No multi-device sync. Desync fails closed with no in-band
  recovery.
- One implementation, no test vectors, no version negotiation.

MIT licence. Crazy Concepts series — spec, working implementation,
honest benchmark, losses included.
