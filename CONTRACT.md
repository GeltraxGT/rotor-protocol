# Rotor Protocol — contract

> **RESEARCH TOY — DO NOT USE IN PRODUCTION.** Rotor Protocol is a
> teaching simulation of per-message key rotation. It is built only from
> Python standard-library `hashlib`/`hmac` primitives to model *key
> scheduling*, not to provide production cryptography. Real systems should
> use audited protocols (for example Signal's Double Ratchet with X3DH/PQXDH)
> and reviewed libraries. Nothing here has had cryptanalysis or audit.

Rotatory encryption: every message gets a fresh key, like Enigma rotors
stepping between letters crossed with a modern symmetric ratchet. The
rotor positions are public scheduling/domain-separation state — they are
**not** the source of secrecy. Secrecy in the model comes only from secret
chain keys advanced one-way with HMAC-SHA256 and deleted after use.

GeltraxGT only. Python standard library only. No backdating, no
credentials, honest losses published. Effort-max slate: modular code,
threat model, attack simulations, and a "why not yet" analysis are part
of the deliverable, not decoration.

## Security claims allowed (and not allowed)

Allowed, as model statements under stated assumptions:

- If a sender chain state is stolen at message *n* in an epoch, earlier
  message keys in that epoch are not derivable from it *provided* they
  were deleted and HMAC behaves as a one-way PRF (forward secrecy for
  the past, in the model).
- Future messages in the same epoch **are** derivable from stolen chain
  state until a rekey mixes in a fresh secret the attacker does not know
  (break-in recovery only after rekey; the symmetric ratchet alone does
  not heal).
- Replay of a consumed envelope is rejected; out-of-order delivery
  within a bounded skip window works; gaps beyond the window fail closed.

Not allowed: "secure", "unbreakable", "better than Double Ratchet",
"post-quantum", any production-readiness claim. Python cannot guarantee
memory erasure of deleted keys; side channels, endpoint compromise,
metadata, identity/authentication of the initial secret, and multi-device
sync are out of scope and must be stated.

## Slice A — core (`rotor/`, `tests/test_core.py`)

Modular package, standard library only (`hashlib`, `hmac`, `dataclasses`,
`struct`, `secrets` for demo secrets only):

- `rotor/primitives.py` — HKDF-SHA256 (extract/expand), HMAC helpers,
  constant-time compare via `hmac.compare_digest`, and a clearly labelled
  toy encrypt-then-MAC construction: keystream blocks
  `HMAC(mk, b"rotor-enc" || counter)`, tag
  `HMAC(mk, b"rotor-mac" || header_bytes || ciphertext)`. Module docstring
  carries the RESEARCH TOY banner and says this is not an audited AEAD.
- `rotor/schedule.py` — `RotorSchedule` with three rotors (periods
  26 / 26 / 26, stepping like an odometer: rotor 0 every message, rotor 1
  every 26, rotor 2 every 676), `positions(index) -> tuple[int, int, int]`,
  and a domain-separation label derived from positions. Positions are
  public; the schedule must not be presented as adding entropy.
- `rotor/ratchet.py` — chain state: from a chain key derive
  `(message_key, next_chain_key)` with distinct HMAC labels; old chain
  key overwritten in the object (with the memory-erasure caveat in
  docstring). `SenderChain` (epoch, index, encrypt step) and
  `ReceiverChain` (next index, bounded skipped-key store,
  `MAX_SKIP = 100`, replay rejection).
- `rotor/session.py` — `Header` dataclass (`epoch`, `index`,
  `positions`), `Envelope` dataclass (`header`, `ciphertext`, `tag`)
  with `to_bytes()`/`from_bytes()` round-trip and strict length checks;
  `RotorSession` pair created from a shared secret via
  `RotorSession.pair(shared_secret) -> (alice, bob)` with directional
  chains domain-separated; `encrypt(plaintext: bytes) -> Envelope`,
  `decrypt(envelope) -> bytes`; `rekey(fresh_secret: bytes)` on both
  sides increments epoch, resets index, mixes the fresh secret into the
  root (simulating a DH-ratchet step — the fresh secret must come from
  an authenticated key exchange this toy does not provide, stated in
  docstring). Errors: `RotorError`, `ReplayError`, `SkipLimitError`,
  `AuthenticationError` (tamper/wrong key), all exported.
  - Out-of-order: receiver derives and stores skipped message keys up to
    `MAX_SKIP`; beyond that raises `SkipLimitError` without advancing.
  - Replay: an index already consumed (or below next index and not in
    the skipped store) raises `ReplayError`.
  - Tamper: any flipped ciphertext/tag/header byte raises
    `AuthenticationError` and must not consume the message key (a later
    genuine copy still decrypts) — design state handling accordingly.
  - Epoch handling: envelopes from a previous epoch decrypt only if
    their skipped keys were retained (bounded retention, stated);
    otherwise fail closed with a clear error.
- `rotor/analysis.py` — deterministic compromise models, JSON-friendly:
  `simulate_compromise(model, total=1000, compromise_at=500,
  rekey_interval=100) -> dict` for models `static`, `session`, `rotor`
  returning at least `model`, `total`, `compromise_at`,
  `exposed_past`, `exposed_future`, `exposed_total`,
  `exposed_fraction`, `recovery_at` (first index safe again, or `None`).
  Semantics: static key exposes everything; session key exposes its
  session block; rotor exposes from compromise until next rekey, zero
  past. Also `overhead_bytes(model)` or equivalent returning per-message
  header+tag overhead for each model (rotor header larger — publish it).
  Unknown model raises `ValueError`.
- `rotor/__init__.py` re-exporting public names plus `RESEARCH_TOY`
  banner string.
- Tests: round-trip, per-message keys differ (same plaintext, different
  ciphertext/tag), rotor positions step as specified, out-of-order
  within window, replay rejected, skip limit fails closed, tamper
  rejected and genuine copy still works, wrong secret fails, rekey
  increments epoch and old-epoch future keys not derivable in model
  (analysis-level), compromise model numbers (static all, rotor past 0
  and bounded future), envelope serialisation round-trip and malformed
  input, determinism where applicable.

## Slice B — SPEC, threat model, analysis, bench, CLI

Files: `SPEC.md`, `THREAT_MODEL.md`, `SECURITY_ANALYSIS.md`,
`WHY_NOT_YET.md`, `bench/bench.py`, `bin/rotor`,
`tests/test_bench_cli.py`.

- `SPEC.md`: RFC-style, explicitly **not** an IETF document, RESEARCH TOY
  banner at top. Sections: terminology, architecture/modules, initial
  secret establishment (assumed, not provided), rotor schedule, chain
  derivation, envelope format (byte layout), encrypt/decrypt procedures,
  skipped keys and replay, rekey/break-in recovery, error handling,
  interoperability notes, security considerations summary, honest limits.
- `THREAT_MODEL.md`: assets, adversaries (passive network, active MITM,
  endpoint/state theft at a point in time, malicious peer, metadata
  observer), trust boundaries, in-scope vs out-of-scope, assumptions
  table. State plainly: no identity authentication, no metadata
  protection, endpoint compromise defeats everything while it lasts.
- `SECURITY_ANALYSIS.md`: attack simulations with real numbers from the
  core/bench (not invented): key-compromise window by model, replay,
  out-of-order/skip exhaustion (DoS via huge index), rotor-state theft
  (positions public — stealing them alone gives nothing; stealing chain
  state gives the epoch future), tamper detection, rekey recovery.
  Each attack: setup, result, what it does and does not prove.
- `WHY_NOT_YET.md`: why industry uses Double Ratchet / TLS 1.3 / MLS,
  what this toy lacks (authenticated key exchange, DH ratchet healing
  every round trip, header encryption, PQXDH-style post-quantum initial
  agreement, multi-device, formal verification, side-channel hardening,
  standardisation and years of cryptanalysis), and what a credible path
  from toy to standard would actually require. No claim of superiority.
- `bench/bench.py`: uses `rotor.analysis` plus timing of
  encrypt/decrypt; scenarios at least: compromise at several points,
  rekey intervals (10/100/1000/never), message sizes for overhead %;
  writes `bench/results.json`, prints table. If core missing, refuse
  exit 2 rather than fabricate.
- `bin/rotor` executable CLI: `demo`, `bench`, `sim` (compromise model
  with `--model/--total/--compromise-at/--rekey-interval`), `attack`
  (runs replay/tamper/out-of-order demonstrations against the core and
  prints outcomes). Exit 0 success / 2 usage-or-missing-core / 1 failure.
  Every output that shows crypto carries the RESEARCH TOY line.
- Tests: CLI exit codes, sim numbers match analysis, bench refusal when
  core absent (simulate via env/flag if needed), docs exist with banner.

## Slice C — demo (`web/`, root `index.html` redirects)

- `web/index.html`, `web/style.css`, `web/rotor.js`: zero external
  resources, labelled in-browser simulation (visual model only — the JS
  does not implement real cryptography and must say so; bench numbers
  authoritative). Visual: three rotors stepping per message, key timeline
  (each message a fresh key), compromise marker showing exposed window
  for static vs session vs rotor, rekey event healing the window,
  out-of-order/replay toggles showing accept/reject in words. Controls
  for model, compromise point, rekey interval. Counters/status in words,
  not colour alone. Keyboard accessible, `prefers-reduced-motion`
  respected, loading state, RESEARCH TOY banner visible on the page.

## Integration (coordinator)

Real benchmark run committed to `bench/results.json`; README with design,
numbers table, honest losses (overhead, no healing without rekey, toy
AEAD, Python erasure limits, metadata unprotected), screenshots/GIF from
headless Chromium, links to SPEC/THREAT_MODEL/SECURITY_ANALYSIS/
WHY_NOT_YET. Fresh-clone tests, CI green on final main, Pages 200,
exec bits verified `100755` in remote tree.
