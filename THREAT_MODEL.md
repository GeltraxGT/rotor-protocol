# Rotor Protocol — Threat Model

> **RESEARCH TOY — DO NOT USE IN PRODUCTION.** Rotor Protocol is a
> teaching simulation of per-message key rotation built from Python
> standard-library `hashlib`/`hmac` primitives. It has had no
> cryptanalysis or audit. This document describes what the *model*
> does and does not defend against, so that nobody mistakes a teaching
> artefact for a secure messenger. Real systems should use audited
> protocols (for example Signal's Double Ratchet) and reviewed
> libraries.

Plain statements first, because they are the ones that matter:

- **No identity authentication.** Nothing binds the initial shared
  secret, or any rekey secret, to a person or device. If you
  established the secret with an impostor, you have a private channel
  to the impostor.
- **No metadata protection.** Epoch, index, rotor positions, exact
  message length, timing, and message count are visible to observers.
- **Endpoint compromise defeats everything while it lasts.** Malware
  or physical access on either device reads plaintext directly and
  can steal current chain state and stored skipped keys.
- **The symmetric ratchet does not heal.** Stolen chain state derives
  every future message key in the epoch until a rekey mixes in a
  fresh secret the attacker does not know — and this toy provides no
  way to establish that fresh secret.

## 1. Assets

| Asset | Where it lives | What losing it costs |
| --- | --- | --- |
| Initial shared secret | Both endpoints, before message 0 | Everything, from message 0, in both directions (directional chains derive from it). |
| Root key (per epoch) | Both endpoints | All chains in the epoch; future epochs too if rekey secrets are known/derivable. |
| Chain key (per direction, per epoch) | Sender and receiver copies | Every future message key in that direction/epoch until rekey. Past keys not derivable *in the model* if deleted (see assumptions). |
| Message key | Endpoint, briefly; skipped store if out-of-order | That one message. Skipped keys extend this: each stored skipped key is a live secret for a not-yet-delivered message. |
| Plaintext | Endpoint memory, application | That message, regardless of protocol. |
| Rotor positions | Public (header) | Nothing. Positions are a deterministic function of the public index and add no entropy. Stealing them alone gives an attacker nothing. |
| Availability / state synchrony | Receiver index + skipped store | Desynchronised parties fail closed (authentication/replay/skip errors) and cannot talk until re-established out of band. |

## 2. Adversaries

### 2.1 Passive network observer

Sees every envelope (header, ciphertext, tag), lengths, timing, and
count; cannot modify traffic; does not know any secret.

- In the model, cannot derive message keys from envelopes, assuming
  HMAC-SHA256 behaves as a PRF and message keys are independent per
  index. Same plaintext twice gives unrelated ciphertexts.
- **Can** learn: that communication happened, when, how many messages,
  exact lengths, epoch boundaries (rekey events), index gaps
  (loss/reordering), and direction if the transport reveals it.
  Traffic analysis is entirely out of scope and entirely successful.
- Record-now-decrypt-later: recorded envelopes stay as protected as
  the message keys. If chain state is stolen later, past epochs'
  recorded messages are protected only to the extent past keys were
  deleted and the chain cannot be run backwards (model assumption).
  There is no post-quantum protection of the initial secret because
  there is no key exchange at all; if the initial secret is ever
  recovered, recorded traffic in epochs derivable from it is exposed.

### 2.2 Active man-in-the-middle (network attacker)

Everything the passive observer has, plus can drop, delay, reorder,
replay, inject, and modify envelopes.

- **Modify:** flipping any header/ciphertext/tag byte fails tag
  verification (`AuthenticationError`) and does not consume the
  message key, so the genuine copy can still be delivered afterwards.
  The attacker can still *drop* the genuine copy; integrity is not
  availability.
- **Replay:** a consumed envelope replayed later is rejected
  (`ReplayError`) by index state, even though its tag is genuine.
- **Reorder/delay:** tolerated within `MAX_SKIP = 100`; beyond that
  the receiver fails closed (`SkipLimitError`) without advancing.
  Delaying a message keeps its skipped key alive in the store longer,
  widening the window in which endpoint theft exposes it.
- **Inject:** forged envelopes fail authentication unless the attacker
  knows chain state. Injected envelopes with huge indices are bounded
  by the skip limit so they cannot force unbounded key derivation or
  storage (denial-of-service bound, not a guarantee of availability:
  flooding still costs CPU per envelope and can crowd out genuine
  traffic at the transport layer, which this toy does not model).
- **Impersonate at setup:** fully successful, because there is no
  identity authentication or key exchange to attack in the first
  place (Section 2.4 is the honest version of this). A
  man-in-the-middle present during initial-secret or rekey-secret
  establishment owns the channel.
- **Downgrade:** no version/algorithm negotiation exists, so there is
  nothing to downgrade — and also no way to evolve the format safely.

### 2.3 Endpoint / state theft at a point in time

Attacker copies some or all endpoint state at message *n* (device
seizure, backup leak, memory scrape), then leaves. Variants matter:

- **Chain state only, one direction:** past message keys in the epoch
  are not derivable in the model (one-way chain, deleted keys);
  every future message in that direction/epoch **is** derivable until
  rekey. Quantified in `SECURITY_ANALYSIS.md`.
- **Receiver state including skipped store:** additionally exposes
  every stored skipped key, i.e. not-yet-delivered messages with
  indices *before* the receiver's next index. The simple compromise
  model counts exposure from the compromise point and does not count
  these; the real exposure is larger.
- **Root key / initial secret:** exposes all directions and epochs
  derivable from it. If rekey secrets were fresh and unknown, later
  epochs may still be safe; if rekey secrets were transmitted or
  stored with the state, they are not.
- **Full endpoint compromise (ongoing):** total. Plaintext, future
  rekey secrets as they are entered, and the ability to send as the
  user. No protocol in this class survives a fully compromised
  endpoint while the compromise lasts; the only questions are what
  past traffic stays protected and whether the protocol heals after
  the attacker leaves. Here: past, in the model, if keys were
  deleted; healing only via a rekey secret established after the
  attacker is gone, through a channel this toy does not provide.
- **Python-specific:** "deleted" keys are unreferenced objects, not
  provably erased memory. A memory scrape may recover keys the model
  assumes are gone. Forward secrecy claims inherit this caveat in
  full.

### 2.4 Malicious peer

The other party to the conversation is hostile (or their client is).

- They legitimately know every message key for messages they send or
  receive, so confidentiality *from the peer* is meaningless for
  those messages. They can leak, quote, or screenshot plaintext;
  no protocol prevents that.
- They can send envelopes designed to stress receiver state: huge
  index jumps (bounded by `MAX_SKIP`), floods, replays of their own
  messages (rejected), and rekey desynchronisation (calling rekey
  with a secret the other side does not have, or not calling it).
  Result is fail-closed denial of service against the conversation,
  not key recovery.
- They cannot, in the model, derive message keys for a direction or
  epoch whose chain state they do not hold — but they hold their own
  copy of both directional chains in this design (both parties derive
  both directions from the shared secret), so that statement protects
  little in practice. There is no deniability analysis and no
  attempt at one; tags are symmetric, so either party could have
  produced any envelope, which cuts both ways and is not claimed as
  a feature.
- Group settings do not exist here. There is no group key agreement,
  no sender-keys, no MLS-style tree. A malicious-peer analysis for
  groups would be a different document for a different protocol.

### 2.5 Metadata observer

May be the network, a server relaying envelopes, or anyone with logs.
Needs no cryptographic break at all.

- Learns existence, timing, count, exact lengths, epoch/rekey events,
  index gaps, and (with transport data) who talks to whom and from
  where. Rotor positions and indices make message counting trivial
  even if lengths were padded, which they are not.
- This toy offers **zero** metadata resistance: no padding, no header
  encryption, no sealed sender, no mixnet, no cover traffic. Any
  deployment-shaped use would need a transport that provides these,
  at which point it should also provide a real protocol.

## 3. Trust boundaries

```
 [Alice endpoint]        untrusted network        [Bob endpoint]
  plaintext, root,   -- envelopes (public header, -->  plaintext, root,
  chain keys,            ciphertext, tag)              chain keys,
  skipped keys                                         skipped keys
        ^                                                    ^
        |                                                    |
   initial secret + rekey secrets arrive by magic (assumed, not
   provided): this arrow is outside the protocol and is where
   real systems put authenticated key exchange.
```

- Everything inside an endpoint is trusted absolutely; the protocol
  has no defence against its own endpoint.
- The network is trusted for nothing: not confidentiality of headers,
  not integrity, not ordering, not delivery, not identity.
- The initial-secret / rekey-secret channel is trusted completely and
  specified not at all. That is the largest gap between this toy and
  a real protocol, larger than any cipher choice.
- The Python runtime, OS, and hardware are trusted; side channels
  (timing, cache, power) and memory forensics are out of scope.

## 4. In scope vs out of scope

**In scope (modelled, tested, or analysed):**

- Per-message key independence; same plaintext, different ciphertext.
- Forward secrecy for past messages in an epoch after chain-state
  theft, under the deletion + PRF assumptions.
- Bounded future exposure after theft, ending at the next rekey with
  an unknown fresh secret; exposure windows quantified by model.
- Replay rejection, out-of-order tolerance within `MAX_SKIP`,
  fail-closed behaviour beyond it.
- Tamper detection on header/ciphertext/tag; tampered copy does not
  burn the message key.
- Overhead cost of the header+tag, published against baselines.

**Out of scope (explicitly not provided):**

- Identity authentication, key exchange (initial or rekey), trust
  establishment, safety numbers, key transparency.
- Metadata protection of any kind; padding; header encryption.
- Endpoint security, malware resistance, secure deletion in Python,
  side-channel hardening, hardware key storage.
- Multi-device sync, group messaging, message history/backup,
  disappearing messages, deniability (analysed or claimed).
- Availability against flooding; transport security; abuse/spam.
- Post-quantum security. There is no key agreement to make
  post-quantum, and no claim is made.
- Formal verification, cryptanalysis, standardisation. None has
  happened; `WHY_NOT_YET.md` describes what they would require.

## 5. Assumptions table

| # | Assumption | If it fails |
| --- | --- | --- |
| A1 | HMAC-SHA256 behaves as a one-way PRF; HKDF-SHA256 derivation is sound for domain separation. | Chain/message keys become derivable from outputs or each other; past/future separation collapses. |
| A2 | The initial shared secret is secret, high-entropy, and shared with the intended party only. | Total compromise from message 0; impersonation undetectable. |
| A3 | Each rekey fresh secret is secret, high-entropy, unknown to any attacker who stole earlier state, and identical on both sides. | No break-in recovery (attacker keeps deriving future keys) or desynchronisation (fail-closed silence). |
| A4 | Deleted message/chain keys are actually unrecoverable from endpoint memory. Python does not guarantee this. | "Past" messages become exposed to memory forensics despite the model. |
| A5 | Endpoints are not compromised while in use; plaintext handling outside the toy is safe. | Plaintext and live state exposed directly; protocol irrelevant. |
| A6 | Indices/epochs are never reused with the same chain state (no state rollback, no cloned session restored from backup). | Message-key reuse: keystream reuse in the toy construction and replay-state confusion. Backup/restore is a real-world way this happens; the toy has no defence. |
| A7 | Tag comparison is constant-time (`hmac.compare_digest`) and no other timing oracle is exploitable in the deployment. Python timing is not controlled. | Tag forgery via timing in principle; unquantified here. |
| A8 | The skipped-key store bound (`MAX_SKIP = 100`) is enforced before deriving/storing keys for a far-future index. | Memory/CPU denial of service via forged huge-index envelopes. |
| A9 | Both parties run the same format/labels (single implementation; see SPEC interoperability notes). | Authentication failures; fail-closed, no silent downgrade. |

## 6. What would change this document

A real key exchange (authenticated, ideally post-quantum-hybrid), a
DH ratchet healing on every round trip, header encryption, padding /
metadata defences, multi-device and group support, a reviewed AEAD,
side-channel-hardened implementation in a suitable language, formal
verification, and years of public cryptanalysis and standardisation.
That list is the subject of `WHY_NOT_YET.md`. Until then, this threat
model describes a teaching simulation, and the correct production
decision is to use an audited protocol instead.
