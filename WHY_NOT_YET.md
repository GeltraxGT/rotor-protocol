# Rotor Protocol — Why Not Yet

> **RESEARCH TOY — DO NOT USE IN PRODUCTION.** Rotor Protocol is a
> teaching simulation of per-message key rotation built from Python
> standard-library `hashlib`/`hmac` primitives. It has had no
> cryptanalysis, no formal verification, no audit, and no
> standardisation. This document explains why industry uses Double
> Ratchet, TLS 1.3, and MLS instead, what this toy lacks, and what a
> credible path from toy to standard would actually require. It makes
> no claim that this design is better than any of them; by every
> production criterion, it is not.

The short version: per-message key rotation is one ingredient of
modern secure messaging, and it is the ingredient this toy isolates.
The other ingredients — authenticated key exchange, self-healing
after compromise, metadata resistance, multi-device and group
support, reviewed implementations, formal proofs, and years of
public scrutiny — are where production protocols earn their keep.
A rotor schedule, however charming, substitutes for none of them.
Positions in this design are public and add no entropy; the secrecy
comes from a one-way HMAC chain, which is a standard symmetric
ratchet wearing an Enigma-flavoured visualisation.

## 1. What industry uses, and why

### 1.1 Signal Double Ratchet (with X3DH / PQXDH)

The Double Ratchet is the reference design for asynchronous
one-to-one secure messaging, used by Signal and adopted in various
forms across the industry. It combines:

- **A symmetric-key ratchet** — essentially the chain this toy
  models: per-message keys, one-way advance, deletion after use,
  forward secrecy for past messages, skipped-key handling for
  out-of-order delivery.
- **A Diffie–Hellman ratchet** — the part this toy lacks. On every
  round trip, the parties mix fresh DH output into the root key, so
  the protocol **heals after compromise** (break-in recovery / 
  post-compromise security) automatically, in-band, without secrets
  arriving by magic. In Rotor Protocol, healing happens only if
  someone calls `rekey(fresh_secret)` with a secret established
  somehow else; the symmetric ratchet alone never heals.
- **Authenticated initial agreement** — X3DH, and PQXDH which adds a
  post-quantum KEM (Kyber-family) to the initial agreement so that
  recorded handshakes resist future quantum decryption
  ("harvest now, decrypt later"). Rotor Protocol has no key
  agreement at all: the initial secret is assumed, identity is
  unauthenticated, and there is nothing to make post-quantum.
- **Header encryption variant** — Double Ratchet can encrypt message
  headers so observers learn less about ratchet state and message
  numbering. Rotor headers are plaintext: epoch, index, and
  positions leak to anyone watching.
- **Years of analysis** — the design has extensive public
  cryptanalysis, formal verification work, a public specification,
  and multiple independent implementations that have survived real
  deployment at scale. Rotor Protocol has this repository.

### 1.2 TLS 1.3

TLS 1.3 is the Internet's workhorse for client–server transport
security, standardised by the IETF (RFC 8446) after years of open
design, analysis, and formal verification of the handshake.

- **Authenticated key exchange** with certificates and (EC)DHE:
  forward secrecy for sessions, server authentication, optional
  client authentication, downgrade protection, algorithm negotiation
  with transcript binding. Rotor Protocol has no identities, no
  negotiation, no version field, and no downgrade story because
  there is nothing to negotiate with.
- **Key schedule discipline** — HKDF-based secret extraction and
  expansion with labelled, transcript-bound derivations, traffic
  secrets that evolve via key updates. The toy borrows the *shape*
  (HKDF, labelled HMAC) without the transcript binding or the
  analysis that makes the shape trustworthy.
- **Reviewed record protection** — standard AEADs (AES-GCM,
  ChaCha20-Poly1305) in hardened implementations, with record
  padding options for length hiding. The toy's encrypt-then-MAC is
  unanalysed as a construction and leaks exact lengths.
- TLS solves a different problem (online client–server, usually
  with a PKI) from asynchronous messaging, which is precisely the
  point: industry picks the protocol whose threat model matches,
  after standardisation, rather than stretching one toy across all
  of them.

### 1.3 MLS (Messaging Layer Security, RFC 9420)

MLS is the IETF standard for secure group messaging, designed for
groups that can be large and dynamic.

- **Group key agreement with a ratchet tree** (TreeKEM): members
  join, leave, and update keys with logarithmic cost, and the group
  heals after member compromise through epoch advances driven by
  commit messages. Rotor Protocol is strictly two-party, manual
  rekey, no membership concept at all.
- **Authentication and credentials**, delivery-service separation,
  and a full specification with test vectors and multiple
  interoperable implementations. Rotor Protocol has one Python
  implementation and, until integration verifies constants, not
  even confirmed byte-layout documentation.
- MLS took years of design, analysis, formal work, and interop
  testing. That timeline is not bureaucracy; it is what "credible"
  costs.

### 1.4 Side-by-side

| Capability | Rotor Protocol (toy) | Double Ratchet + PQXDH | TLS 1.3 | MLS |
| --- | --- | --- | --- | --- |
| Per-message keys / forward secrecy for past | Yes, in the model | Yes | Per-session + key update | Per-epoch/message keys |
| Break-in recovery (healing) | Only via manual rekey with magic secret | Yes, DH ratchet each round trip | New handshake / PSK rules | Yes, epoch commits |
| Authenticated key exchange | **No** | Yes (X3DH/PQXDH) | Yes (certificates + DHE) | Yes (credentials + TreeKEM) |
| Post-quantum initial agreement | **No** (no agreement at all) | PQXDH hybrid KEM | Hybrid groups being standardised/deployed | Extensions in progress |
| Header/metadata protection | **No** (plaintext header, exact lengths) | Optional header encryption; sealed sender at service layer | Record padding; encrypted handshake after ServerHello | Encrypted handshake messages |
| Out-of-order / async delivery | Bounded skip window (100) | Yes, skipped-key store | No (ordered transport) | Yes, epoch-based |
| Multi-device | **No** | Yes (per-device sessions, sync) | N/A (per-connection) | Yes (leaf per device) |
| Groups | **No** | Sender keys / pairwise | N/A | Native, scalable |
| Reviewed AEAD | **No** (toy encrypt-then-MAC) | Yes | Yes | Yes |
| Formal verification | **No** | Extensive published work | Extensive published work | Published analyses |
| Standardisation / test vectors / interop | **No** | Public spec, many implementations | IETF RFC, many implementations | IETF RFC 9420, test vectors, interop |
| Years of public cryptanalysis | **No** | Yes | Yes | Yes (and ongoing) |

Every "No" in the Rotor column is a production blocker on its own.
Together they are the answer to the title of this document.

## 2. What this toy lacks, item by item

1. **Authenticated key exchange.** Initial and rekey secrets are
   assumed. Impersonation at setup is undetectable; compromise of
   the establishment channel is total. Real systems authenticate
   identities (certificates, safety numbers, key transparency) and
   bind the agreement transcript into the key schedule.
2. **DH-ratchet healing every round trip.** Without fresh DH output
   mixed in-band, stolen chain state exposes the future until a
   manual rekey. Post-compromise security is the headline property
   of modern messaging protocols, and the toy has it only by magic.
3. **Header encryption and metadata resistance.** Plaintext epoch /
   index / positions, exact message lengths, no padding, no sealed
   sender, no cover traffic. A metadata observer wins completely
   without touching cryptography.
4. **Post-quantum initial agreement.** PQXDH-style hybrid agreement
   protects recorded handshakes against future quantum attackers.
   The toy has no handshake to protect and makes no post-quantum
   claim of any kind.
5. **Multi-device and groups.** One session, two parties, no device
   sync, no membership changes, no group key agreement. Real users
   have phones, laptops, and group chats; retrofitting these is
   where naive designs break.
6. **Formal verification.** No machine-checked proof of the key
   schedule, the compromise windows, or the state machine
   (replay/skip/rekey interactions). The analytic tables in
   `SECURITY_ANALYSIS.md` are hand-derived model arithmetic, not
   proofs.
7. **Side-channel hardening.** Python implementation, uncontrolled
   timing and memory behaviour, deleted keys not provably erased,
   no constant-time discipline beyond tag comparison, no hardware
   key storage. A production implementation would be in a suitable
   language with reviewed primitives and leakage analysis.
8. **Standardisation and years of cryptanalysis.** No public
   specification process, no test vectors, no independent
   implementations, no interop testing, no external audit, no
   deployment experience, no vulnerability-response history. This
   is the longest pole and it cannot be shortcut by enthusiasm.
9. **Operational completeness.** No versioning/negotiation or
   downgrade resistance, no backup/restore story (state rollback
   can reuse message keys), no abuse/spam controls, no key
   transparency or revocation, no recovery UX. Fail-closed silence
   is safe and unusable; production protocols invest heavily in
   not stranding users.

## 3. What a credible path from toy to standard would require

Not a roadmap for this repository — a reality check, in dependency
order:

1. **A precise, public specification** with test vectors, versioning,
   and negotiation/downgrade rules, written so independent teams can
   implement it without reading the reference code. (This repo's
   `SPEC.md` is a teaching document, explicitly not an IETF
   document.)
2. **A real key-exchange design** — authenticated, transcript-bound,
   ideally post-quantum-hybrid — plus an identity/trust story
   (certificates, safety numbers, transparency) appropriate to the
   deployment.
3. **In-band healing** (DH ratchet or MLS-style epoch commits) so
   post-compromise security does not depend on out-of-band magic,
   with the state machine for skipped keys, epochs, and membership
   specified and analysed.
4. **Metadata design** — header encryption, padding policy, and a
   transport story — decided up front, because retrofitting privacy
   onto a leaky wire format rarely works.
5. **Multi-device and group semantics** specified before deployment,
   including backup/restore and state-rollback defences.
6. **Formal verification** of the handshake and ratchet state
   machine, plus public cryptanalysis by people incentivised to
   break it, over years, with the design changing in response.
7. **Hardened implementations** in suitable languages, reviewed
   AEADs and KEMs from audited libraries, side-channel analysis,
   fuzzing, and independent security audits.
8. **Standardisation** through a body such as the IETF: working-group
   review, interoperability events, multiple implementations, and a
   maintenance process for the vulnerabilities that will inevitably
   be found.
9. **Deployment experience** at scale, with incident response,
   deprecation paths, and the humility that comes from operating
   cryptography for real users.

Each step is measured in person-years for real protocols. Double
Ratchet, TLS 1.3, and MLS paid those costs; that is why industry
uses them. Rotor Protocol's contribution is narrower and, for
teaching, sufficient: it makes per-message key rotation, the
past/future compromise asymmetry, replay/skip handling, and rekey
recovery concrete enough to run, measure, and argue about — while
labelling every place where the model stops and production
cryptography would have to begin.
