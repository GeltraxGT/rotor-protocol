"""Slice A core tests for Rotor Protocol (RESEARCH TOY)."""

import dataclasses
import json
import unittest

from rotor import (
    HEADER_BYTES,
    MAX_SKIP,
    RESEARCH_TOY,
    AuthenticationError,
    Envelope,
    EpochError,
    Header,
    ReceiverChain,
    ReplayError,
    RotorError,
    RotorSchedule,
    RotorSession,
    SenderChain,
    SkipLimitError,
    compare_models,
    derive_step,
    hkdf,
    hkdf_expand,
    hkdf_extract,
    overhead_bytes,
    simulate_compromise,
    toy_decrypt,
    toy_encrypt,
)
from rotor.session import (
    AuthenticationError as SessionAuthenticationError,
)
from rotor.session import (
    ReplayError as SessionReplayError,
)
from rotor.session import (
    RotorError as SessionRotorError,
)
from rotor.session import (
    SkipLimitError as SessionSkipLimitError,
)

SECRET = bytes(range(32))
OTHER_SECRET = bytes(range(32, 64))
FRESH = b"fresh-secret-from-assumed-authenticated-exchange"


def pair(secret=SECRET):
    return RotorSession.pair(secret)


def tamper(envelope, **changes):
    return dataclasses.replace(envelope, **changes)


def flip(data, offset=0):
    mutated = bytearray(data)
    mutated[offset] ^= 0x01
    return bytes(mutated)


class BannerAndExportsTest(unittest.TestCase):
    def test_research_toy_banner(self):
        self.assertIn("RESEARCH TOY", RESEARCH_TOY)
        self.assertIn("DO NOT USE IN PRODUCTION", RESEARCH_TOY)

    def test_errors_exported_from_session_and_package(self):
        self.assertIs(SessionRotorError, RotorError)
        self.assertIs(SessionAuthenticationError, AuthenticationError)
        self.assertIs(SessionReplayError, ReplayError)
        self.assertIs(SessionSkipLimitError, SkipLimitError)
        for error in (ReplayError, SkipLimitError, AuthenticationError, EpochError):
            self.assertTrue(issubclass(error, RotorError))

    def test_max_skip_is_100(self):
        self.assertEqual(MAX_SKIP, 100)


class PrimitivesTest(unittest.TestCase):
    def test_hkdf_rfc5869_case_1(self):
        ikm = b"\x0b" * 22
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        prk = hkdf_extract(salt, ikm)
        self.assertEqual(
            prk.hex(),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        )
        okm = hkdf_expand(prk, info, 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865",
        )
        self.assertEqual(hkdf(ikm, salt=salt, info=info, length=42), okm)

    def test_hkdf_length_bounds(self):
        self.assertEqual(hkdf(b"ikm", length=0), b"")
        with self.assertRaises(ValueError):
            hkdf(b"ikm", length=255 * 32 + 1)
        with self.assertRaises(ValueError):
            hkdf(b"ikm", length=-1)

    def test_hkdf_domain_separation(self):
        a = hkdf(SECRET, info=b"a")
        b = hkdf(SECRET, info=b"b")
        self.assertNotEqual(a, b)
        self.assertEqual(a, hkdf(SECRET, info=b"a"))  # deterministic

    def test_toy_encrypt_round_trip_sizes(self):
        key = bytes(range(32))
        for size in (0, 1, 31, 32, 33, 1000):
            plaintext = bytes((i * 7) % 256 for i in range(size))
            ciphertext, tag = toy_encrypt(key, b"header", plaintext)
            self.assertEqual(len(ciphertext), size)
            self.assertEqual(len(tag), 32)
            self.assertEqual(toy_decrypt(key, b"header", ciphertext, tag), plaintext)

    def test_toy_decrypt_rejects_tamper_and_wrong_key(self):
        key = bytes(range(32))
        ciphertext, tag = toy_encrypt(key, b"header", b"attack at dawn")
        with self.assertRaises(AuthenticationError):
            toy_decrypt(key, b"header", flip(ciphertext), tag)
        with self.assertRaises(AuthenticationError):
            toy_decrypt(key, b"header", ciphertext, flip(tag))
        with self.assertRaises(AuthenticationError):
            toy_decrypt(key, b"HEADER", ciphertext, tag)
        with self.assertRaises(AuthenticationError):
            toy_decrypt(OTHER_SECRET, b"header", ciphertext, tag)


class ScheduleTest(unittest.TestCase):
    def test_positions_step_like_odometer(self):
        expected = {
            0: (0, 0, 0),
            1: (1, 0, 0),
            25: (25, 0, 0),
            26: (0, 1, 0),
            27: (1, 1, 0),
            51: (25, 1, 0),
            52: (0, 2, 0),
            675: (25, 25, 0),
            676: (0, 0, 1),
            677: (1, 0, 1),
            17575: (25, 25, 25),
            17576: (0, 0, 0),  # 26**3 cycle repeats; positions are public
        }
        for index, positions in expected.items():
            with self.subTest(index=index):
                self.assertEqual(RotorSchedule.positions(index), positions)
                self.assertEqual(RotorSchedule().positions(index), positions)

    def test_labels_differ_per_positions_and_are_deterministic(self):
        self.assertEqual(RotorSchedule.label(0), RotorSchedule.label(0))
        self.assertNotEqual(RotorSchedule.label(0), RotorSchedule.label(1))
        self.assertNotEqual(RotorSchedule.label(0), RotorSchedule.label(26))
        self.assertEqual(
            RotorSchedule.label(27),
            RotorSchedule.label_for_positions((1, 1, 0)),
        )

    def test_schedule_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            RotorSchedule.positions(-1)
        with self.assertRaises(TypeError):
            RotorSchedule.positions(True)
        with self.assertRaises(ValueError):
            RotorSchedule.label_for_positions((0, 0, 26))
        with self.assertRaises(ValueError):
            RotorSchedule.label_for_positions((0, 0))


class RatchetTest(unittest.TestCase):
    def test_derive_step_distinct_and_deterministic(self):
        mk1, next1 = derive_step(SECRET, b"ctx")
        mk2, next2 = derive_step(SECRET, b"ctx")
        self.assertEqual((mk1, next1), (mk2, next2))
        self.assertNotEqual(mk1, next1)
        self.assertNotEqual(mk1, SECRET)
        # Context is domain separation: different rotor label, different keys.
        mk3, _ = derive_step(SECRET, b"other")
        self.assertNotEqual(mk1, mk3)
        # One-way in the model: next step's keys differ from this step's.
        mk_next, _ = derive_step(next1, b"ctx")
        self.assertNotEqual(mk_next, mk1)

    def test_derive_step_requires_32_byte_chain_key(self):
        with self.assertRaises(ValueError):
            derive_step(b"short")

    def test_sender_chain_steps(self):
        chain = SenderChain(SECRET, epoch=3)
        self.assertEqual((chain.epoch, chain.index), (3, 0))
        index, positions, mk0 = chain.step()
        self.assertEqual((index, positions), (0, (0, 0, 0)))
        index, positions, mk1 = chain.encrypt_step()
        self.assertEqual((index, positions), (1, (1, 0, 0)))
        self.assertNotEqual(mk0, mk1)
        self.assertEqual(chain.index, 2)

    def test_receiver_chain_peek_does_not_mutate_until_commit(self):
        receiver = ReceiverChain(SECRET)
        mk, skipped, next_ck = receiver.peek(2)
        self.assertEqual(receiver.next_index, 0)
        self.assertEqual(receiver.skipped_count, 0)
        self.assertEqual(sorted(skipped), [0, 1])
        receiver.commit(2, skipped, next_ck)
        self.assertEqual(receiver.next_index, 3)
        self.assertEqual(receiver.skipped_count, 2)
        self.assertIsNotNone(receiver.skipped_message_key(0))
        with self.assertRaises(ReplayError):
            receiver.peek(2)
        with self.assertRaises(SkipLimitError):
            receiver.peek(3 + MAX_SKIP + 1)


class SessionRoundTripTest(unittest.TestCase):
    def test_round_trip_both_directions(self):
        alice, bob = pair()
        self.assertEqual(bob.decrypt(alice.encrypt(b"hello bob")), b"hello bob")
        self.assertEqual(alice.decrypt(bob.encrypt(b"hello alice")), b"hello alice")

    def test_empty_binary_and_large_plaintext(self):
        alice, bob = pair()
        for plaintext in (b"", b"\x00\xff\xfe binary \x00", b"x" * 100_000):
            with self.subTest(size=len(plaintext)):
                self.assertEqual(bob.decrypt(alice.encrypt(plaintext)), plaintext)

    def test_same_plaintext_different_ciphertext_and_tag(self):
        alice, bob = pair()
        first = alice.encrypt(b"same plaintext")
        second = alice.encrypt(b"same plaintext")
        self.assertNotEqual(first.ciphertext, second.ciphertext)
        self.assertNotEqual(first.tag, second.tag)
        self.assertEqual((first.header.index, second.header.index), (0, 1))
        self.assertEqual(bob.decrypt(first), b"same plaintext")
        self.assertEqual(bob.decrypt(second), b"same plaintext")

    def test_header_positions_step_with_index(self):
        alice, _bob = pair()
        envelopes = [alice.encrypt(b"m") for _ in range(28)]
        self.assertEqual(envelopes[0].header.positions, (0, 0, 0))
        self.assertEqual(envelopes[25].header.positions, (25, 0, 0))
        self.assertEqual(envelopes[26].header.positions, (0, 1, 0))
        self.assertEqual(envelopes[27].header.positions, (1, 1, 0))
        self.assertTrue(all(e.header.epoch == 0 for e in envelopes))

    def test_deterministic_for_same_secret(self):
        alice1, _ = pair()
        alice2, _ = pair()
        self.assertEqual(
            alice1.encrypt(b"deterministic").to_bytes(),
            alice2.encrypt(b"deterministic").to_bytes(),
        )

    def test_different_secret_different_ciphertext_and_fails(self):
        alice, _bob = pair()
        _mallory_alice, mallory_bob = pair(OTHER_SECRET)
        envelope = alice.encrypt(b"secret plans")
        with self.assertRaises(AuthenticationError):
            mallory_bob.decrypt(envelope)

    def test_reflected_message_does_not_decrypt(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"for bob only")
        with self.assertRaises(AuthenticationError):
            alice.decrypt(envelope)  # directional chains differ
        # Failed attempt consumed nothing on either side.
        self.assertEqual(bob.decrypt(envelope), b"for bob only")
        self.assertEqual(alice.decrypt(bob.encrypt(b"reply")), b"reply")

    def test_pair_rejects_empty_secret(self):
        with self.assertRaises(ValueError):
            RotorSession.pair(b"")


class EnvelopeSerialisationTest(unittest.TestCase):
    def test_round_trip(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"serialise me")
        raw = envelope.to_bytes()
        self.assertEqual(len(raw), HEADER_BYTES + 32 + len(b"serialise me"))
        parsed = Envelope.from_bytes(raw)
        self.assertEqual(parsed, envelope)
        self.assertEqual(bob.decrypt(parsed), b"serialise me")

    def test_empty_plaintext_envelope_is_header_plus_tag(self):
        alice, bob = pair()
        raw = alice.encrypt(b"").to_bytes()
        self.assertEqual(len(raw), HEADER_BYTES + 32)
        self.assertEqual(bob.decrypt(Envelope.from_bytes(raw)), b"")

    def test_header_round_trip(self):
        header = Header(epoch=7, index=676, positions=(0, 0, 1))
        self.assertEqual(len(header.to_bytes()), HEADER_BYTES)
        self.assertEqual(Header.from_bytes(header.to_bytes()), header)

    def test_malformed_input_rejected(self):
        alice, _bob = pair()
        raw = alice.encrypt(b"data").to_bytes()
        for bad in (b"", raw[: HEADER_BYTES - 1], raw[: HEADER_BYTES + 31]):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):
                    Envelope.from_bytes(bad)
        with self.assertRaises(ValueError):
            Header.from_bytes(b"\x00" * (HEADER_BYTES - 1))
        # Position byte >= 26 is invalid even at the right length.
        bad_positions = bytearray(raw)
        bad_positions[HEADER_BYTES - 1] = 26
        with self.assertRaises(ValueError):
            Envelope.from_bytes(bytes(bad_positions))

    def test_header_and_envelope_validation(self):
        with self.assertRaises(ValueError):
            Header(epoch=-1, index=0, positions=(0, 0, 0))
        with self.assertRaises(ValueError):
            Header(epoch=0, index=0, positions=(0, 0, 26))
        with self.assertRaises(ValueError):
            Envelope(
                header=Header(0, 0, (0, 0, 0)), ciphertext=b"x", tag=b"short"
            )


class OutOfOrderReplaySkipTest(unittest.TestCase):
    def test_out_of_order_within_window(self):
        alice, bob = pair()
        envelopes = [alice.encrypt(b"msg-%d" % i) for i in range(5)]
        for i in (2, 0, 4, 1, 3):
            self.assertEqual(bob.decrypt(envelopes[i]), b"msg-%d" % i)
        self.assertEqual(bob.skipped_count, 0)
        self.assertEqual(bob.receive_next_index, 5)

    def test_replay_rejected_in_order(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"once only")
        self.assertEqual(bob.decrypt(envelope), b"once only")
        with self.assertRaises(ReplayError):
            bob.decrypt(envelope)

    def test_replay_rejected_after_skipped_key_consumed(self):
        alice, bob = pair()
        first, second = alice.encrypt(b"first"), alice.encrypt(b"second")
        self.assertEqual(bob.decrypt(second), b"second")  # skips index 0
        self.assertEqual(bob.decrypt(first), b"first")  # consumes skipped key
        with self.assertRaises(ReplayError):
            bob.decrypt(first)
        with self.assertRaises(ReplayError):
            bob.decrypt(second)

    def test_skip_exactly_max_skip_works(self):
        alice, bob = pair()
        envelopes = [alice.encrypt(b"m%d" % i) for i in range(MAX_SKIP + 1)]
        self.assertEqual(
            bob.decrypt(envelopes[MAX_SKIP]), b"m%d" % MAX_SKIP
        )
        self.assertEqual(bob.skipped_count, MAX_SKIP)
        self.assertEqual(bob.decrypt(envelopes[0]), b"m0")

    def test_skip_limit_fails_closed_without_advancing(self):
        alice, bob = pair()
        envelopes = [alice.encrypt(b"m%d" % i) for i in range(MAX_SKIP + 2)]
        with self.assertRaises(SkipLimitError):
            bob.decrypt(envelopes[MAX_SKIP + 1])
        # Nothing advanced or stored: the genuine next message works,
        # and the far envelope works once the gap is within window.
        self.assertEqual(bob.receive_next_index, 0)
        self.assertEqual(bob.skipped_count, 0)
        self.assertEqual(bob.decrypt(envelopes[0]), b"m0")
        self.assertEqual(
            bob.decrypt(envelopes[MAX_SKIP + 1]), b"m%d" % (MAX_SKIP + 1)
        )

    def test_huge_forged_index_fails_closed_fast(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"hi")
        forged = tamper(
            envelope,
            header=Header(
                epoch=0, index=10**12, positions=RotorSchedule.positions(10**12)
            ),
        )
        with self.assertRaises(SkipLimitError):
            bob.decrypt(forged)
        self.assertEqual(bob.decrypt(envelope), b"hi")


class TamperTest(unittest.TestCase):
    def test_tampered_ciphertext_rejected_genuine_still_works(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"genuine")
        with self.assertRaises(AuthenticationError):
            bob.decrypt(tamper(envelope, ciphertext=flip(envelope.ciphertext)))
        self.assertEqual(bob.decrypt(envelope), b"genuine")

    def test_tampered_tag_rejected_genuine_still_works(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"genuine")
        with self.assertRaises(AuthenticationError):
            bob.decrypt(tamper(envelope, tag=flip(envelope.tag)))
        self.assertEqual(bob.decrypt(envelope), b"genuine")

    def test_tampered_positions_rejected_genuine_still_works(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"genuine")
        bad_header = Header(epoch=0, index=0, positions=(1, 0, 0))
        with self.assertRaises(AuthenticationError):
            bob.decrypt(tamper(envelope, header=bad_header))
        self.assertEqual(bob.decrypt(envelope), b"genuine")

    def test_tampered_index_rejected_and_state_not_advanced(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"genuine")
        # Index+positions moved together: derivation happens, tag fails,
        # and the candidate skipped keys must not be committed.
        bad_header = Header(epoch=0, index=1, positions=(1, 0, 0))
        with self.assertRaises(AuthenticationError):
            bob.decrypt(tamper(envelope, header=bad_header))
        self.assertEqual(bob.receive_next_index, 0)
        self.assertEqual(bob.skipped_count, 0)
        self.assertEqual(bob.decrypt(envelope), b"genuine")

    def test_tampered_future_envelope_burns_nothing(self):
        alice, bob = pair()
        envelopes = [alice.encrypt(b"m%d" % i) for i in range(6)]
        forged = tamper(envelopes[5], ciphertext=flip(envelopes[5].ciphertext))
        with self.assertRaises(AuthenticationError):
            bob.decrypt(forged)
        self.assertEqual(bob.receive_next_index, 0)
        self.assertEqual(bob.skipped_count, 0)
        for i, envelope in enumerate(envelopes):
            self.assertEqual(bob.decrypt(envelope), b"m%d" % i)

    def test_tampered_skipped_envelope_keeps_its_key(self):
        alice, bob = pair()
        first, second = alice.encrypt(b"first"), alice.encrypt(b"second")
        self.assertEqual(bob.decrypt(second), b"second")
        with self.assertRaises(AuthenticationError):
            bob.decrypt(tamper(first, tag=flip(first.tag)))
        self.assertEqual(bob.skipped_count, 1)  # key not burned
        self.assertEqual(bob.decrypt(first), b"first")

    def test_tampered_epoch_rejected_genuine_still_works(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"genuine")
        future = tamper(
            envelope, header=Header(epoch=1, index=0, positions=(0, 0, 0))
        )
        with self.assertRaises(AuthenticationError):  # EpochError subclass
            bob.decrypt(future)
        self.assertEqual(bob.decrypt(envelope), b"genuine")


class RekeyTest(unittest.TestCase):
    def test_rekey_increments_epoch_and_resets_index(self):
        alice, bob = pair()
        bob.decrypt(alice.encrypt(b"before"))
        bob.decrypt(alice.encrypt(b"before 2"))
        self.assertEqual(alice.rekey(FRESH), 1)
        self.assertEqual(bob.rekey(FRESH), 1)
        self.assertEqual((alice.epoch, alice.send_index), (1, 0))
        envelope = alice.encrypt(b"after")
        self.assertEqual((envelope.header.epoch, envelope.header.index), (1, 0))
        self.assertEqual(envelope.header.positions, (0, 0, 0))
        self.assertEqual(bob.decrypt(envelope), b"after")
        self.assertEqual(alice.decrypt(bob.encrypt(b"reply after")), b"reply after")

    def test_rekey_changes_keys_for_same_plaintext_and_index(self):
        alice, bob = pair()
        before = alice.encrypt(b"same")
        alice.rekey(FRESH)
        bob.rekey(FRESH)
        after = alice.encrypt(b"same")
        self.assertEqual(before.header.index, after.header.index)
        self.assertNotEqual(before.ciphertext, after.ciphertext)
        self.assertNotEqual(before.tag, after.tag)

    def test_one_sided_rekey_fails_closed(self):
        alice, bob = pair()
        alice.rekey(FRESH)  # bob did not
        with self.assertRaises(AuthenticationError):
            bob.decrypt(alice.encrypt(b"new epoch, old bob"))

    def test_mismatched_fresh_secret_fails(self):
        alice, bob = pair()
        alice.rekey(FRESH)
        bob.rekey(b"a different fresh secret entirely")
        with self.assertRaises(AuthenticationError):
            bob.decrypt(alice.encrypt(b"mismatched rekey"))

    def test_old_epoch_skipped_envelope_decrypts_after_rekey(self):
        alice, bob = pair()
        first, second = alice.encrypt(b"skipped"), alice.encrypt(b"delivered")
        self.assertEqual(bob.decrypt(second), b"delivered")  # index 0 skipped
        alice.rekey(FRESH)
        bob.rekey(FRESH)
        self.assertEqual(bob.decrypt(first), b"skipped")  # retained key
        with self.assertRaises(EpochError):
            bob.decrypt(first)  # consumed; no longer retained

    def test_old_epoch_non_skipped_envelope_fails_closed(self):
        alice, bob = pair()
        envelope = alice.encrypt(b"never delivered before rekey")
        alice.rekey(FRESH)
        bob.rekey(FRESH)
        # Its key was never derived as a skipped key and the old chain
        # key was discarded: fail closed.
        with self.assertRaises(EpochError):
            bob.decrypt(envelope)

    def test_retention_is_bounded_to_previous_epoch(self):
        alice, bob = pair()
        first, second = alice.encrypt(b"epoch0 skipped"), alice.encrypt(b"e0")
        bob.decrypt(second)
        alice.rekey(FRESH)
        bob.rekey(FRESH)
        # Skip one in epoch 1 too, then rekey again: epoch-0 retained
        # key is dropped, epoch-1 retained key survives.
        e1_first, e1_second = alice.encrypt(b"epoch1 skipped"), alice.encrypt(b"e1")
        bob.decrypt(e1_second)
        alice.rekey(FRESH + b"2")
        bob.rekey(FRESH + b"2")
        with self.assertRaises(EpochError):
            bob.decrypt(first)
        self.assertEqual(bob.decrypt(e1_first), b"epoch1 skipped")

    def test_tampered_retained_envelope_keeps_its_key(self):
        alice, bob = pair()
        first, second = alice.encrypt(b"skipped"), alice.encrypt(b"delivered")
        bob.decrypt(second)
        alice.rekey(FRESH)
        bob.rekey(FRESH)
        with self.assertRaises(AuthenticationError):
            bob.decrypt(tamper(first, ciphertext=flip(first.ciphertext)))
        self.assertEqual(bob.decrypt(first), b"skipped")

    def test_future_epoch_envelope_fails_closed(self):
        alice, bob = pair()
        alice.rekey(FRESH)
        alice.rekey(FRESH)
        with self.assertRaises(EpochError):
            bob.decrypt(alice.encrypt(b"two epochs ahead"))

    def test_rekey_rejects_empty_secret(self):
        alice, _bob = pair()
        with self.assertRaises(ValueError):
            alice.rekey(b"")


class AnalysisTest(unittest.TestCase):
    def test_static_exposes_everything(self):
        row = simulate_compromise("static", total=1000, compromise_at=500)
        self.assertEqual(row["exposed_past"], 500)
        self.assertEqual(row["exposed_future"], 500)
        self.assertEqual(row["exposed_total"], 1000)
        self.assertEqual(row["exposed_fraction"], 1.0)
        self.assertIsNone(row["recovery_at"])

    def test_session_exposes_its_block_only(self):
        row = simulate_compromise(
            "session", total=1000, compromise_at=500, rekey_interval=100
        )
        # Block [500, 600): compromise at block start exposes no past
        # within the block; mid-block exposes the block's past too.
        self.assertEqual(
            (row["exposed_past"], row["exposed_future"], row["recovery_at"]),
            (0, 100, 600),
        )
        row = simulate_compromise(
            "session", total=1000, compromise_at=550, rekey_interval=100
        )
        self.assertEqual(
            (row["exposed_past"], row["exposed_future"], row["exposed_total"]),
            (50, 50, 100),
        )
        self.assertEqual(row["recovery_at"], 600)

    def test_rotor_zero_past_bounded_future(self):
        row = simulate_compromise(
            "rotor", total=1000, compromise_at=550, rekey_interval=100
        )
        self.assertEqual(row["exposed_past"], 0)
        self.assertEqual(row["exposed_future"], 50)  # until rekey at 600
        self.assertEqual(row["exposed_total"], 50)
        self.assertEqual(row["exposed_fraction"], 0.05)
        self.assertEqual(row["recovery_at"], 600)

    def test_rotor_compromise_at_rekey_boundary(self):
        row = simulate_compromise(
            "rotor", total=1000, compromise_at=500, rekey_interval=100
        )
        self.assertEqual((row["exposed_past"], row["exposed_future"]), (0, 100))
        self.assertEqual(row["recovery_at"], 600)

    def test_rotor_never_rekey_future_runs_to_end(self):
        for never in (None, 0):
            with self.subTest(rekey_interval=never):
                row = simulate_compromise(
                    "rotor", total=1000, compromise_at=500, rekey_interval=never
                )
                self.assertEqual(row["exposed_past"], 0)
                self.assertEqual(row["exposed_future"], 500)
                self.assertIsNone(row["recovery_at"])

    def test_compromise_at_last_message_no_recovery(self):
        row = simulate_compromise(
            "rotor", total=1000, compromise_at=999, rekey_interval=100
        )
        self.assertEqual((row["exposed_past"], row["exposed_future"]), (0, 1))
        self.assertIsNone(row["recovery_at"])

    def test_result_is_json_friendly_with_required_keys(self):
        row = simulate_compromise("rotor")
        for key in (
            "model",
            "total",
            "compromise_at",
            "exposed_past",
            "exposed_future",
            "exposed_total",
            "exposed_fraction",
            "recovery_at",
        ):
            self.assertIn(key, row)
        json.dumps(row)  # must not raise
        json.dumps(compare_models())

    def test_unknown_model_and_bad_parameters(self):
        with self.assertRaises(ValueError):
            simulate_compromise("double-ratchet")
        with self.assertRaises(ValueError):
            overhead_bytes("double-ratchet")
        with self.assertRaises(ValueError):
            simulate_compromise("rotor", total=0)
        with self.assertRaises(ValueError):
            simulate_compromise("rotor", total=10, compromise_at=10)
        with self.assertRaises(ValueError):
            simulate_compromise("rotor", compromise_at=-1)
        with self.assertRaises(ValueError):
            simulate_compromise("rotor", rekey_interval=-5)

    def test_overhead_bytes_rotor_largest_and_matches_wire(self):
        self.assertEqual(overhead_bytes("static"), 32)
        self.assertEqual(overhead_bytes("session"), 36)
        self.assertEqual(overhead_bytes("rotor"), HEADER_BYTES + 32)
        self.assertGreater(overhead_bytes("rotor"), overhead_bytes("session"))
        self.assertGreater(overhead_bytes("session"), overhead_bytes("static"))
        alice, _bob = pair()
        raw = alice.encrypt(b"12345").to_bytes()
        self.assertEqual(len(raw) - 5, overhead_bytes("rotor"))


if __name__ == "__main__":
    unittest.main()
