"""Check the maintained synthetic recovery path and its durable boundaries."""

from pathlib import Path
import tempfile
import threading
import unittest

from offline_session.nom_recovery import observation, synthetic_claim, synthetic_transaction_hash
from reference_client.recovery import NomRecovery, Quarantined, RecoveryError
from test_nom_recovery import FIXTURE, PAIR, TERMS, FixtureVerifier


class NomRecoveryV1Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.base.chmod(0o700)
        self.path = self.base / "alice.log"
        self.bob_path = self.base / "bob.log"
        self.short = synthetic_claim(TERMS, "short", FIXTURE["short_signature_hex"])
        self.long = synthetic_claim(TERMS, "long", FIXTURE["long_signature_hex"])

    def open(self, *, role="alice", path=None, verifier=None, observer=None, terms=TERMS, hook=None):
        store = NomRecovery.open(path or (self.path if role == "alice" else self.bob_path), terms, PAIR,
                                 role=role, verifier=verifier or FixtureVerifier(terms),
                                 observation_verifier=observer or (lambda _: True), hook=hook)
        self.addCleanup(store.close)
        return store

    def fund(self, store):
        for leg in ("long", "short"):
            store.record_observation(observation(TERMS, leg, "funded"))

    def proof(self, leg="short", kind="unlock-confirmed", *, send="900", receive="1100"):
        wire = self.short if leg == "short" else self.long
        kwargs = {"transaction_hash_hex": synthetic_transaction_hash(wire)}
        if kind in ("send-confirmed", "unlock-confirmed", "receive-rejected"):
            kwargs.update(send_timestamp=send, send_momentum_hash_hex="aa" * 32)
        if kind in ("unlock-confirmed", "receive-rejected"):
            kwargs.update(receive_timestamp=receive, receive_momentum_hash_hex="bb" * 32)
        return observation(TERMS, leg, kind, **kwargs)

    def test_two_party_lost_ack_reopen_and_original_only_recovery(self):
        alice = self.open()
        self.fund(alice)
        original_hash = alice.retain_original("short", self.short)
        self.assertEqual(alice.prepare_attempt("short"), self.short)
        alice.close()  # The reference transport acknowledgement was lost.
        alice = self.open()
        self.assertEqual(alice.status()["phases"]["short"], "OUTCOME_UNKNOWN")
        alice.record_observation(self.proof(kind="unseen"))
        self.assertEqual(alice.prepare_attempt("short"), self.short)
        self.assertEqual(synthetic_transaction_hash(self.short), original_hash)
        alice.record_observation(self.proof())
        self.assertEqual(alice.status()["phases"]["short"], "UNLOCK_CONFIRMED")
        verifier = FixtureVerifier()
        bob = self.open(role="bob", verifier=verifier)
        self.fund(bob)
        self.assertEqual(bob.recover_long(self.short, self.proof()), self.long)
        self.assertEqual(bob.prepare_attempt("long"), self.long)
        bob.close()
        bob = self.open(role="bob", verifier=verifier)
        self.assertEqual(bob.prepare_attempt("long"), self.long)
        self.assertEqual(bob.recover_long(self.short, self.proof()), self.long)
        self.assertEqual(verifier.recovery_calls, 1)
        self.assertTrue(bob.status()["disclosure_possible"])

    def test_send_confirmation_prepares_but_does_not_release_long_recovery(self):
        verifier = FixtureVerifier()
        bob = self.open(role="bob", verifier=verifier)
        self.fund(bob)
        sent = self.proof(kind="send-confirmed", send="999")
        self.assertIsNone(bob.prepare_long_recovery(self.short, sent))
        before = self.bob_path.read_bytes()
        with self.assertRaises(RecoveryError):
            bob.recover_long(self.short, sent)
        self.assertEqual(self.bob_path.read_bytes(), before)
        with self.assertRaises(RecoveryError):
            bob.prepare_attempt("long")
        status = bob.status()
        self.assertNotIn("long", status["originals"])
        self.assertNotIn("prepared_long_hex", status)
        self.assertEqual(status["recovered_long_hex"], "")
        self.assertTrue(status["long_recovery_prepared"])
        self.assertEqual(status["recovery_count"], 1)
        self.assertEqual(status["phases"]["short"], "SEND_CONFIRMED")
        self.assertEqual(bytes.fromhex(status["remote_short_hex"]), self.short)
        bob.close()
        bob = self.open(role="bob", verifier=verifier)
        self.assertTrue(bob.status()["long_recovery_prepared"])
        self.assertEqual(bob.recover_long(self.short, self.proof(send="999", receive="1500")), self.long)
        self.assertEqual(bob.prepare_attempt("long"), self.long)
        self.assertEqual(bob.status()["phases"]["long"], "OUTCOME_UNKNOWN")
        self.assertEqual(verifier.recovery_calls, 1)

    def test_rejected_receive_retains_a_valid_witness_without_admitting_disclosure(self):
        verifier = FixtureVerifier()
        bob = self.open(role="bob", verifier=verifier)
        self.fund(bob)
        bob.prepare_long_recovery(self.short, self.proof(kind="receive-rejected", send="1000"))
        self.assertTrue(bob.status()["long_recovery_prepared"])
        self.assertEqual(bob.status()["phases"]["short"], "RECEIVE_REJECTED")
        with self.assertRaises(RecoveryError):
            bob.prepare_attempt("long")
        with self.assertRaises(RecoveryError):
            bob.recover_long(self.short, self.proof(send="999"))
        bob.record_observation(self.proof(kind="reorged"))
        self.assertTrue(bob.status()["long_recovery_prepared"])
        self.assertTrue(bob.status()["disclosure_possible"])
        self.fund(bob)
        self.assertEqual(bob.recover_long(self.short, self.proof(send="999")), self.long)
        self.assertEqual(verifier.recovery_calls, 1)

    def test_unverified_early_proof_cannot_select_the_short_original(self):
        verifier = FixtureVerifier()
        bob = self.open(role="bob", verifier=verifier,
                        observer=lambda proof: proof["kind"] == "funded")
        self.fund(bob)
        before = self.bob_path.read_bytes()
        with self.assertRaises(RecoveryError):
            bob.prepare_long_recovery(self.short, self.proof(kind="send-confirmed"))
        self.assertEqual(self.bob_path.read_bytes(), before)
        self.assertEqual(bob.status()["remote_short_hex"], "")
        self.assertEqual(verifier.recovery_calls, 0)

    def test_late_short_execution_retains_preparation_without_returning_the_long_original(self):
        verifier = FixtureVerifier()
        bob = self.open(role="bob", verifier=verifier)
        self.fund(bob)
        bob.prepare_long_recovery(self.short, self.proof(kind="send-confirmed"))
        late = self.proof(receive="2000")
        with self.assertRaises(RecoveryError):
            bob.recover_long(self.short, late)
        # A conflicting receipt cannot clear the late observation without a reorg.
        with self.assertRaises(RecoveryError):
            bob.recover_long(self.short, self.proof(receive="1999"))
        with self.assertRaises(RecoveryError):
            bob.prepare_attempt("long")
        self.assertEqual(bob.status()["phases"]["short"], "UNLOCK_CONFIRMED")
        self.assertTrue(bob.status()["long_recovery_prepared"])
        self.assertNotIn("long", bob.status()["originals"])
        self.assertEqual(verifier.recovery_calls, 1)

    def test_interrupted_early_recovery_is_held_on_reopen(self):
        def cut(kind):
            if kind == "early-recovery-admitted":
                raise RuntimeError("synthetic interruption after admission")
        verifier = FixtureVerifier()
        bob = self.open(role="bob", verifier=verifier, hook=cut)
        self.fund(bob)
        with self.assertRaises(Quarantined):
            bob.prepare_long_recovery(self.short, self.proof(kind="send-confirmed"))
        bob.close()
        bob = self.open(role="bob", verifier=verifier)
        self.assertTrue(bob.status()["early_recovery_pending"])
        with self.assertRaises(Quarantined):
            bob.recover_long(self.short, self.proof())
        with self.assertRaises(RecoveryError):
            bob.prepare_attempt("long")
        self.assertEqual(verifier.recovery_calls, 0)

    def test_short_reorg_revokes_long_disclosure_even_after_refunding_observation(self):
        bob = self.open(role="bob")
        self.fund(bob)
        self.assertEqual(bob.recover_long(self.short, self.proof()), self.long)
        bob.record_observation(self.proof(kind="reorged"))
        bob.record_observation(observation(TERMS, "short", "funded"))
        with self.assertRaises(RecoveryError):
            bob.prepare_attempt("long")
        self.assertTrue(bob.status()["disclosure_possible"])
        bob.record_observation(self.proof())
        self.assertEqual(bob.prepare_attempt("long"), self.long)

    def test_concurrent_owner_wrong_thread_and_replaced_inode_are_refused(self):
        store = self.open()
        with self.assertRaises(RecoveryError):
            self.open()
        results = []

        def other_thread():
            for operation in (store.status, store.close):
                try:
                    operation()
                except Quarantined:
                    results.append("refused")

        thread = threading.Thread(target=other_thread)
        thread.start()
        thread.join()
        self.assertEqual(results, ["refused", "refused"])
        self.assertTrue(store.status()["initialized"])
        with self.assertRaises(RecoveryError):
            self.open()
        self.path.rename(self.base / "old.log")
        self.path.write_bytes(b"synthetic")
        self.path.chmod(0o600)
        with self.assertRaises(RecoveryError):
            store.status()
