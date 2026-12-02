"""Offline fixed-recipient recovery for the maintained reference client.

The journal and verifier accept public synthetic envelopes. Original signed
account blocks, live observation, signing and deployment are outside this path.
"""

import copy
import os
import threading

from offline_session.nom_recovery import (
    MAX_RECOVERIES,
    Quarantined,
    RecoveryError,
    canonical,
    decode,
    fields,
    observation,
    synthetic_claim,
    synthetic_transaction_hash,
)
from offline_session.nom_recovery_snapshot import SnapshotNomRecovery
from offline_session.pr138 import decimal, fixed_hex


EARLY_WITNESS = ("send-confirmed", "receive-rejected")
EARLY_PHASES = ("SEND_CONFIRMED", "RECEIVE_REJECTED")
CONFIRMATION_FIELDS = ("send_timestamp", "send_momentum_hash_hex")


class NomRecovery(SnapshotNomRecovery):
    """Keep early completion work private until successful short execution."""

    @classmethod
    def open(cls, path, terms, pair, *, role, verifier, observation_verifier, hook=None):
        owner = super().open(path, terms, pair, role=role, verifier=verifier,
                             observation_verifier=observation_verifier, hook=hook)
        try:
            prepared = owner._state.get("prepared_long_hex")
            if prepared and verifier.verify_claim("long", prepared) is not True:
                raise RecoveryError("prepared long completion verification failed")
            owner._check()
        except BaseException:
            owner.close()
            raise
        return owner

    def _validate_observation(self, proof, state):
        if type(proof) is dict and proof.get("kind") == "receive-rejected":
            return self._validate_rejected_receive(proof, state)
        leg, kind = super()._validate_observation(proof, state)
        if kind == "unlock-confirmed" and state["phases"].get(leg) == "RECEIVE_REJECTED":
            raise RecoveryError("conflicting contract outcomes require explicit reorg reconciliation")
        return leg, kind

    def _validate_rejected_receive(self, proof, state):
        facts = ("transaction_hash_hex", *CONFIRMATION_FIELDS,
                 "receive_timestamp", "receive_momentum_hash_hex")
        fields(proof, observation(self.terms, "short", "receive-rejected"))
        expected = observation(self.terms, "short", "receive-rejected",
                               **{name: proof[name] for name in facts})
        original = state["remote_short_hex"]
        if (proof != expected or self.role != "bob" or not original
                or proof["transaction_hash_hex"] != synthetic_transaction_hash(bytes.fromhex(original))):
            raise RecoveryError("rejected receive must bind the retained short original")
        sent = decimal(proof["send_timestamp"], 63, positive=True)
        received = decimal(proof["receive_timestamp"], 63, positive=True)
        fixed_hex(proof["send_momentum_hash_hex"], 32)
        fixed_hex(proof["receive_momentum_hash_hex"], 32)
        if received < sent:
            raise RecoveryError("receive precedes send confirmation")
        prior = state["confirmations"].get("short")
        if prior and any(prior[name] != proof[name] for name in CONFIRMATION_FIELDS):
            raise RecoveryError("original send confirmation requires explicit reorg reconciliation")
        if state["phases"].get("short") == "UNLOCK_CONFIRMED":
            raise RecoveryError("conflicting contract outcomes require explicit reorg reconciliation")
        return "short", "receive-rejected"

    def _apply(self, event):
        kind = event.get("kind") if type(event) is dict else None
        proof = event.get("proof") if kind == "observation" else None
        rejected = type(proof) is dict and proof.get("kind") == "receive-rejected"
        if rejected or kind in ("early-recovery-admitted", "early-recovered"):
            return self._apply_early(event, kind)
        if kind == "recovery-admitted" and (
                self._state.get("early_recovery_pending") or self._state.get("prepared_long_hex")):
            raise RecoveryError("early recovery already has a retained admission")

        state = super()._apply(event)
        if (type(proof) is dict and proof["leg"] == "short"
                and proof["kind"] in ("unseen", "send-confirmed")
                and self._state["phases"].get("short") == "RECEIVE_REJECTED"):
            state["phases"]["short"] = "RECEIVE_REJECTED"
        if kind == "recovered":
            prepared = state.get("prepared_long_hex")
            if state.get("early_recovery_pending"):
                raise Quarantined("previous early recovery remains unknown")
            if prepared:
                self._require_short_execution()
                if prepared != event["signature_hex"] or not state["funded"].get("long"):
                    raise RecoveryError("prepared long recovery differs or funding is missing")
                state.pop("prepared_long_hex")
        return state

    def _apply_early(self, event, kind):
        state = copy.deepcopy(self._state)
        if not state["initialized"] or self.role != "bob":
            raise Quarantined("early recovery requires the initialized Bob journal")
        if kind == "observation":
            fields(event, ("kind", "proof"))
            proof = event["proof"]
            self._validate_rejected_receive(proof, state)
            state["phases"]["short"] = "RECEIVE_REJECTED"
            state["confirmations"]["short"] = {name: proof[name] for name in CONFIRMATION_FIELDS}
            state["observations"].append(copy.deepcopy(proof))
            return state

        if state["phases"].get("short") not in EARLY_PHASES or not state["funded"].get("long"):
            raise RecoveryError("early recovery requires a short witness and retained long funding")
        if kind == "early-recovery-admitted":
            fields(event, ("kind",))
            if (not state["remote_short_hex"] or state.get("early_recovery_pending")
                    or state.get("prepared_long_hex") or state["recovered_long_hex"]
                    or state["recovery_count"] >= MAX_RECOVERIES):
                raise RecoveryError("early long recovery is not admitted")
            state["recovery_count"] += 1
            state["early_recovery_pending"] = True
        else:
            fields(event, ("kind", "signature_hex"))
            fixed_hex(event["signature_hex"], 64)
            if not state.get("early_recovery_pending"):
                raise RecoveryError("early recovery result has no current admission")
            state.pop("early_recovery_pending")
            state["prepared_long_hex"] = event["signature_hex"]
        return state

    def _observe_short(self, original, proof):
        signature = self._verify_claim("short", original)
        retained = self._state["remote_short_hex"]
        if retained and retained != original.hex():
            raise RecoveryError("remote original replacement is forbidden")
        selected = dict(self._state, remote_short_hex=original.hex())
        self._validate_observation(proof, selected)
        wire = canonical(proof)
        examined = decode(wire)
        if self._observer(examined) is not True or canonical(examined) != wire:
            raise RecoveryError("independent reference observation refused")
        self._check()
        retained = self._state["remote_short_hex"]
        if retained and retained != original.hex():
            raise RecoveryError("remote original replacement is forbidden")
        if not retained:
            self._append({"kind": "remote-short", "leg": "short", "wire_hex": original.hex()})
        prior = next((item for item in reversed(self._state["observations"])
                      if item["leg"] == "short"), None)
        if prior != proof:
            self._append({"kind": "observation", "proof": proof})
        return signature

    def _short_proof(self, proof, kinds):
        self._check()
        if (self.role != "bob" or type(proof) is not dict or proof.get("leg") != "short"
                or proof.get("kind") not in kinds):
            raise RecoveryError("short witness observation required")
        return decode(canonical(proof))

    def _require_short_execution(self):
        if self._state["phases"].get("short") != "UNLOCK_CONFIRMED":
            raise RecoveryError("long disclosure requires successful short execution")
        expiry = int(self._terms["long"]["expires_at"])
        for proof in reversed(self._state["observations"]):
            if proof["leg"] != "short":
                continue
            if proof["kind"] == "reorged":
                break
            if proof["kind"] == "unlock-confirmed" and int(proof["receive_timestamp"]) >= expiry:
                raise RecoveryError("the observed receive reaches the long expiry")

    def _recover_signature(self, short_signature):
        recovered = self._verifier.recover_long(short_signature)
        if self._verifier.verify_claim("long", recovered) is not True:
            raise RecoveryError("recovered long completion verification failed")
        return recovered

    def prepare_long_recovery(self, original_short, proof):
        """Sync a selected early witness before computing a held completion."""
        proof = self._short_proof(proof, EARLY_WITNESS)
        signature = self._observe_short(original_short, proof)
        if self._state["recovered_long_hex"] or self._state.get("prepared_long_hex"):
            return
        if self._state.get("early_recovery_pending"):
            raise Quarantined("previous early recovery remains unknown")
        self._append({"kind": "early-recovery-admitted"})
        completed = self._recover_signature(signature)
        self._append({"kind": "early-recovered", "signature_hex": completed})

    def recover_long(self, original_short, proof):
        proof = self._short_proof(proof, (*EARLY_WITNESS, "unlock-confirmed"))
        if proof["kind"] in EARLY_WITNESS:
            self.prepare_long_recovery(original_short, proof)
            raise RecoveryError("short execution is required to return the long original")
        signature = self._observe_short(original_short, proof)
        self._require_short_execution()
        if self._state.get("early_recovery_pending"):
            raise Quarantined("previous early recovery remains unknown")
        if not self._state["recovered_long_hex"]:
            recovered = self._state.get("prepared_long_hex")
            if not recovered:
                self._append({"kind": "recovery-admitted"})
                recovered = self._recover_signature(signature)
            self._append({"kind": "recovered", "signature_hex": recovered})
        original = synthetic_claim(self.terms, "long", self._state["recovered_long_hex"])
        self.retain_original("long", original)
        return original

    def prepare_attempt(self, leg):
        self._check()
        if leg == "long":
            self._require_short_execution()
        return super().prepare_attempt(leg)

    def status(self):
        selected = super().status()
        if selected.pop("prepared_long_hex", None):
            selected["long_recovery_prepared"] = True
        return selected

    def close(self):
        if not self._closed and (self._pid != os.getpid() or self._thread is not threading.current_thread()):
            raise Quarantined("reference journal owner is unavailable")
        super().close()
