"""Offline observation snapshots over the preserved reference journal.

This opt-in entry fixes new observation handoffs only. It retains the historical
synthetic envelope and journal format, and does not authenticate an observer or
retroactively validate old records. It supplies no signed-wire integration,
anti-rollback authority, application signer or production recovery permission.
"""

from .nom_recovery import NomRecovery, canonical, decode


class SnapshotNomRecovery(NomRecovery):
    """Retain the selected observation even when a caller changes its alias.

    The verifier remains explicitly trusted. Its argument must be unchanged on
    return; this check cannot prove its internal behavior or isolate its code.
    Existing log replay retains the historical trust and restore assumptions.
    """

    def record_observation(self, proof):
        self._check()
        selected = decode(canonical(proof))
        self._check_observation_snapshot(selected)
        self._retain_observation(selected)
