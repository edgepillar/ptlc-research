# PTLC research v1 handoff

The frozen **v1 security, threat-model and qualification reference** is commit
[e6ee348c6520a2a0862e421347547dfeca346356](https://github.com/edgepillar/ptlc-research/tree/e6ee348c6520a2a0862e421347547dfeca346356).
[PR #248](https://github.com/edgepillar/ptlc-research/pull/248) brought that
revision to main. Application and core readiness remain **NO-GO**.

## Freeze evidence

- The PR event and the main push each passed 25 jobs, with the public-client
  fast tier skipped by design. Each event ran four complete profiles of 4,742
  cases across 249 modules. The acceptance checked 13 original artifact
  archives and five original console archives for each event against its own
  run, attempt and source. [PR full run](https://github.com/edgepillar/ptlc-research/actions/runs/46958512379/attempts/1).
  [Main full run](https://github.com/edgepillar/ptlc-research/actions/runs/46977755685/attempts/1).
- The separate main Go comparison runs passed at the same reference revision.
  [008bdcd](https://github.com/edgepillar/ptlc-research/actions/runs/46977755689/attempts/1),
  [ab8ee8d](https://github.com/edgepillar/ptlc-research/actions/runs/46977755741/attempts/1),
  [18c048a](https://github.com/edgepillar/ptlc-research/actions/runs/46977755809/attempts/1) and
  [821bdd2](https://github.com/edgepillar/ptlc-research/actions/runs/46977755677/attempts/1).
- The selected go-zenon 0.0.11-rc3 revision passed the native macOS ARM64
  reference corpus. The compatibility record pins the upstream revision,
  source selection and original test report. [RC3 compatibility](docs/NOM_RC3_COMPATIBILITY.md).

## Reference repository

`edgepillar/ptlc-research` is the v1 security, threat-model and qualification
reference. Keep the [threat model](docs/THREAT_MODEL.md), source pins, vectors,
original CI evidence and prior review subjects available at their recorded
revisions. The v1 freeze ends new numbered offline qualification stages. Narrow
correctness fixes and explicitly selected compatibility updates remain within
the reference scope. The [RC3 record](docs/NOM_RC3_COMPATIBILITY.md) records
which source claims are checked and which execution remains open.

The [public client protocol](docs/NOM_REFERENCE_CLIENT_PROTOCOL.md) describes
the fixed-recipient NoM-to-NoM reference. Its maintained journal accepts
synthetic observations and envelopes. Production signing, key custody,
account-block submission, payouts and chain finality are separate work.
Original research contributions use MIT. The
[go-zenon probe notices](licenses/GO_ZENON_NOTICES.md) cover the separately
licensed test fixtures.

## Follow-on components

| Component | Responsibility and acceptance |
| --- | --- |
| `zenon-ptlc-spec` | Specify exact encodings, message domains, role and transcript binding, nonce derivation, and refusal rules. Resolve parity and field-canonicalization decisions through cross-language agreement and byte-for-byte vectors. |
| `ptlc-crypto-core` | Provide one reviewed Rust implementation for private arithmetic and nonce handling, with bounded Native, WASM and C-FFI interfaces. Require independent implementation review, audit of dependency behavior and cross-language negative vectors before application use. |
| `ptlc-swap-engine` | Own exact original bytes, durable possible disclosure and unknown outcomes, observation, time budgets and reorg reconciliation. Start with fixed-recipient NoM-to-NoM before the separate NoM-to-Bitcoin and reclaim-lock profiles. |

These are proposed component boundaries. Upstream `go-zenon` owns consensus,
embedded contract behavior and activation. The community console can use the
reviewed wire and crypto interfaces after their own acceptance. Keep GPL-3.0
upstream integration in its own licensing boundary. JSON-RPC and external
development binaries preserve the separation from permissively licensed code.

## Operational gates

- Require protocol and recovery review before binding authentic account blocks
  or a signer to the recovery journal. Review early witness retention,
  recipient verification, expiry margins and rollback assumptions together.
- Qualify development-network profiles with crash, delayed receive, network
  interruption and reorg cases at the exact implementation revision.
- Require separate authorization and evidence for activation, deployment,
  wallet access, transaction broadcast or real funds.
