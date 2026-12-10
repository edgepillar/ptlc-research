# Zenon PTLC Swap Research

An offline reference workspace for a fixed-recipient NoM-to-NoM swap client,
with preserved Bitcoin-to-Zenon construction and qualification research.
Independent research; no official implementation or activation proposal.

**Archived on 2026-12-10.** This repository is a read-only reference frozen at
tag `v1-research-freeze` and its final maintenance merge. Work continues in:

- [zenon-ptlc-spec](https://github.com/edgepillar/zenon-ptlc-spec): the adaptor
  profile v1, its vectors and the cross-language conformance checks (`v1.0.0`).
- [ptlc-crypto-core](https://github.com/edgepillar/ptlc-crypto-core): the adaptor
  signature library and its bindings (`v0.1.0`).
- [ptlc-swap-engine](https://github.com/edgepillar/ptlc-swap-engine): the
  two-party swap engine for local development networks.

**Application and core remain NO-GO.** No usable swap client, production signer,
authenticated chain observer, wallet integration or deployed service is supplied.

## Start here

- [Status and source-bound evidence](STATUS.md)
- [Reference-client roadmap and acceptance boundaries](docs/REFERENCE_CLIENT_ROADMAP.md)
- [NoM reference-client protocol candidate](docs/NOM_REFERENCE_CLIENT_PROTOCOL.md)
- [Contribution, privacy and identity rules](CONTRIBUTING.md)

The initial executable client slice consists of public, offline JSON inspection
and codec tools:

```sh
python3 -B -m reference_client inspect-agreement < reference_client/synthetic_agreement.json
python3 -B -m reference_client bind-funding < reference_client/synthetic_funding_request.json
python3 -B -m reference_client prepare-presignature-check < reference_client/synthetic_presignature_request.json
python3 -B -m reference_client inspect-presignature-result < public-input.json
python3 -B -m reference_client inspect-terms < public-input.json
python3 -B -m reference_client encode-call < public-input.json
python3 -B -m reference_client hash-account-block < public-input.json
```

Each command reads bounded JSON from standard input and writes JSON to standard
output. The tools use no network, private keys, signing interface or persistent
client state. Public requests return success after one complete local write and
flush. IO failures return a generic refusal when diagnostics are available;
missing or incomplete output remains UNKNOWN. Even a zero exit and successful
flush cannot prove that a caller captured and validated the JSON result.
`inspect-agreement` omits entry IDs. `bind-funding` checks ordered declared
Create hash/entry projections and refuses conflicting replacements.
The client profiles select the pinned source and local-devnet chain 69. Its
post-funding terms are public claims, not authenticated observations or
permission to fund, sign, recover or broadcast. RPC, signing and durable client
state remain planned work; see the protocol candidate for input contracts.

`prepare-presignature-check` derives one already bound leg's public verification
request. The separate [Rust public checker](public_crypto/README.md) checks the
selected adaptor relation with the existing pinned backend. It authenticates no
agreement or chain fact and returns action permission `NONE`. It supplies no
signing, adaptation, extraction or funding action.

`inspect-presignature-result` rederives that request and associates a bounded,
canonical supplied result with it. It refuses another leg, changed economics or
an expanded authority claim. A matching JSON claim can still be fabricated:
inspection runs no backend and establishes neither mathematical validity nor
execution provenance. See the protocol candidate for its exact input contract.

The separate [captured checker command](docs/NOM_PUBLIC_CHECKER_COMPOSITION.md)
invokes an already built, explicitly owner-selected local executable. It
rederives the request, captures bounded original output through EOF and checks
the exact result association. The owner must separately trust the selected
source, build and filesystem path. A digest does not authenticate an executable,
and capture grants no action or operational recovery authority.

## Evidence and checks

The recorded accepted baseline is
[`e1c4945`](https://github.com/edgepillar/ptlc-research/tree/e1c49451d2ee63ce432243aae5ac09e87ce8612e).
[PR #237](https://github.com/edgepillar/ptlc-research/pull/237) records complete
local regression, separate PR original acceptance, a normal fast-forward and
four separately accepted own-main attempts. The
[full main attempt 43548376528/1](https://github.com/edgepillar/ptlc-research/actions/runs/43548376528/attempts/1)
accounted for 17 jobs: 16 succeeded and the fast job was unexecuted. Its nine
original artifact families and complete console include four 4,712-case Python
profiles, 217 adaptor/Rust tests and ten separately checked public-checker cases.
The three native workflows retain their own finite comparison scopes. The
[status record](STATUS.md) identifies their exact runs, exclusions and preserved
failures. This source also validates checkpoint histories in
[one fresh lineage walk per invocation](docs/NOM_CHECKPOINT_HISTORY_REUSE.md);
the finite comparisons establish no general equivalence or production speedup.
These accepted results belong to `e1c4945`. Later documentation or executable
changes require their own relevant gates.

The captured public-checker component's preceding accepted subject
[`e43e6974`](https://github.com/edgepillar/ptlc-research/tree/e43e69747a95d0089c0f6f1a4979a42a7d5a58a9)
and [PR #229](https://github.com/edgepillar/ptlc-research/pull/229) remain preserved
with their original counts and three own-main runs in the status record. Built
checker assertions do not authenticate an arbitrary owner-selected executable.

The preceding
[`50df48f8`](https://github.com/edgepillar/ptlc-research/tree/50df48f823f6b47c72a37f92a722a38042d975a7),
including accepted [main CI attempt 41282624789/1](https://github.com/edgepillar/ptlc-research/actions/runs/41282624789/attempts/1),
remains a historical corpus baseline.
Its own 17 jobs were accounted for: 16 succeeded and the fast job was unexecuted.
All 14 runtime jobs, nine original artifact families, both controls and complete
console were accepted separately from [PR #226](https://github.com/edgepillar/ptlc-research/pull/226).
Each of four Python profiles contained 4,653 cases; the original Rust console
contained 217 cases, including ten selected public checker cases. The earlier
[`39453004`](https://github.com/edgepillar/ptlc-research/tree/39453004bff7ba7f39178012c5fac5b4df8366dc),
[`db05a929`](https://github.com/edgepillar/ptlc-research/tree/db05a9294aa3fb40ebc35f0f926e76d6f989982b)
and [main attempt 40670225920/1](https://github.com/edgepillar/ptlc-research/actions/runs/40670225920/attempts/1)
remain separate historical evidence.
The separate [candidate main attempt 41218407407/1](https://github.com/edgepillar/ptlc-research/actions/runs/41218407407/attempts/1)
was accepted for its declared finite Linux comparison. Those records qualify
the bounded-input completion change, not the later result-association candidate.
That evidence belongs to its exact source and does not qualify later changes,
independent review, signing custody or a real swap.

Run the public artifact hygiene check with:

```sh
python3 -B scripts/check_artifacts_batch.py
```

The client tests join the existing offline suite. Preserve the distinction
between focused tests, complete offline regression, native comparisons and hosted
acceptance; a fast check does not replace the complete selected baseline.
For focused public client feedback in the declared qualification environment:

```sh
python3 -B -W error::ResourceWarning -m unittest discover -s tests -p 'test_*client*.py' -v
cargo test --locked --offline --manifest-path public_crypto/Cargo.toml
```

The first command selects the four client component modules and the CI
scope/transport controls: five modules in total.
The Rust command selects the
small package's library and process cases with its existing three dependencies.
See the [public client scenario matrix](docs/NOM_PUBLIC_CLIENT_MATRIX.md) for the
applicable checks and excluded operational scenarios.
See [regression and source custody](docs/OFFLINE_TEST_SHARDS.md) for the existing
full-profile requirements.
The [CI tiers](docs/CI_TIERS.md) keep main on full qualification and select
focused PR work only from a complete, trusted source range. At the recorded
baseline, [PR #219](https://github.com/edgepillar/ptlc-research/pull/219)
separately records a successful 71-Python/ten-Rust fast run in 27 seconds,
including setup, fetch and post work. Its one measured workspace peak is
110,651,061 bytes; neither measurement qualifies unexecuted full/native work.
The [fast-path qualification procedure](docs/PUBLIC_CLIENT_FAST_QUALIFICATION.md)
defines the separate source, original-stream, nonexecution and measurement gates.

The [18db0ca source record](docs/NOM_DEV_18DB0CA.md) reconstructs 621 file
records from the [54f6bad inventory](docs/NOM_DEV_54F6BAD.md) and a two-workflow
delta. The [v1 release-candidate compatibility record](docs/NOM_RC3_COMPATIBILITY.md)
selects the upstream 0.0.11-rc3 revision and records the source comparison,
ABI selector check, upstream package tests and the selected independent native
corpus result. The earlier qualified behavior and journal pin is `77ba9c7`.

The [ab8ee8d upstream tracking corpus](docs/NOM_DEV_AB8EE8D.md) reconstructs
574 source records. Its 39-entry delta identifies acknowledgement recency,
embedded refund, HTTP admission and downloader changes. The 18 direct PTLC
paths retain their previous bytes. The [finite native plan](docs/NOM_DEV_AB8EE8D_NATIVE.md)
preserves the earlier 39 selected tests and adds 89, selecting 128 top-level
tests in 19 packages. At `e1c4945`, the
[separate own-main comparison](https://github.com/edgepillar/ptlc-research/actions/runs/43548376466/attempts/1)
accepted the selected original structural event values: 19 packages, 128 required
parents, 260 observed parent/child outcomes and 558 non-output event records.
That reader claims no complete native stdout acceptance and does not establish
test-selection completeness. Complete upstream compatibility, running-node,
crash-durability and independent-assessment requirements remain unfilled.

The [008bdcd upstream tracking corpus](docs/NOM_DEV_008BDCD.md) preserves its
562 source records and separately accepted finite Linux comparison: 39 top-level
tests in 13 packages at `9ae3d761`, with separate PR and main originals.
That comparison does not qualify the later `ab8ee8d` source.

The [18c048a upstream tracking corpus](docs/NOM_DEV_18C048A.md) records all 525
source files and the shared storage/lifecycle delta. It preserves the preceding
[821bdd2 corpus](docs/NOM_DEV_821BDD2.md). Tracking remains separate from the
`77ba9c7` behavior and journal selections. The new
[18c048a candidate plan](docs/NOM_DEV_18C048A_NATIVE.md) preserves all previous
profiles and adds storage, collection and shutdown scopes in one fresh workspace;
its declared finite Linux comparison was separately accepted for `e43e6974` in
[main attempt 41967151411/1](https://github.com/edgepillar/ptlc-research/actions/runs/41967151411/attempts/1):
42 profiles, 47 Go commands, 813 named outcomes and 102 originals, with all 24
disjoint definition roots accounted for separately. This is no claim of complete
upstream, Darwin, running-node or independent-assessment acceptance.
The declared finite 821bdd2 Linux candidate
comparison was accepted for source `0081896`, with separate PR and main
originals recorded in [PR #222](https://github.com/edgepillar/ptlc-research/pull/222).
The [candidate native plan](docs/NOM_DEV_821BDD2_NATIVE.md) preserves all prior
profiles and adds the changed upstream tests, with a separate fee-original stage
sharing one fresh compiler workspace. Its exclusions and independent-assessment
requirements remain separate from that accepted finite comparison.

## Preserved research

The [captured checker reading packet](docs/PUBLIC_CHECKER_CAPTURE_REVIEW.md)
freezes `e43e6974`, its reading subset, build contexts, accepted component
evidence and remaining questions. It is author preparation for M4; no reviewer
has been appointed or independent assessment completed.

The [public component assessment reading map](docs/NOM_PUBLIC_COMPONENT_REVIEW.md)
freezes an explicit source and nine questions. It is author preparation only;
independent assessment remains UNFILLED.

The [full qualification history](README_QUALIFICATION_HISTORY.md) preserves the
baseline README byte-for-byte at its original relative-link depth. It is a
historical reading index, not the current delivery plan. All existing code,
tests, frozen source inventories, failed evidence and review subjects remain in
place. The [current-source review packet](docs/NOM_CURRENT_REVIEW_HANDOFF.md)
selects an older explicit subject and remains unassessed.

The [v1 architecture handoff](ARCHITECTURE_HANDOFF.md) records freeze acceptance,
reference maintenance and the proposed follow-on component boundaries.

Original contributions use the [MIT license](LICENSE). External material retains
its own terms. See the [third-party notices](THIRD_PARTY_NOTICES.md) and the
[GPL-3.0-only go-zenon probe notices](licenses/GO_ZENON_NOTICES.md) for attribution
and release requirements.
