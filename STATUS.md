# Reference-client delivery status

Status: **frozen v1 research reference; application and core NO-GO**.
The `v1-research-freeze` tag selects this closure of the security, threat-model
and qualification reference. Future protocol, cryptography and swap-engine work
belongs in the follow-on components named in the
[architecture handoff](ARCHITECTURE_HANDOFF.md). The accepted `62cbc55` comparison
remains historical evidence. Its recorded overlay digest selects the
[original overlay](https://github.com/edgepillar/ptlc-research/blob/62cbc55e4e15807ddb5e9b0c8d68a1471c75b8fb/compatibility/nom_pool_observation_test.go.txt).
The freeze adds a license notice to the overlay without changing its test body.

## Known limitation of the frozen recovery reference

[The Python reference](reference_client/recovery.py) can retain and verify an
early short witness in `prepare_long_recovery`. Its `prepare_attempt("long")`
still requires successful short execution (`UNLOCK_CONFIRMED`). This gate can
withhold Bob's long attempt until `E_long`, even when the short Unlock send
was confirmed at `send_timestamp < E_short`. The pinned NoM source preserves
the send-confirming momentum timestamp for delayed receive. A delayed receive
can therefore leave Bob without a timely long attempt while the short Unlock
remains eligible. [Pinned delayed-receive test](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/zenon/mock/ptlc_delayed_receive_test.go#L54-L123).

The swap engine must let Bob proceed with the verified exact short send and
witness before `E_long`, subject to authenticated observation, the agreed
confirmation budget and durable unknown-outcome recording before disclosure.
Successful short contract receive and recipient credit are later outcome
evidence. Explicit receive rejection has a separate policy. This frozen
reference supplies no operational recovery or action authority.

## Preserved delivery context

The M1 D6 source tracking item covers `18db0ca`. Two CI workflows changed from
`54f6bad`. The complete 621-file index reconstructs against the upstream Git
tree. The behavior and journal pin is `77ba9c7`. Native compatibility for
`54f6bad` and `18db0ca` remains UNFILLED.
[Workflow delta](docs/NOM_DEV_18DB0CA.md)
[Earlier shared source impact](docs/NOM_DEV_54F6BAD.md)

The M2b/M3 [captured public-checker component](docs/NOM_PUBLIC_CHECKER_COMPOSITION.md)
met its declared offline stop condition at `e43e6974`, as recorded below.
It rederives the complete public request, captures an explicitly owner-selected
local process and associates its exact result. The 19 fabricated-program Python
controls and the actual built Rust checker assertions establish different scopes;
neither authenticates an arbitrary executable or authorizes a swap.

The accepted checkpoint-history execution subject `e1c4945` is recorded below.
Its checkpoint-history change validates the retained lineage once per invocation
and validates it again on later invocations. The
[finite comparison and exclusions](docs/NOM_CHECKPOINT_HISTORY_REUSE.md) do not
establish atomic concurrent snapshots, general equivalence or a production
speedup. The separate finite ab8ee8d comparison is also recorded against its own
original main run; it supplies no complete upstream compatibility claim.

The bounded M0 item reconciles README and this status record with that accepted
subject. Its stop condition is consistent source/run references, preserved
historical evidence and unchanged operational boundaries after applicable
documentation checks. This documentation revision is outside the accepted
`e1c4945` subject and requires its own gates.

M4 author preparation remains separate from independent assessment. The
[public-checker reading packet](docs/PUBLIC_CHECKER_CAPTURE_REVIEW.md) freezes
`e43e6974`; the [earlier source handoff](docs/NOM_CURRENT_REVIEW_HANDOFF.md)
freezes `e61aa174`. A later reviewer must explicitly select the later source and
its complete delta. Neither frozen packet is relabeled as an assessment of
`e1c4945`. Reviewer outreach and operational composition remain separate scopes.

Before any later operational composition, D1 observation, D2 signer/nonce and D3
original-custody/recovery decisions still need their selected constructions and
assessments. No signer, observer, durable operational store or network is selected
by this item. Behavior/journal stays at `77ba9c7`, independent assessment remains
UNFILLED, application/core remain NO-GO, and action permission remains NONE.

## Preserved component development records

The M2b/M3 candidate that led to the accepted component added a
[captured public-checker composition](docs/NOM_PUBLIC_CHECKER_COMPOSITION.md).
It rederives the request from the complete funding prefix, invokes only a local
owner-selected executable and associates its complete exact result. This is
capture evidence under declared local build/filesystem trust, not source
authentication or signing authority. Its 19 regular-file controls use
fabricated program replies; fresh full regression and actual built Rust checker
assertions were required for each new source. The candidate records below retain
their original subjects and failures; the later acceptance does not reclassify them.

The first complete local profile of this slice at `b9ccb094` finished all 4,690
tests but was not accepted: seven public-tier decoder controls failed in setup
because the strict module registry omitted the new test module. Three successful
shards supplied 3,452 accepted cases; the whole profile remains failed. Original
streams, paths, failure and HOLD are preserved. The correction explicitly
registers the module and result prefix and extends the existing scoped-file list.
No case is removed; first adoption, unknown/shared changes and main pushes still
require full CI. This correction requires its own fresh complete qualification.

The focused follow-up at `8f03125f` passed eight controls and refused its remaining
positive fixture: the enlarged synthetic Python stream was still emitted in a
single record beyond the existing 16 KiB frame cap. The fixture now follows the
production chunk contract and includes a self-consistent one-byte-over-cap
refusal. The original focused failure and production decoder limits are unchanged.

Source `1abbd4b09b52d41bc196014f1c3133302713f1a5` subsequently passed a
complete local profile: 4,690 Python cases across 241 modules, eight original
streams and 2,696 index/worktree artifact checks. Its
[first full PR attempt](https://github.com/edgepillar/ptlc-research/actions/runs/41860844118/attempts/1)
failed. `nom-wire-core` refused its 10 GiB free-space floor plus 2 GiB allocation
before RPC source acquisition. The Rust job completed its test step but later
failed the Rust 1.90 formatting check; several macOS scopes were cancelled.
Six available artifact families and the complete original console are retained;
missing output is not claimed as verified. The separately completed
[821bdd2](https://github.com/edgepillar/ptlc-research/actions/runs/41860844060/attempts/1)
and [18c048a](https://github.com/edgepillar/ptlc-research/actions/runs/41860844383/attempts/1)
comparisons reported success and their originals are retained. Those observations
do not supply whole-workflow acceptance or qualify a later revision.

The subsequent `f07efa75` correction changed the shared Rust test's formatting and this status
record. Its assertions and five library/five process case counts are unchanged.
Formatting must pass before another complete local profile; formatting alone
executes no Rust test and supplies no mathematical acceptance. Fresh source-bound
local and hosted checks remain required. The resource floor, earlier failures
and application/core NO-GO are preserved.

The completed finite M1 D6 item tracks upstream dev source `18c048a` through a
[complete 525-file inventory and shared-path impact record](docs/NOM_DEV_18C048A.md).
Relative to the retained 821bdd2 input, two files are added and six modified;
517 retain their complete bytes. Shared DB tombstone iteration, collection
guards and protocol shutdown require explicit scopes. The new corpus and its
index controls were accepted at `50df48f8` in PR #226. The
[finite native selection](docs/NOM_DEV_18C048A_NATIVE.md) preserves all previous
profiles and adds storage composition, iterator-error, collection and shutdown
scopes. Its 42-profile, 47-command Linux comparison and 102 original files were
accepted separately for the PR and own-main attempts recorded below. This is a
finite comparison, not complete admission, running-node, crash-durability or
independent-review acceptance. Behavior/journal selection remains at `77ba9c7`;
the separate `821bdd2` comparison keeps its own source and evidence.

The recorded M3 component evidence covers Python public IO refusal: complete
local writing/flushing, read/write/flush faults, short output and lost diagnostics.
Its seven Python cases remain separate from the existing five Rust process
cases selected by the small package and the larger qualification crate. The
[scenario matrix](docs/NOM_PUBLIC_CLIENT_MATRIX.md) names each component scope
and its separate evidence requirements. Missing output remains UNKNOWN.

The accepted M3 input-completion slice reads bounded Python input through
declared EOF before parsing. Five component selectors cover valid fragments,
the exact byte limit, a later JSON value, late read faults and invalid late
read values; the exact accepted baseline is recorded below.

The M2b/M3 result-association slice associates a supplied public-checker result with a
locally rederived request. It rechecks all declared funding bindings and refuses
another leg, changed economics, noncanonical result bytes or expanded authority
claims. Matching JSON remains an unverified supplied claim: no backend execution
or mathematical validity follows. Its association/refusal conditions are included
in the recorded `15934a6` component evidence below. It selects no signer, observer
or store.

Source `2c239dc4afd08d28aafa71e6e2b95ce0fff7852b` received a complete fresh
4,647-case local regression and separate full PR acceptance before its normal
fast-forward in [PR #224](https://github.com/edgepillar/ptlc-research/pull/224).
Its own [full main attempt 41243505502/1](https://github.com/edgepillar/ptlc-research/actions/runs/41243505502/attempts/1)
failed: `nom-current-core` and the aggregate `ci_acceptance` job failed.
All eight available artifact families and the complete original console are
retained, but the failed native job exported no artifact after its output
selection also refused. Its underlying failure cause is **NOT_ESTABLISHED**;
missing native originals are not claimed as retained. The separately accepted
[candidate main attempt 41243505567/1](https://github.com/edgepillar/ptlc-research/actions/runs/41243505567/attempts/1)
matched 37 profiles, 42 Go commands and 782 outcomes. That finite comparison
did not replace full main acceptance. The later `15934a6` acceptance is recorded
separately below.

The completed M3 item fixes a separate CLI exception boundary: both native
bundle entry points turn their selected command runner's `WorkerError`
into the existing fixed refusal and exit code one. Its acceptance scope covers
non-disclosure of exception contents, preserved success projections and
propagation of process interrupts. It changes no native command, comparison,
admission, retention or retry rule. This source finding does not establish the
cause of the failed main attempt. Source `15934a6` received a fresh 4,650-case
local profile, separate full PR original acceptance and both own-main original
gates in [PR #225](https://github.com/edgepillar/ptlc-research/pull/225).
The normal fast-forward preserved source history and both edgepillar roles
across all 255 commits. Earlier reader/preparation refusals and the failed
2c239dc4 main attempt retain their original classifications.

The preceding local full-profile attempt at `6866894` ended with actual exit
`-15` after the 192 MiB fixture sampler reported an overflow. All four shards
were incomplete; that attempt is not a full regression pass. Original outputs,
partial streams, paths and the HOLD disposition remain preserved. A separate
small control reproduced a size-policy mismatch: the reader's oversized-file
test shape was 256 MiB plus one byte, larger than that sampler. The exact cause
of the historical interruption remains **NOT_ESTABLISHED**.

Source `2c239dc4` uses a small isolated limit for that file-path refusal test,
while declared-size cases retain the production reader limit. Actual file-size
refusal before streaming is still checked. The production limit, local sampler,
fixture charge and shared storage policy are unchanged; no physical space
reclaim is claimed. The additional test-file change selects full PR CI under the
existing trusted-base policy. Its fresh local and PR evidence remains separate
from its failed main attempt; the earlier 52-case component result belongs to
`6866894`.

The preceding M1 D6 work item tracks upstream dev source `821bdd2` through a
[complete 523-file inventory and shared-path impact record](docs/NOM_DEV_821BDD2.md).
Two added and five modified paths are separated from 516 byte-identical files.
The behavior and journal pins stay at `77ba9c7`. The declared finite Linux
comparison was separately accepted for source `0081896` in
[PR #222](https://github.com/edgepillar/ptlc-research/pull/222). This does not
qualify excluded shared-state boundaries or an operational recovery protocol.
The [candidate native plan and two-stage runner](docs/NOM_DEV_821BDD2_NATIVE.md)
cover 36 baseline profiles and the separate fee-original profile in one fresh
compiler workspace. Both PR and main originals matched 37 profiles, 42 Go
commands and 782 named outcomes; 19 definition-package roots remain separate.
The existing full workflow keeps its `77ba9c7` native subject, while the isolated
candidate workflow selects `821bdd2`. Compiler authentication, Darwin candidate
behavior and independent assessment remain unfilled.

The selected public-client fast path was separately accepted for `9db3ebc8` in
[PR #219](https://github.com/edgepillar/ptlc-research/pull/219), using
[attempt 41028135584/1](https://github.com/edgepillar/ptlc-research/actions/runs/41028135584/attempts/1).
The complete selected job took 27 seconds including setup/fetch/post work; its
original data contained 71 Python and ten Rust cases and a sampled workspace
peak of 110,651,061 bytes. This single run meets the approximate 15-minute
fast-tier target; it is not a performance distribution or full/native evidence.
The [fast-path procedure](docs/PUBLIC_CLIENT_FAST_QUALIFICATION.md) retains
separate source, original-stream, nonexecution and timing gates.

The [proportionate CI tier](docs/CI_TIERS.md) keeps the existing native recipes
and full main qualification selected for shared,
dependency, CI or unknown changes. A narrow public-client PR tier needs complete
trusted-base scope selection, exact original case/stream checks and separate
hosted acceptance. First adoption runs full CI; fast-tier timing and resource
targets require an actual eligible hosted run before any performance claim.

The M2a/M2b components retain their declared funding and public presignature
scope. The Python CLI rechecks the complete ordered funding prefix and derives
the selected message, key, full adaptor point and local context digest. A separate
Rust package checks the selected pinned library's public relation. It has no
signing, adaptation or extraction interface and grants no action.

These tools do not verify Create execution, agreement authentication, current
chain state, nonce safety or a complete swap protocol. RPC, a signing owner and
durable client state remain open. Implementation presence and component tests
require their own relevant qualification before publication or integration.

- [Roadmap and milestone acceptance](docs/REFERENCE_CLIENT_ROADMAP.md)
- [Protocol candidate and decision boundaries](docs/NOM_REFERENCE_CLIENT_PROTOCOL.md)
- [Preserved qualification reading index](README_QUALIFICATION_HISTORY.md)

Milestone acceptance is recorded against exact source and checks. Documentation,
an executable parser or a successful test does not close the application/release
gates below. New work must advance a named acceptance condition or fix a concrete
defect, with its verification scope declared before execution.

## Recorded accepted baseline

The latest recorded research execution baseline is
[`e1c49451d2ee63ce432243aae5ac09e87ce8612e`](https://github.com/edgepillar/ptlc-research/tree/e1c49451d2ee63ce432243aae5ac09e87ce8612e),
tree `b43236072d40d9d3f8c93492bce7a39436ba553b`, with accepted source-inventory
SHA-256 `d9408631321f5ee823de658dff18b1fa338b4e16d9a27b566f598730ef080f26`.
[PR #237](https://github.com/edgepillar/ptlc-research/pull/237) records the two
history-preserving commits, complete local qualification, four separate PR gates,
normal fast-forward and four separately accepted own-main original results.

| Evidence | Accepted scope at e1c4945 |
| --- | --- |
| Local offline | 4,712 cases across 245 modules; all eight original streams complete; 2,732 index/worktree artifact versions checked |
| Full PR | [43498616840/2](https://github.com/edgepillar/ptlc-research/actions/runs/43498616840/attempts/2): complete full-tier originals accepted separately from main; failed attempt one preserved |
| Finite PR comparisons | [821bdd2: 43498616901/1](https://github.com/edgepillar/ptlc-research/actions/runs/43498616901/attempts/1), [18c048a: 43498616722/1](https://github.com/edgepillar/ptlc-research/actions/runs/43498616722/attempts/1) and [ab8ee8d: 43498616716/1](https://github.com/edgepillar/ptlc-research/actions/runs/43498616716/attempts/1): each accepted against its own originals |
| Full own-main | [43548376528/1](https://github.com/edgepillar/ptlc-research/actions/runs/43548376528/attempts/1): 17 jobs, 16 successful and the fast job explicitly unexecuted; nine original artifact families and complete console; four 4,712-case Python profiles, 217 adaptor/Rust tests and ten public-checker cases |
| 821bdd2 own-main | [43548376486/1](https://github.com/edgepillar/ptlc-research/actions/runs/43548376486/attempts/1): three jobs, 37 profiles, 42 Go commands, 782 named outcomes and 92 originals |
| 18c048a own-main | [43548376517/1](https://github.com/edgepillar/ptlc-research/actions/runs/43548376517/attempts/1): three jobs, 42 profiles, 47 Go commands, 813 named outcomes and 102 originals |
| ab8ee8d own-main | [43548376466/1](https://github.com/edgepillar/ptlc-research/actions/runs/43548376466/attempts/1): selected original structural events in 19 packages, 128 required parents, 260 observed parent/child outcomes and 558 non-output event records; complete native stdout acceptance not claimed and selection completeness not established by the reader |
| Source and custody | 1,366 files and 39,588,539 source bytes; both edgepillar roles verified across 279 commits; 12 original artifact families, four original console archives and two metadata captures retained without repacking; all 18 transport/capture commands complete with actual exit zero |

The full PR's first attempt failed after macOS jobs were not acquired. Its
originals remain preserved. Later local reader, checkout and admission refusals
also retain their original classifications. The successful later attempts do not
reclassify earlier failures, and no completed native test or artifact transport
was replayed to repair those local reader failures.

The separately failed full own-main attempts at the preceding `9d038227` source
remain failed and unaccepted. Current `e1c4945` main acceptance uses distinct push
runs and originals; it does not supply missing evidence for that earlier source.
Independent assessment, AS-1 through AS-7, application/core approval and action
permission remain respectively UNFILLED, UNFILLED, NO-GO and NONE. Later revisions
must select and qualify their own exact scope.

### Preserved e43e6974 captured-checker baseline

The preceding captured-checker execution baseline is
[`e43e69747a95d0089c0f6f1a4979a42a7d5a58a9`](https://github.com/edgepillar/ptlc-research/tree/e43e69747a95d0089c0f6f1a4979a42a7d5a58a9),
tree `4436577780e7ddd6819d88bc1a5ab2b2d5e6fb6a`, with accepted source-inventory
SHA-256 `03c604b062ea9743aa2455a946858d351d6c98ed59affbe57733bb2df30940fd`.
[PR #229](https://github.com/edgepillar/ptlc-research/pull/229) records the six
history-preserving commits, complete local regression, separate PR gates, normal
fast-forward and separately consumed own-main originals. It is merged.

| Evidence | Accepted scope at e43e6974 |
| --- | --- |
| Local offline | 4,692 cases across 241 modules; all eight original shard streams complete; 2,696 index/worktree artifact versions checked |
| Full PR | [41946219760/1](https://github.com/edgepillar/ptlc-research/actions/runs/41946219760/attempts/1): complete full-tier originals accepted separately from main |
| Finite PR comparisons | [821bdd2: 41946219790/1](https://github.com/edgepillar/ptlc-research/actions/runs/41946219790/attempts/1) and [18c048a: 41946219770/1](https://github.com/edgepillar/ptlc-research/actions/runs/41946219770/attempts/1): each accepted against its own originals |
| Full own-main | [41967151419/1](https://github.com/edgepillar/ptlc-research/actions/runs/41967151419/attempts/1): 17 jobs accounted for, 16 successful and the fast job explicitly unexecuted; all 14 runtime jobs, both controls, nine original artifact families and complete console; four 4,692-case Python profiles and 217 Rust cases, including five library and five public process cases |
| 821bdd2 own-main | [41967151384/1](https://github.com/edgepillar/ptlc-research/actions/runs/41967151384/attempts/1): three jobs, 37 profiles, 42 Go commands, 782 named outcomes, 92 originals and 19 separately counted definition roots |
| 18c048a own-main | [41967151411/1](https://github.com/edgepillar/ptlc-research/actions/runs/41967151411/attempts/1): three jobs, 42 profiles, 47 Go commands, 813 named outcomes, 102 originals and all 24 disjoint definition roots |
| Source and scope | 1,348 files; both edgepillar roles verified across 267 source commits; no local native rerun used to substitute for hosted gates; originals and failed evidence preserved |

The shared Rust process test ran the actual checker built by the qualification
crate and refused an invalid public scalar through the Python capture path.
This is not a fresh independent build of the smaller package's target/feature
closure. That package reuses the same source, but its declared command and build
context remain separate. Executable consistency is not source authentication.
The [capture reading packet](docs/PUBLIC_CHECKER_CAPTURE_REVIEW.md) fixes the
component review subject and exclusions without claiming independent review.

The test-only ownership handoff correction waits for actual selected store locks;
it changes no production store retry, worker, pool or cryptographic behavior.
The scheduling change bounds this workflow's simultaneous macOS runner requests
at two. Successful allocation in these attempts is observed evidence, not a causal
speedup or provider capacity guarantee. All original failed attempts and local
reader/preflight refusals remain failed or unqualified against their own subjects.
Later documentation or executable revisions require their own relevant gates.

### Preserved 091c5676 baseline

The preceding recorded execution baseline is
[`091c5676ab2ae2f1f1fcf01946d6b94297657406`](https://github.com/edgepillar/ptlc-research/tree/091c5676ab2ae2f1f1fcf01946d6b94297657406).
[PR #228](https://github.com/edgepillar/ptlc-research/pull/228) records complete
local regression, separate PR original acceptance, normal fast-forward and
three separately accepted own-main attempts. Later documentation or executable
changes do not inherit qualification merely by citing this baseline.

| Evidence | Accepted scope at 091c567 |
| --- | --- |
| Full own-main | [41806034731/1](https://github.com/edgepillar/ptlc-research/actions/runs/41806034731/attempts/1): 17 jobs accounted for, 16 successful and the fast job explicitly unexecuted; nine original artifact families and the complete console; four 4,671-case Python profiles and 217 Rust cases, including ten public checker cases |
| 821bdd2 own-main | [41806034909/1](https://github.com/edgepillar/ptlc-research/actions/runs/41806034909/attempts/1): three jobs, 37 profiles, 42 Go commands, 782 named outcomes, 92 originals and 19 separately counted definition roots |
| 18c048a own-main | [41806034899/1](https://github.com/edgepillar/ptlc-research/actions/runs/41806034899/attempts/1): three jobs, 42 profiles, 47 Go commands, 813 named outcomes, 102 originals and all 24 disjoint definition roots |
| Source and retention | 1,345 files; 2,690 index/worktree versions passed artifact/privacy checks; both edgepillar roles verified across 261 source commits; original archives and prior failure evidence preserved |

The scheduling-only change updates module weight hints from accepted profiles.
All four observed maximum-to-mean shard ratios improved, while wall-clock
results were mixed: the Ubuntu Python 3.13 maximum increased from 1,971 to 2,544
seconds. Different hosts and uncontrolled conditions do not establish a causal
or overall workflow speedup. No test, worker, fixture budget or retry rule was
removed or relaxed. PR #228 preserves the failed first 18c048a capacity admission
and its separately accepted second attempt; main passed its own first attempts.

The preceding `9e3fe639` baseline and
[PR #227](https://github.com/edgepillar/ptlc-research/pull/227) retain their own
native adoption and original acceptance records. The table below preserves the
earlier corpus-only baseline and its exact counts.

### Preserved 50df48f8 corpus baseline

| Evidence | Selected scope |
| --- | --- |
| Source | [`50df48f823f6b47c72a37f92a722a38042d975a7`](https://github.com/edgepillar/ptlc-research/tree/50df48f823f6b47c72a37f92a722a38042d975a7) |
| Hosted full main run | [41282624789, attempt 1](https://github.com/edgepillar/ptlc-research/actions/runs/41282624789/attempts/1) |
| Separate PR record | [PR #226](https://github.com/edgepillar/ptlc-research/pull/226), with [full PR run 41275297117/1](https://github.com/edgepillar/ptlc-research/actions/runs/41275297117/attempts/1) and [candidate PR run 41275297133/1](https://github.com/edgepillar/ptlc-research/actions/runs/41275297133/attempts/1); both original gates accepted separately from main |
| Recorded full main acceptance | All 17 jobs accounted for: 16 succeeded and the fast job was unexecuted; all 14 runtime jobs, both controls, nine artifact families and complete console accepted; four fresh 4,653-case Python profiles, 217 Rust cases and ten exact public checker cases |
| Separate candidate main acceptance | [41282624613/1](https://github.com/edgepillar/ptlc-research/actions/runs/41282624613/attempts/1): all three jobs and 92 originals accepted for the declared 37-profile, 42-command, 782-outcome Linux comparison, with 19 additional definition roots accounted for separately |
| Meaning | Source-bound offline/native/hosted baseline evidence; no operational or independent-review acceptance |

The baseline contains a public adaptor verifier, reference journals, source-pinned
wire/hash and contract comparisons, and explicit failure/counterexample evidence.
These are completed research outputs. They are not an implemented swap client.
Later working-tree changes require their own relevant checks; the baseline run
cannot be relabeled as their qualification. Record failed and interrupted
attempts separately from later successful observations.
The earlier `26c64738`, `00818966`, `823957da`, `a51ba436`, `9db3ebc8`, `7186cab2`, `285cd07`, `39453004`, `db05a929` and `366a4157` baselines and their main runs remain
historical subjects. The [M3 PR record](https://github.com/edgepillar/ptlc-research/pull/216)
records separate PR and main acceptance, including the public checker's five
library cases and five process cases. That component evidence does not establish
receiver custody, a complete recovery protocol or independent assessment.

The 26c64738 input-completion baseline retains its separate
[PR #223 record](https://github.com/edgepillar/ptlc-research/pull/223), full main
[41218407472/1](https://github.com/edgepillar/ptlc-research/actions/runs/41218407472/attempts/1)
and candidate main
[41218407407/1](https://github.com/edgepillar/ptlc-research/actions/runs/41218407407/attempts/1).
Its four 4,637-case profiles and the PR's explicit full/native nonexecution stay
bound to that historical source and those attempts.

The first selected fast attempt
[40999048053/1](https://github.com/edgepillar/ptlc-research/actions/runs/40999048053/attempts/1)
remains failed. Its generic preflight refusal does not identify its exact cause.
The separately reproduced README-link defect and subsequent full-tier successes
do not reclassify that original failure. Original archives, completed data-reader
results and failed local reader/collection records remain preserved.

## Open acceptance boundaries

| Boundary | Current state and next requirement |
| --- | --- |
| Active protocol | Candidate specification and decisions; no reviewed end-to-end signing construction |
| Signing and key custody | No production backend selected or connected; nonce/context and restore assumptions require explicit assessment |
| RPC and chain observation | No authenticated observer connected; canonicality, evaluation time, confirmation policy and reorg behavior remain separate requirements |
| Durable client recovery | Existing reference evidence is retained; no operational client state or automatic uncertain-outcome recovery selected |
| Local-devnet composition | Planned later milestone; no devnet execution or spork activation performed by the current offline slice |
| Independent assessment | Unfilled; source inventories and author/cross-implementation checks do not supply reviewer independence |
| Bitcoin extension | Historical CANDIDATE-01 preserved; any alternate graph is a separate later construction and assessment subject |
| Application, core and real funds | NO-GO; no activation, release or funds permission follows from local tests or CI |

The anchor-service requirements AS-1 through AS-7 remain unfilled for that
historical service construction. A future client may select a different declared
trust model. Requirements excluded from that model are marked out of scope or
deferred, rather than reported as passed.

## Review subject and historical records

The [current-source handoff](docs/NOM_CURRENT_REVIEW_HANDOFF.md) is preparation
only. It freezes source `e61aa17418cc96d82c21ebfdb651c339363230fd`, with 1,256
files, and preserves older subjects. Its name does not make it a review of the
accepted `db05a929` baseline or the later client work. The corresponding report
remains **NOT ASSESSED / UNFILLED**. Any eventual assessment must select its own
exact source, dependencies, evidence and exclusions.

The complete earlier README is retained without path rewriting at
[README_QUALIFICATION_HISTORY.md](README_QUALIFICATION_HISTORY.md). Historical
Stage labels and conditional execution statements are snapshots. This status
record supplies the delivery entry point without rewriting frozen evidence.
## Preserved full-CI macOS admission candidate

The captured public-checker source at
`f07efa757a382b52c128da3e7e21cfcaf5593a23` passed its complete 4,690-case local
profile and both separately scoped native original-value gates. Its
[first full attempt](https://github.com/edgepillar/ptlc-research/actions/runs/41883421528/attempts/1)
and single corrective
[second full attempt](https://github.com/edgepillar/ptlc-research/actions/runs/41883421528/attempts/2)
failed after hosted macOS jobs were not acquired. Those failures, available
artifact families, complete console archives and exact capacity API responses
remain retained. Neither attempt supplies complete full-CI acceptance.

The following candidate orders the unchanged full Python matrix after the
complete SQLite matrix and the Apple object-prefix job. This reduces this
workflow's possible simultaneous macOS runner requests from four to two. All
four Python profiles, fourteen runtime jobs, runner architectures, test commands
and final acceptance predicates remain required. The SQLite prerequisite includes
both its Linux and macOS rows. A failed prerequisite remains a final-gate failure;
no partial result is promoted. Provider allocation success and any wall-time
improvement remain unestablished until fresh hosted execution.

This is a scheduling change with its own source qualification requirement.
The earlier revision's local and hosted results do not qualify the new revision.
At that candidate's preparation, main remained at the separately accepted
`091c5676ab2ae2f1f1fcf01946d6b94297657406`.
Behavior/journal selection remains `77ba9c7`, independent assessment remains
UNFILLED and application/core remain NO-GO. Action permission remains NONE.

## Preserved 0415fe46 full-CI failure and ownership handoff candidate

The [first full PR attempt for 0415fe46](https://github.com/edgepillar/ptlc-research/actions/runs/41922504374/attempts/1)
completed with failure. All 17 jobs were accounted for: 14 successes, the failed
Ubuntu/Python 3.11 profile, failed final acceptance, and explicit fast-tier
nonexecution. The original failed profile contains all eight complete shard
streams, with 4,689 reported `ok` outcomes and one `error`. The error occurred
in the resource-store owner-death control when reopening returned `StoreBusy`.
The other three Python jobs succeeded; full-attempt acceptance remains
NOT_ACCEPTED. Nine available artifact families and the complete original
console archive remain retained without reconstruction or repacking.

That control observed a free shared worker slot before attempting the separate
store locks. Slot availability does not establish that both owner locks can be
acquired. The test candidate waits for the actual selected open within a bounded
fixture deadline. An unreleased lock still fails the control. Two added real-lock
controls establish that free capacity can coexist with blocked ownership, that
SQLite and selected work remain untouched while blocked, and that an unreleased
lock reaches an explicit test failure.

The wait exists only in test support. Non-test store, pool, worker and guard code
remain unchanged, including immediate `StoreBusy` before SQLite access and the
absence of automatic observation/recovery retries. Focused controls select only
regular-file fixtures; complete-suite fixture and hosted requirements remain
separate. New source requires fresh local and hosted gates. The original failure
is preserved against its original source and is not qualified by later results.
Behavior/journal selection stays at `77ba9c7`; independent assessment remains
UNFILLED, application/core remain NO-GO, and action permission remains NONE.
