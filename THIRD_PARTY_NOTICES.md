# Third-party notices

The project license covers original contributions. The public data and external dependencies identified below retain their own terms. No upstream project, standards body or contributor endorses this research.

This source repository does not vendor dependency source or distribute compiled binaries. The dependency inventory below identifies direct packages and relevant embedded-code boundaries; it is not a complete notice bundle for a future binary release. Such a release must preserve the notices required by its actual dependency and target selection.

## Public data included in the repository

### go-zenon receive qualification probes

The following qualification probes adapt the mock harness from
[go-zenon commit 85c3979](https://github.com/zenon-network/go-zenon/tree/85c39796fa5ab6fb5ca16e61af34b6616f0ceafe).
They retain **GPL-3.0-only** terms under their SPDX headers. The
[upstream license text](licenses/GPL-3.0-go-zenon.txt) accompanies the probes.
The notices describe the source attribution and project modifications.

| Probe | Attribution |
| --- | --- |
| `compatibility/nom_receive_commit_test.go.txt` | [Receive commit notice](docs/NOM_RECEIVE_COMMIT_NOTICE.md) |
| `compatibility/nom_receive_credit_test.go.txt` | [Receive credit notice](docs/NOM_RECEIVE_CREDIT_NOTICE.md) |
| `compatibility/nom_receive_point_types_test.go.txt` | [Receive point types notice](docs/NOM_RECEIVE_POINT_TYPES_NOTICE.md) |
| `compatibility/nom_receive_sequencing_test.go.txt` | [Receive sequencing notice](docs/NOM_RECEIVE_SEQUENCING_NOTICE.md) |

### BIP340 verification vectors

`tests/fixtures/bip340_public_vectors.json` contains the public verification fields from all 19 rows of the [official CSV](https://github.com/bitcoin/bips/blob/927b6de9915c9262615a6399de51b200f81e5aa4/bip-0340/test-vectors.csv) at Bitcoin BIPs commit `927b6de9915c9262615a6399de51b200f81e5aa4`. The JSON records the source URL and original CSV SHA-256. The secret-key and auxiliary-randomness columns are omitted; the public verification values and expected results are retained.

The BIP340 authors are Pieter Wuille, Jonas Nick and Tim Ruffing. The [test-vector licensing paragraph](https://github.com/bitcoin/bips/blob/927b6de9915c9262615a6399de51b200f81e5aa4/bip-0340.mediawiki#test-vectors-and-reference-code) offers BSD-2-Clause, MIT or CC0-1.0. This fixture uses **CC0-1.0**, not the project MIT license. See the [CC0 1.0 legal text](https://creativecommons.org/publicdomain/zero/1.0/legalcode.en). No BIP reference implementation is included.

### RFC 8032 verification example

The `rfc8032_test_1` object in `tests/fixtures/demo_scalar_exposure.json` reproduces the public key, empty message and signature from [RFC 8032 section 7.1, TEST 1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1). The private test seed is omitted. RFC 8032 was published in January 2017 in the IRTF stream and identifies S. Josefsson and I. Liusvaara as its authors.

These values retain the **IETF Trust Legal Provisions applicable to the IRTF stream**, rather than the project MIT license. The [2015 provisions](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/) extend reuse and modification permissions through sections 8(c) and 3(a). Section 8(g) excludes the separate section 4 BSD code-component license for IRTF documents; this notice therefore does not label the vector BSD-licensed.

The RFC's copyright and license notice is retained here:

> Copyright (c) 2017 IETF Trust and the persons identified as the document authors. All rights reserved.
>
> This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (http://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

The applicable disclaimer in section 7(a) of the Trust Legal Provisions is:

> ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE INTERNET SOCIETY, THE IETF TRUST, THE INTERNET ENGINEERING TASK FORCE AND ANY APPLICABLE MANAGERS OF ALTERNATE STREAM DOCUMENTS, AS DEFINED IN SECTION 8 BELOW, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

The local variable-time algebra regression is a test-only implementation of the published mathematical relations. It does not include the RFC's Python implementation or the inspected demo's source.

### Locally generated public fixtures

`qualification/fixtures/completed_signatures.json`, `qualification/fixtures/bitcoin_transactions.json`, `qualification/fixtures/nonce_rounds.json` and `qualification/fixtures/authentication.json` are synthetic outputs generated by the local qualification tests through the pinned libraries. `tests/fixtures/session_terms.json` incorporates their public fields with fictional session terms. These are distinct from the two upstream verification datasets above. Their generation does not establish security, chain funding or permission to use the public test inputs with funds.

`qualification/fixtures/enrollment_signature.json` and the separate
`qualification/fixtures/governor_signature.json` likewise contain local
synthetic public verification outputs through the existing locked library.
`qualification/fixtures/governor_contract.json` is the separately retained
unsigned framing vector. These original project fixtures retain the project MIT
license. Their public synthetic scalar tags occur only in qualification tests,
never as secret-key fields in these fixtures or as production signer material.
No new third-party dataset or dependency source is included by Stage 38.

`qualification/fixtures/current_authority_contract.json` is an original project
MIT framing vector. It retains the existing synthetic public governor packet,
adds synthetic source/checkpoint/challenge pins and includes four explicitly
unauthenticated response claims. Stage 39 introduces no external dataset,
dependency implementation or signing material. Its source and use requirements
are research proposals, not claims about a selected deployed authority service.

Stage 40's `scripts/model_policy_source_use.py`, its tests and source/use
comparison documentation are original project MIT material. They use standard
library facilities and synthetic integer labels only. No third-party source,
dataset, credential, dependency or executable artifact is added. Current policy,
source provisioning, serialized durability and abstract entry are explicit
research premises, not claims about an actual authority implementation.

## External qualification dependencies

The [Rust manifest](qualification/Cargo.toml), [Rust lockfile](qualification/Cargo.lock), [core-verifier Go module](qualification-go/go.mod) and [Bitcoin Go module](qualification-bitcoin-go/go.mod) record the dependency selections. The corresponding Go checksum files cover downloaded module contents. Dependency source is obtained separately in an ignored cache.

| Direct dependency | Pinned version or revision | Upstream terms and source |
| --- | --- | --- |
| `musig2` | 0.4.1, `5a09b1197b1b5c621a5a9abc60fa95fa84a1da30` | [Unlicense](https://github.com/conduition/musig2/blob/5a09b1197b1b5c621a5a9abc60fa95fa84a1da30/LICENSE) |
| `schnorr_fun` | 0.13.0, `74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce` | [0BSD](https://github.com/LLFourn/secp256kfun/blob/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce/schnorr_fun/LICENSE); see embedded-code exception below |
| `bitcoin` | 0.32.7 | [CC0-1.0](https://github.com/rust-bitcoin/rust-bitcoin/blob/8aec2406262924220321751deb926b53cc9128d5/LICENSE); source release revision `8aec2406262924220321751deb926b53cc9128d5` |
| `sha2` | 0.10.9 | [MIT](https://docs.rs/crate/sha2/0.10.9/source/LICENSE-MIT) OR [Apache-2.0](https://docs.rs/crate/sha2/0.10.9/source/LICENSE-APACHE) |
| `serde_json` | 1.0.151 in the lockfile | [MIT](https://docs.rs/crate/serde_json/1.0.151/source/LICENSE-MIT) OR [Apache-2.0](https://docs.rs/crate/serde_json/1.0.151/source/LICENSE-APACHE) |
| `btcd` | 0.25.0 | [ISC](https://github.com/btcsuite/btcd/blob/e764c170e6a9ec55bc5882b2d2a3302276988a77/LICENSE); source release revision `e764c170e6a9ec55bc5882b2d2a3302276988a77` |
| `btcd/btcec/v2` | 2.3.2 and 2.3.5 in separate modules | ISC; [2.3.2 source license](https://github.com/btcsuite/btcd/blob/4350859a7b9f7d744c1ee717e60cd29e466e2a25/btcec/LICENSE), [2.3.5 package license](https://pkg.go.dev/github.com/btcsuite/btcd/btcec/v2@v2.3.5?tab=licenses) |
| `btcd/btcutil` | 1.1.5 | [ISC](https://pkg.go.dev/github.com/btcsuite/btcd/btcutil@v1.1.5?tab=licenses) |
| `btcd/chaincfg/chainhash` | 1.1.0 directly in the Bitcoin module; 1.0.1 transitively in the core-verifier module | [ISC, 1.1.0](https://pkg.go.dev/github.com/btcsuite/btcd/chaincfg/chainhash@v1.1.0?tab=licenses), [ISC, 1.0.1](https://pkg.go.dev/github.com/btcsuite/btcd/chaincfg/chainhash@v1.0.1?tab=licenses) |
| `golang.org/x/crypto` | 0.1.0 directly in the core-verifier module; 0.25.0 transitively in the Bitcoin module | [BSD-3-Clause, 0.1.0](https://pkg.go.dev/golang.org/x/crypto@v0.1.0?tab=licenses), [BSD-3-Clause, 0.25.0](https://pkg.go.dev/golang.org/x/crypto@v0.25.0?tab=licenses) |

The exact registry checksum for `bitcoin` 0.32.7 is recorded in `Cargo.lock`. Its upstream source-revision link is provenance, not a byte-for-byte comparison of the published crate against the Git tree. The same distinction applies to upstream release references generally.

### Embedded and transitive dependency boundaries

The `secp256kfun` arithmetic dependency includes separately licensed code in its [vendor directory](https://github.com/LLFourn/secp256kfun/tree/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce/secp256kfun/src/vendor), with [MIT](https://github.com/LLFourn/secp256kfun/blob/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce/secp256kfun/src/vendor/LICENSE-MIT) and [Apache-2.0](https://github.com/LLFourn/secp256kfun/blob/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce/secp256kfun/src/vendor/LICENSE-APACHE) notices. Its package-level 0BSD declaration does not replace those notices.

The Rust `secp256k1-sys` packages include C `libsecp256k1` source with its own MIT notice. The Rust packages' CC0 declarations do not relicense that embedded C source. Other relevant lockfile terms include MITNFA for `hex_lit`, BSD-3-Clause for `subtle` and `subtle-ng`, and an additional Unicode-3.0 requirement for `unicode-ident`. Optional or alternate-target lockfile entries are not evidence that those packages execute in every build.

A future source-vendoring or binary-release process must inspect the exact included packages, keep required copyright/license notices and disclaimers, and comply with any additional notice or attribution terms. This repository currently publishes neither downloaded dependencies nor executable build artifacts.

## Source references without copied implementation

The [evidence inventory](docs/EVIDENCE.md) attributes the pinned Zenon PTLC proposal, the historical scalar-disclosure demo and the Bitcoin specifications. The [transaction graph](docs/TRANSACTION_GRAPH.md) also cites the scriptless-scripts construction and secp256k1-zkp MuSig notes. These are reviewed sources and design references; their implementations are not vendored, relicensed or claimed as original project code. The test harness calls external dependency APIs and keeps the observed contract message rule separate from any claim to implement the Zenon node.

Stage 41's isolated SQLite store, native synthetic actor and tests are original
project MIT code. They reuse the existing project profile decoder and synthetic
unsigned fixture. Python's standard-library driver and the host SQLite runtime
remain external components; no SQLite or Python implementation, dataset or build
script is copied or vendored. [SQLite's copyright statement](https://www.sqlite.org/copyright.html)
places its deliverable code/documentation in the public domain, while some build
scripts have separate terms. This statement and the linked transaction/settings
references were reviewed on 2026-10-05; they are mutable sources. A reported
SQLite version is an observation, not independently reproduced immutable build
provenance. Existing locked cryptographic dependencies are unchanged. See the
[construction and evidence limits](docs/OFFLINE_POLICY_EFFECT_STORE.md).

## Stage 42 source root statement qualification

The original project MIT framing, tests, public fixture and qualification worker
reuse project patterns pinned at parent `8434d5614f2a1c06213d1fe006509691ecc09e0d`
and the existing locked Rust Bitcoin/libsecp256k1 and btcec dependencies. No new
dependency or third-party source/vector is copied. The [pinned BIP340 source and
license record](docs/SOURCE_ROOT_ROLE_QUALIFICATION.md#source-and-reuse-record)
separates specification facts, selected framing and actual execution. Mathematical
compatibility is not custody, trusted source provisioning or independent review.

## Stage 43 administrator command qualification

The new framing, rule, public fixture and tests are original project MIT material,
reusing project patterns at `d2766ffb0fbd5ff8be5d11417c208a4a1e8d5bc2`. The retained
root worker and locked dependencies are unchanged. No upstream implementation or
vectors are copied and no new dependency is added. See the [pinned specification
and reuse record](docs/SOURCE_ADMIN_COMMAND_QUALIFICATION.md#source-and-reuse-record).

## Stage 44 source response signature qualification

The new framing, rule, public fixture and tests are original project MIT material,
reusing project patterns at `586ed7bc0bd74dd82164ff74b7d7ec5e548dac22`. The retained
root/governor workers and locked dependencies are unchanged. No upstream code or
vectors are copied and no new dependency is added. See the [pinned specification
and reuse record](docs/SOURCE_RESPONSE_SIGNATURE_QUALIFICATION.md#source-and-reuse-record).

## Stage 45 local source read ordering

The local snapshot experiment and native synthetic actor/tests are original
project MIT code, reusing unchanged project constructions at
`b4dbd200e185093b5cb0e521f27c749387d5f11d`. Existing test-only SQLite contexts now
use the standard-library closing helper. No dependency, upstream implementation,
passage or test vector is copied. The [pinned CPython documentation reference and
evidence limits](docs/LOCAL_SOURCE_READ_ORDERING.md#sqlite-connection-lifecycle-follow-up)
separate the connection lifecycle contract from local allocation tracking and
hosted Python 3.13 warning observations.

## Stage 46 original-operation read framing

The grammar, unsigned synthetic fixture and tests are original project MIT
material, reusing unchanged project framing/profile/root constructions at
`88527956a163a184dccca28590f6c7491fbb2576`. No third-party source, passage or
vector is copied. Existing cryptographic workers/fixtures, locked dependencies
and workflow are unchanged. See the [reuse record and limits](docs/ORIGINAL_OPERATION_READ_CONTRACT.md#reuse-record-and-remaining-gates).

## Stage 47 historical original-read response signatures

The framing, tagged application prehash, public synthetic fixture and tests are
original project MIT material, reusing project patterns at
`780b351ab4a57e035a8deeedecd8b2637387130e`. No upstream implementation, passage
or vector is copied and no dependency is added. Existing root/profile/grammar
code and locked Rust Bitcoin/libsecp256k1 and btcec notices stay unchanged. See
the [pinned BIP340 source, license and reuse record](docs/ORIGINAL_READ_RESPONSE_SIGNATURE_QUALIFICATION.md#source-and-reuse-record).

## Stage 49 test-only original snapshot signature binding

Harnesses, documentation and public synthetic fixtures are original project MIT
material, reusing unchanged project code at
`38ee5559a1006f0682e3db6370b9912bcc55bade`. Existing signature framing and locked
Rust Bitcoin/libsecp256k1 and btcec license/attribution records remain unchanged.
No third-party source, passage or vector is copied and no dependency is added.
See the [reuse record and remaining gates](docs/ORIGINAL_READ_SNAPSHOT_SIGNATURE_BINDING.md#source-and-reuse-record).
