# Paired NoM upstream observation checks

The [native result](../compatibility/fixtures/nom_paired_upstream_observation_v1.json)
records a finite comparison of release candidate
[`d44923b`](https://github.com/zenon-network/go-zenon/commit/d44923bb3407adb8fe7649d33e6b4e47af861cd7)
and development revision
[`e4d3b59`](https://github.com/zenon-network/go-zenon/commit/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254).
Both source archives reconstructed to their complete pinned Git trees.
Go 1.27.4 on macOS ARM64 passed the same 13 top-level tests and 37 named
cases across five packages on each revision.

The comparison exercised committed account range reads, missing records
inside a committed momentum window, account and momentum decoding, PTLC
message hashes, the pre-reclaim-lock ABI and reclaim-lock storage. Independent
unlock message hash vectors were already incorporated upstream.
[Merged vector contribution](https://github.com/zenon-network/go-zenon/pull/152).

## Fresh-account pool listing

The [synthetic test overlay](../compatibility/nom_pool_observation_test.go.txt)
queries an empty account pool with a counted in-memory committed-state
reader. Both revisions return a non-nil empty list for a fresh address.

| Source | Committed DB lookups | Account managers after the query |
| --- | ---: | ---: |
| RC3 | 2 | 1 |
| Development | 0 | 0 |

The counts describe the internal work behind the same response. A client
can use the empty list to describe the queried pool. Committed inclusion
and disclosure outside the selected replies require further evidence.
[Development pool reader](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/chain/account_pool.go#L1218-L1256).

## Reproduction and scope

Reconstruct the selected source tree, provision an offline Go module file
proxy and use a fresh build cache. Map an unused test path under `chain/`
to the supplied overlay source. Set `PTLC_RESEARCH_POOL_LOOKUPS` and
`PTLC_RESEARCH_POOL_MANAGERS` to the expected counts in the table. Run
`go test -json -count=1 -mod=readonly -vet=off -p=1 -parallel=2
-timeout=180s` with the overlay, the result's package list and an anchored
`-run` expression matching its top-level tests. Check the source again
after the command. The overlay is built in the
[upstream GPL-licensed source tree](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/LICENSE).

The result records the earlier archive projection refusal, each actual
test exit and the hashes of complete original command streams. The scope
leaves native cross-platform reproduction, live NoM execution, canonicality,
finality and independent review open. Application and core remain **NO-GO**.
