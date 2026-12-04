# Console devnet account evidence for a fixed recipient

The [offline checker](../qualification/nom_console_accounts.py) reads
the exact [console fixture](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/web/tests/fixtures/contract-chain.json)
by size and SHA-256. The fixture remains with its source while redistribution
terms are unverified. Select the original 115,564 bytes with SHA-256
`34ecd936d81475acf7c19508ff24f77c944b3984983bfbc3fd73b2474d88aad9`.

For zero-based contract receive row 5 and its Create in row 3, the checker
recomputes five account hashes. It checks the outer Ed25519 signatures of
the Create, the direct Unlock and the recipient's Receive with OpenSSL.
It checks that the Unlock refers to the signed Create, the contract receive
commits the payout, and the payout matches the signed Create's recipient and
asset. It also checks the confirmation summaries reported in the fixture.
The output excludes addresses, account identifiers, public keys, signatures
and the Unlock witness. Its scope leaves the type-2 witness and contract
execution for separate checks.

Use an OpenSSL installation with Ed25519 verification and an owned scratch
directory for three ephemeral public verification inputs. Run from the
repository root:

```sh
python3 -B -m qualification.nom_console_accounts \
  --scratch "$PTLC_OWNED_SCRATCH" "$PTLC_CONSOLE_FIXTURE"
```

The snapshot reports a common anchor at height 30 on its chain 69 devnet,
Unlock inclusion at 32, payout at 33 and recipient receive at 35. A single
preserved `ledger.getMomentumsByHeight` reply for `[31, 5]`, with the original
request, independently selected anchor and producer keys, can support a
separate historical placement check. The node's query-time `count` may
exceed 35. Preserve the source and custody evidence with any originals.
[Pinned ledger API](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/rpc/api/ledger.go#L538-L579).

The account fixture supplies confirmation summaries. Original signed
momentum placement, contemporaneous frontier observations, canonicality,
finality and independent assessment remain open. Application and core
remain **NO-GO**. [Independent review and archive request](https://github.com/edgepillar/ptlc-research/issues/250#issuecomment-7402040372).
