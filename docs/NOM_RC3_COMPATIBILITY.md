# go-zenon 0.0.11-rc3 compatibility

The release-candidate selection is [`d44923bb3407adb8fe7649d33e6b4e47af861cd7`](https://github.com/zenon-network/go-zenon/commit/d44923bb3407adb8fe7649d33e6b4e47af861cd7)
on `release/0.0.11-rc3`. The separately observed `dev` revision was
[`e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254`](https://github.com/zenon-network/go-zenon/commit/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254).
The release-candidate module declares Go 1.23 in its
[`go.mod`](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/go.mod).
The Go executable and its version are separate execution evidence.

| Evidence | Status |
| --- | --- |
| Candidate ref and selected PTLC source behavior | Checked at the immutable revision |
| ABI selector derivation | Six SHA3-256 selectors independently recomputed |
| Upstream Go package execution and original CI log | 45 package passes observed at the selected revision |
| Independent reference-corpus execution against RC3 | NOT RUN |
| Live activation, settlement, signer and client recovery | NOT ESTABLISHED |
| Application and core release readiness | NO-GO |

## ABI and authorization

The [method table](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L19-L63)
and [selector rule](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/abi/method.go#L18-L35)
yield these first four bytes of SHA3-256 of each ASCII signature.

| Signature | Selector (hex) |
| --- | --- |
| `Create(int64,uint8,bytes,address)` | `22cec8ee` |
| `Unlock(hash,bytes)` | `d33791d3` |
| `ProxyUnlock(hash,address,bytes)` | `8bffc216` |
| `Reclaim(hash)` | `7e003c8d` |
| `CreateWithReclaimLock(int64,uint8,bytes,address,uint8,bytes)` | `589d760a` |
| `ReclaimWithSignature(hash,bytes)` | `985e594e` |

- The [unlock message](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L383-L398)
  hashes the domain `zenon-ptlc-unlock:v1`, chain ID, contract, point type,
  entry ID and destination. The 101-byte preimage applies to signature
  witnesses. The type 2 scalar path enforces the retained fixed destination
  in [contract validation](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L118-L130).
- The [reclaim message](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L307-L342)
  hashes entry terms and the reclaim point type. It omits the entry ID and the
  reclaim point bytes. The [verifier](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L201-L225)
  uses the stored reclaim key. Reusing both terms and key can reuse the
  signature across entries. A future client must require a fresh reclaim lock
  for each swap. The existing [reclaim corpus](NOM_DEV_AC16BFD.md) selects a
  separate source revision.
- [Ed25519 point admission](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L51-L59)
  decodes the point and refuses the identity after multiplication by the
  cofactor. Canonical byte admission is unproven by this check. The selected
  [decoder](https://github.com/FiloSottile/edwards25519/blob/v1.1.0/edwards25519.go#L129-L143)
  permits noncanonical encodings. Keep point admission, signature validation
  and future cross-curve policy as distinct requirements.

## Observations and expiry

Create and unlock refuse the expiry equality boundary. Reclaim permits
equality subject to its other checks. The upstream
[delayed-receive test source](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/zenon/mock/ptlc_delayed_receive_test.go#L43-L49)
selects the send-confirming momentum and tests refusal of a later
acknowledgement. The maintained client must retain a verified early witness
without counting a confirming send as successful contract execution or payout.

The [PTLC RPC implementation](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/embedded/ptlc.go)
reads the contract frontier through `embedded.ptlc.getById` and
`embedded.ptlc.getReclaimLockById`. A missing entry or lock does not prove which
transition occurred. A recovery observer needs the bound send, receive and
payout evidence separately.

## Upstream execution and open acceptance

The [upstream release-branch push run](https://github.com/zenon-network/go-zenon/actions/runs/45995819459/attempts/1)
selects this exact commit. Its [Test job](https://github.com/zenon-network/go-zenon/actions/runs/45995819459/job/140494877224)
ran `go test -failfast -p 1 ./...` with Go 1.23.12 on Linux AMD64. The original
job log had 32,904 bytes with SHA-256
`e4ff77c599188978e6e3ef2b9e5b3884bcb4af5a7bdee5a075e802c714f7c6d3`.
It recorded 45 package passes with elapsed times, including definition,
implementation, embedded, embedded tests, mock and embedded RPC. This is
upstream package evidence with no individual-case trace or independent
comparison to the reference corpus.

Run the selected reference-corpus vectors against the exact candidate with
an explicitly pinned toolchain and offline dependencies. Retain the original
Go test JSON and actual exit/completeness record. Check method and message
vectors, invalid encoding refusal, fixed recipient and expiry transitions,
delayed receive and same-terms reclaim as distinct cases. A final release
revision requires its own comparison and execution record. Research tests never
establish the configured
[spork](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/types/spork.go#L9-L10)
as active on a live network.
