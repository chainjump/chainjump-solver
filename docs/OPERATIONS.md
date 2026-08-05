# Operations and recovery runbook

## Before bidding

1. Verify the sibling protocol revision and clean worktree.
2. Reproduce or checksum the reviewed guest artifact.
3. Confirm the configured primary and secondary Ethereum providers are independently operated. The
   solver itself requires them to agree on chain ID, runtime hash, contract reads, canonical blocks,
   simulations, and receipts. Every non-loopback RPC URL must use HTTPS.
4. Confirm every Monero daemon is independently operated, mainnet, synchronized, and within the
   configured tip skew.
5. Confirm wallet unlocked balance, bidder ETH balance, prover balance, fee caps, and deadlines.
6. Run `preflight` immediately before `bid`; retain its JSON as operational evidence.

Do not begin this checklist until every item in `DEPLOYMENT_CHECKLIST.md` is closed. In particular,
the configured contract address/runtime hash and the current guest's measured proof limits cannot
be inferred from the example configuration.

## State phases

Normal progression is:

```text
observed -> bid_broadcast -> bid_confirmed -> awarded
  -> payment_preparing -> payment_prepared -> payment_relayed -> payment_confirmed
  -> witness_built -> proof_submitting -> proof_requested -> proof_ready
  -> settlement_broadcast -> settled
```

`payment_preparing` is a durable retry marker for an unrelayed wallet call. `proof_submitting` is an
uncertainty barrier because a paid remote request may exist even when its response is lost.

## Award finality and reorganizations

`confirm-award` records the number and hash of the canonical block first observed at or after the
auction-end timestamp, waits until that exact block has the configured confirmation depth, and then
checks the live winner and bid-time snapshot. Re-running it revalidates that anchor. The relay path
does the same check immediately before sending the prepared Monero transaction.

If the anchor hash is no longer canonical, stop. Do not edit the state file or relay wallet metadata.
Reconcile the old and new chains through independent Ethereum providers. Changing the configured
confirmation count during an active swap is also rejected because it would change the recorded
finality policy.

## Interrupted payment creation

Do not delete or edit state. Re-run the normal preparation command:

```bash
chainjump-solver --config config/solver.toml \
  prepare-payment "$SWAP_ID"
```

The solver recognizes `payment_preparing`, repeats every live award, deadline, height, fee, txid,
and raw-byte check, and asks the official wallet to construct a replacement with
`do_not_relay = true`. The original call did not invoke the wallet commit path, so it was not
broadcast, was not entered into unconfirmed wallet history, and did not mark its selected outputs
spent. If its response was lost, no retained transaction exists to relay.

The replacement need not have the same inputs, decoys, fee, or txid. The solver durably records the
successful response before `relay-payment` can use it. Once relay may have started, recovery never
constructs a replacement: it checks the stored txid and resends only the stored transaction bytes.

## Stalled payment propagation

`relay-payment` records the quorum-backed common Monero tip before its first wallet relay attempt.
While `confirm-payment` waits, it rechecks the trusted daemon quorum. At the first poll where the
transaction is still not included and the common tip is at least two blocks beyond that recorded
tip, the solver:

1. checks the trusted primary once more for inclusion;
2. deterministically selects one URL from `monero.rebroadcast_daemon_urls` using the txid;
3. persists that exact URL before making the request; and
4. sends the stored `tx_blob` to that daemon's official `send_raw_transaction` endpoint with daemon
   sanity checks enabled.

It never constructs, signs, fee-bumps, or sends a different transaction. It never selects a second
node after a restart. An ambiguous response is accepted only if the selected node subsequently
returns the exact precommitted txid from its pool or chain. Once acceptance is durably recorded, the
attempt is not repeated; a crash before that record may resend the same bytes to the same node.
These propagation-only nodes do not vote on tips, blocks, transaction contents, or difficulty.

## Minimum payment height

Preflight accepts `minPaymentHeight` only when it is no greater than `common_tip + 1` and no more
stale than the configured lag bound. A payment can be included at exactly `tip + 1`, so this boundary
does not require waiting. Preparation and relay repeat the check. There is no wait or retry path for
anything higher: reject the intent before bidding. If this check fails after an award, stop and
reconcile daemon state or a possible Monero reorganization; do not relay wallet metadata manually.

## Interrupted proof submission

Look up requests made by the configured requester address. Match program vkey, creation time,
proof mode, cycle/PGU limits, and request cost. Once the unique existing ID is established:

```bash
chainjump-prover --config config/solver.toml \
  adopt-request "$SWAP_ID" "$REQUEST_ID"
chainjump-prover --config config/solver.toml \
  resume "$SWAP_ID" --sdk-proof "$SDK_PATH" --evm-proof "$EVM_PATH"
```

`resume` downloads and verifies; it does not submit.

The configured request timeout may not exceed the proof latency reserved by solver policy, and the
auction timeout must fit within that request timeout. A timeout is a maximum exposure window, not a
prediction that proof fulfillment will succeed. Re-measure current cycle and PGU requirements
before funding the requester.

## EVM ambiguity

The raw transaction and its Keccak hash are already in state. Query that exact hash and the sender's
nonce through multiple providers. Re-running the same command rebroadcasts identical bytes. Do not
replace the nonce until a reviewer accounts for pending/mempool divergence and records the new raw
transaction safely.

## Deadline loss

At `block.timestamp >= deadlineTimestamp`, settlement is invalid. Do not spend proving credits for
a proof that cannot be included. The contract's permissionless `expire` path transfers the
principal and bond to the user; the solver has no recovery claim.
