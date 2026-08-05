# Operations and recovery runbook

## Before bidding

1. Verify the sibling protocol revision and clean worktree.
2. Reproduce or checksum the reviewed guest artifact.
3. Confirm the Ethereum RPC chain ID, deployed runtime hash, contract address, and immutable getters
   through a second provider. Every non-loopback RPC URL must use HTTPS.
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

`payment_preparing` and `proof_submitting` are deliberate uncertainty barriers. They prevent a
restart from interpreting an absent response as proof that the remote action never occurred.

## Award finality and reorganizations

`confirm-award` records the number and hash of the canonical block first observed at or after the
auction-end timestamp, waits until that exact block has the configured confirmation depth, and then
checks the live winner and bid-time snapshot. Re-running it revalidates that anchor. The relay path
does the same check immediately before sending the prepared Monero transaction, after any wait for
`minPaymentHeight`.

If the anchor hash is no longer canonical, stop. Do not edit the state file or relay wallet metadata.
Reconcile the old and new chains through independent Ethereum providers and treat the prepared
transaction as unrelayed until reviewed. Changing the configured confirmation count during an active
swap is also rejected because it would change the recorded finality policy.

## Interrupted payment creation

Do not delete or edit state first. Inspect the dedicated wallet's outgoing and pending transaction
history, wallet logs, input lock state, and any captured RPC response. If a signed unrelayed
transaction and relay metadata can be recovered, have a reviewer verify its txid, one destination,
amount, `unlock_time`, and swap before adopting it through a reviewed state-recovery procedure. If
it cannot be recovered, explicitly document why creating a replacement cannot cause both
transactions to be relayed.

There is intentionally no automatic reset command.

## Future minimum payment height

It is safe to prepare an unrelayed transaction while the height floor is in the future. The relay
command then polls synchronized mainnet daemons, verifies a common block and difficulty quorum, and
uses the lowest trusted tip. It relays only when `lowest_tip + 1 >= minPaymentHeight`, checking the
EVM deadline on every poll. Do not bypass this wait by relaying wallet metadata manually.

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
