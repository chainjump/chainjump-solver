# Operations and recovery runbook

## Before bidding

1. Confirm that every adopted assumption in [ASSUMPTIONS.md](ASSUMPTIONS.md) is true for this
   deployment. Do not compensate for a violated assumption with an undocumented second process or
   manual phase call.
2. Verify the sibling protocol revision and clean worktree.
3. Reproduce or checksum the reviewed guest artifact.
4. Confirm the configured primary and secondary Ethereum providers are independently operated. The
   solver itself requires them to agree on chain ID, runtime hash, contract reads, canonical blocks,
   simulations, and receipts. Provider hostnames must be distinct and every non-loopback RPC URL
   must use HTTPS. Separately confirm that every provider offers private, MEV-protected
   `eth_sendRawTransaction` submission, including exact-byte retries, with no public-mempool fallback
   or pre-inclusion disclosure outside its protected builder/validator path. A single public endpoint
   invalidates this property.
5. Confirm the one trusted Monero daemon is mainnet and synchronized. Confirm every untrusted relay
   daemon is independently hosted, mainnet, synchronized, and within the configured tip skew.
   Relay failure or excessive skew halts new bids with an error; already committed swaps continue.
6. Confirm authenticated `monero-wallet-rpc` is loopback-only, has account zero open, and is fully
   refreshed. Independently derive and check the configured Ethereum signer and SP1 requester, and
   the wallet-reported account-zero primary address.
7. Confirm wallet unlocked balance, bidder ETH balance, prover balance, fee caps, and deadlines.
8. Start `run`; it executes the mandatory preflight immediately before signing the bid. Use the
   read-only `preflight` command separately only when retaining its JSON as operational evidence.

Do not begin this checklist until every item in `DEPLOYMENT_CHECKLIST.md` is closed. In particular,
the configured contract address/runtime hash and the current guest's measured proof limits cannot
be inferred from the example configuration.

## State phases

Normal progression is:

```text
[transient discovery/pricing/preflight] -> payment_preparing -> payment_prepared
  -> bid_broadcast -> bid_confirmed -> awarded -> payment_relayed -> payment_confirmed
  -> witness_built -> proof_submitting -> proof_requested -> proof_ready
  -> settlement_broadcast -> settled
```

`payment_preparing` contains the complete unrelayed transaction and a logical reservation for its
key images; every wallet freeze may not yet have been verified. `payment_prepared` means all freezes
were verified, but no EVM bid has been signed. A restart discards either uncommitted phase safely and
reconsiders the intent. Proof state retains the stdin URI, every fixed-nonce submission attempt, and
every matching request ID so the runner can reconcile a paid request whose response was lost.

The runner admits up to `policy.maximum_concurrent_swaps`; the example selects four. Existing
commitments all receive workers if the operator later lowers the limit. Committed swaps are selected
before transient auction candidates, then by earliest settlement deadline.

Discovery supplies each transient worker with the canonical creation block and derived auction-end
timestamp. Every retry checks that timestamp before `getSwap`, pricing, or preflight. A candidate
which never persisted a bid therefore exits and releases its worker slot at auction end even when the
user has already called `expire()` and deleted the live contract record.

Each admitted swap has an asynchronous worker. Shared-resource ordering prevents overlap in wallet
coin selection/freeze/relay, an ambiguous paid proof submission, or EVM nonce use; block, qualifying
PoW, and known-proof waits remain concurrent. `awarded` payment relays are earliest-deadline first
and outrank uncommitted reservation cleanup, wallet reconciliation, and fresh payment construction.
Timing admission reserves one common Monero/proof path plus one serialized EVM confirmation budget
per configured slot. The example's four-swap derived reserve is 3,420 seconds inside its
independently selected 7,200-second minimum window.

Do not size the limit from aggregate unlocked balance. Before every bid, the wallet constructs the
exact unrelayed payment under a process-wide gate; the solver independently parses its input key
images, journals them, freezes them, and verifies the freezes. Every existing logical freeze is
replayed before later coin selection. Thus a single mature 10 XMR output may numerically cover two
4 XMR amounts, but the first candidate freezes it and the second transfer fails before its bid is
signed. The solver never counts its roughly 6 XMR change, which would be unavailable until inclusion
plus ten Monero blocks (roughly 20 target minutes). Fund account zero with enough independent mature
outputs for the configured exposure. Large payments may combine multiple free outputs; the solver
does not impose a per-output payment cap or partition funds into wallet accounts.
The `get_balance(strict = false)` preflight read still excludes height-zero pool spends, but the
solver does not rely on that aggregate value to distinguish independently spendable outputs.

The durable reservation set is authoritative over the dedicated wallet's account-zero freeze
flags. Startup first launches all committed recovery workers, then performs a best-effort
reconciliation. Every fresh bid repeats reconciliation before its balance-gated preflight and again
immediately before coin selection. Each pass re-freezes missing active reservations, thaws frozen,
unspent outputs absent from that set, and calls wallet `store` if it changed anything. Startup
failure therefore cannot delay unrelated proof or settlement recovery, while fresh bidding fails
closed. Before deleting or clearing an unspent reservation, the solver thaws and verifies its inputs
and requires `store` to succeed. On failure it best-effort re-freezes the inputs and retains solver
ownership for retry. Upstream wallet storage uses its own cache-file guarantees; if the wallet cache
becomes unreadable, repair or restore the wallet before new bidding can resume.

All network clients are process-owned and created once at runner startup (the SP1 client set is
created once on first use). Calls through the same client are serialized. A polling worker releases
that client before sleeping, so a swap waiting for a later Ethereum or Monero block, qualifying PoW,
or a proof result does not retain a client lock. Separate Ethereum providers and Monero relay
endpoints have separate locks.

Once a bid is signed, estimated processing/proof durations no longer gate progress. The dedicated
`policy.minimum_seconds_before_payment` cutoff gates pre-bid payment reservation and the first relay
attempt; with the example value, exactly 600 seconds remaining is accepted and 599 is rejected.
Below the cutoff the solver preserves the record, stops all new bidding through its recovery hold,
and refuses to risk XMR even though the bond may be lost. Before the first relay RPC, it durably
records that relay may have started. That ambiguous marker bypasses the cutoff after a crash because
XMR may already have been broadcast; recovery resends/reconciles only the exact stored transaction
until the actual deadline. Once XMR is durably relayed, payment confirmation, proof
submission/recovery, and settlement signing likewise continue until the provider-agreed EVM
timestamp reaches the immutable intent `deadlineTimestamp`. Dependency, identity, proof-validity,
and canonical-chain checks still fail closed and retry.

A pending bid retains its exact frozen Monero inputs and its aggregate ETH/PROVE admission
reservation. Once the canonical award check establishes that it lost, the unspent inputs are durably
thawed before the swap becomes `expired`. Once inclusion is verified, the inputs are already spent,
so the solver immediately records `payment_confirmed` and does not make witness/proof/settlement
depend on thaw or wallet `store`. A stale frozen bit on that spent input cannot reduce usable
capacity. A possibly relayed but unconfirmed terminal transaction stays frozen and preserved in
state; new bids halt rather than risk reusing it.

## Operating modes

- Normal: no recovery hold exists. Healthy discovered intents may be priced and bid while committed
  workers advance.
- Recovery-only: any committed worker error sets `recoveryRequired: true` in durable status. All
  new bids stop, but every committed worker continues retrying. A restart conservatively re-arms
  only phases which may have been interrupted inside an ambiguous prover-submission or EVM
  operation. Uncommitted payment reservations are discarded; ordinary auction, confirmation,
  qualifying-PoW, and known-proof waits resume without creating a recovery hold. A cleanup RPC,
  thaw, verification, or wallet-store failure remains in its owning worker rather than stopping the
  supervisor, and the cleanup yields wallet priority to any `awarded` payment. A persisted error hold
  clears automatically when that swap makes progress.
- Bond-loss halt: a canonically confirmed deadline with this signer still winning, or a
  confirmed `SwapExpired` event whose final accepted bid belongs to this signer, records durable
  `bondLosses` evidence. All new bids remain disabled across restarts and successful work; existing
  commitments continue. Nothing clears the halt automatically. Preserve the state file and
  investigate the recorded swap, block, transaction (when present), and dependencies. Only after a
  fix, stop the runner and explicitly acknowledge each exact loss with `resume-bidding`. Status
  reports the active latch as `newBiddingHaltedForBondLoss`.
- Fatal: state decoding, permissions, trust-domain, signed-transaction, or nonce invariants cannot
  be established, or a worker panics. The process exits so the supervisor alerts the operator. Do
  not edit state to make it start; restore/inspect the durable file and correct the trust boundary.

The state file uses one strict schema. Completed records are removed after any signed EVM nonce has
a canonical receipt, while bond-loss evidence remains durable. The next EVM nonce is stored
separately from swap history. Saves and opens enforce a 16 MiB limit; a failed save leaves the
preceding valid file and the shared in-memory snapshot unchanged.

The autonomous runner writes sensitive files below `<state-file>.artifacts/`. On terminal completion
it removes only that swap's derived witness, SDK proof, and EVM proof paths; startup repeats cleanup
interrupted by a process exit. Each artifact is first written owner-only to its exact `.partial`
path, synced, and then atomically replaces the final path. A retry removes only that exact stale
partial file. It does not scan for orphan ownership,
evict oldest files, or delete unknown files. Before fresh exposure it sums regular files in this
directory. At or above `storage.maximum_artifact_storage_mib`, new bidding stops while committed
recovery continues.

The default example is 1,024 MiB. Set it above the measured worst-case combined artifacts for every
simultaneously active swap and leave additional filesystem headroom. Keep diagnostic output outside
the runner directory; unknown files placed there count toward admission but are never deleted.

For automatic restart, the service must run the same `run` command with the same configuration,
state file, keys, artifact directory, wallet account, and OS user. Prefer absolute paths. If any
configured path is relative, set a fixed systemd `WorkingDirectory`. Put the persistent filesystem
mount ahead of the service and do not allow an old and replacement solver process to overlap. A
short host restart then resumes every durable active swap automatically; elapsed chain time still
counts against each immutable settlement deadline.

Pricing, exchange, preflight, and pre-bid prover-readiness failures are candidate-admission
failures, not fatal process failures. They stop exposure without delaying a won swap. Conversely,
post-bid provider, wallet, prover, and broadcast errors must be repaired while the runner keeps
retrying; terminating at those phases can lose the bond, payment, or proving credit.

## Award finality and reorganizations

The award step records the number and hash of the canonical block first observed at or after the
auction-end timestamp, waits until that exact block has the configured confirmation depth, and then
checks the live winner and bid-time snapshot. Re-running it revalidates that anchor. The relay path
does the same check immediately before sending the prepared Monero transaction.

If the anchor hash is no longer canonical, stop. Do not edit the state file or relay wallet metadata.
Reconcile the old and new chains through independent Ethereum providers. Changing the configured
confirmation count during an active swap is also rejected because it would change the recorded
finality policy.

## Fail-closed boundaries

Only a boundary with no durable bid commitment can stop indefinitely without risking solver funds.
Pricing health is therefore deliberately absent after a bid becomes durable.

| Boundary | Safe to stop without capital loss? | Required behavior |
| --- | --- | --- |
| Transient intent discovery, pricing, and preflight | Yes | Refuse to sign a bid; retry while continuing all committed swaps. |
| `payment_preparing` and `payment_prepared` | Yes | No bid exists. Thaw every recorded input, remove the uncommitted record, and rerun pricing/preflight before considering the intent again. Cleanup errors retry in this worker and yield wallet priority to awarded relays. |
| `bid_broadcast` and `bid_confirmed` | No | Rebroadcast the exact raw bid and resolve the canonical auction result; it may already have consumed nonce/gas or won. |
| `awarded` | No | Revalidate the award and relay only the pre-bid reserved transaction while at least `minimum_seconds_before_payment` remains. Below it, preserve the record but do not start sending XMR; accept the possible bond loss and keep all new bidding halted. A durable relay-attempt marker means XMR may already be sent and therefore recovers against only the actual deadline. |
| `payment_relayed` through `witness_built` | No | Confirm the payment and build the witness; XMR has already left or is irrevocably committed. |
| `proof_submitting`, `proof_requested`, and `proof_ready` | No | Recover/finish the paid proof and proceed to settlement; stopping can lose both XMR and bond. |
| `settlement_broadcast` | No | Rebroadcast and confirm the exact signed settlement until terminal state. |
| `settled` or `expired` | Yes | No further action is required for that swap. An unacknowledged `expired` winning swap retains the global bond-loss halt. |

Integrity failures after a commitment still fail closed against unsafe new actions—for example, the
solver will not relay under a divergent award or submit an invalid proof. Those are not safe pause
points: alert and repair the dependency while the runner keeps retrying within the deadline. The
pre-payment time cutoff is the deliberate exception: after it is crossed, retrying must never
initiate XMR relay. It does not apply once a relay call may already have started or to an
already-relayed payment.

## Interrupted pre-bid payment reservation

Do not delete or edit state. The running solver retries this phase itself. After a process or host
restart, resume the entire workflow with the same normal command:

```bash
chainjump-solver --config config/solver.toml run
```

If the process dies before the wallet response is journaled, no bid or logical freeze exists. The
`do_not_relay` transaction was never broadcast and can be forgotten. If the response is journaled,
state contains its txid, metadata, raw bytes, `OutProofV2`, and exact independently parsed key
images before the first wallet freeze. `payment_preparing` may therefore mean only some freezes
completed; `payment_prepared` means all were verified.

On restart, because neither phase has a signed EVM bid, the runner acquires the wallet gate, thaws
and verifies every recorded key image, removes the record, and returns the intent to fresh pricing
and preflight. A crash after wallet thaw but before state deletion is safe: state still claims the
reservation, so those key images are frozen again before any other coin selection or are thawed by
the repeated cleanup. If thaw, verification, or wallet `store` fails, this worker retries without
terminating other swap workers. Any committed `awarded` relay takes the wallet turn first. A new
transaction may choose different inputs, decoys, fee, or txid.

Once `bid_broadcast` is durable, recovery never replaces the payment bound to that bid. Relay uses
only the stored metadata/bytes. Confirmation uses the stored `OutProofV2`, so a restart or
wallet-file rollback does not depend on outgoing wallet history or an unflushed transaction-key
cache.

## Stalled payment propagation

The relay step records the trusted Monero tip before its first wallet relay attempt. While the runner
waits for confirmation, it rechecks that daemon. At the first poll where the transaction is still
not included and the trusted tip is at least two blocks beyond that
recorded tip, the solver:

1. checks the trusted daemon once more for inclusion;
2. sends the stored `tx_blob` to every URL in `monero.rebroadcast_daemon_urls` using the official
   `send_raw_transaction` endpoint, but only after checking the provider-agreed EVM timestamp
   immediately before each individual relay call; and
3. requires at least one clear acceptance before recording the first accepting URL and trusted tip.

The confirmation loop also checks the immutable settlement deadline before entering this recovery
path. Reaching the deadline fails closed without propagating the stalled transaction to any
additional daemon.

It never constructs, signs, fee-bumps, or sends a different transaction. Once acceptance is durably
recorded, the attempt is not repeated; a crash or lost response before that record may resend the
same immutable bytes safely.
These propagation-only nodes report heights during new-bid admission, but never supply trusted
blocks, transaction contents, hashes, or difficulty. Their health is not checked by committed-swap
recovery.

## Minimum payment height

Preflight accepts `minPaymentHeight` only when it is no greater than `trusted_tip + 1` and no more
stale than the configured lag bound. A payment can be included at exactly `tip + 1`, so this boundary
does not require waiting. Pre-bid reservation and relay repeat the check. There is no wait or retry path for
anything higher: reject the intent before bidding. If this check fails after an award, stop and
reconcile daemon state or a possible Monero reorganization; do not relay wallet metadata manually.

## Interrupted proof submission

No operator command is required. The runner registers the reviewed program and uploads the exact
stdin before the paid boundary. Immediately before each paid call it durably appends the requester
nonce, local start, deadline, exact base fee, and per-PGU cap. It then signs and sends that protobuf
once. The SP1 SDK 6.3.1 high-level request method is not used because it retries for 120 seconds and
fetches a fresh nonce inside each retry.

The witness may be uploaded as public stdin for the open Succinct prover network. This is an
intentional solver disclosure policy, not a confidentiality property that the Chainjump protocol can
enforce. A prover necessarily receives the witness to execute the guest; private stdin or prover
eligibility restrictions are alternative solver policies and do not change protocol validity.

After a lost response, recovery filters requester history by the exact stdin URI, program vkey,
Groth16 mode, creation window, fixed release cycle/PGU limits, auction period, and the transaction's
requester nonce. It records every match rather than rejecting duplicates. Every
fulfilled candidate is downloaded and checked for exact public values, Groth16 route, and local
proof validity; an invalid candidate is durably rejected and the remaining candidates continue.
`chainjump-prover adopt-request` remains a last-resort diagnostic override, not normal recovery.
The solver does not use the SDK's unbounded artifact download. Status RPC, streamed artifact body,
and bounded bincode decoding share one ten-second timeout; the body and decoder are both capped at
8 MiB. An oversized or malformed fulfilled artifact rejects only that candidate.

If no match is visible and the next nonce is unchanged, the solver waits through a 30-second
visibility grace and records that the attempt created no request. An advanced nonce means a request
may exist, so it remains eligible until its deadline even if history is delayed. A new attempt is
allowed only when every known auction is beyond `auction_timeout_seconds`, every assigned request is
terminal or past its deadline, and no accepted-but-unindexed attempt can still finish in time. Old
requests are not canceled; a late valid proof can still win the local race. Three requests which
exist or may exist is the absolute per-swap maximum. A precommit proven not to have reached the
network is replaced by the next precommit and does not consume that quota. Only one unresolved paid
response exists in the requester domain, while known request IDs are polled concurrently. Different
swaps are polled only when recovering pre-existing commitments.

Three configured request-timeout windows plus at least 60 seconds for local work must fit inside
`proof_latency_seconds`; the example reserves 1,860 seconds total for three possible 600-second
windows and local verification. The auction timeout must fit within one request timeout. Re-measure
current cycle and PGU requirements before funding the requester.

The same requester/program/quote path is checked live immediately before every new autonomous bid.
The slow read never holds the state mutex. A process-local Ethereum async gate then refreshes
the balance and revalidates aggregate admission, requiring it to cover three configured maximum
request costs for the new bid and every existing swap which can still need a proof, plus
`proof.requester_balance_cushion_prove`. The cushion must be at
least one additional `proof.maximum_total_cost_prove` request. The price cap is configured as whole
`proof.maximum_price_per_billion_pgu_prove`; internal SP1 base units are not operator inputs. No
cached readiness result can authorize exposure. The irreversible request signs the exact base fee
and per-PGU cap which passed the total-cost check instead of allowing the SDK to refresh either
value. These are
logical reservations derived from durable phases; SP1 does not lock funds for requests which have
not yet been submitted. The guarantee therefore assumes the requester key and balance have no
external user. A submitted request is conservatively counted until its locally verified proof is
durable, even if its cost has already left the live balance. This may block harmless new bids, but it
cannot underreserve them. This reduces—but cannot eliminate—the risk that prover availability or
market pricing changes after an auction commitment. After a bid, prover failure is retried and never
used as a reason to abandon settlement.

## EVM ambiguity

The raw transaction and its Keccak hash are already in state. Every retry offers those identical
bytes to every configured provider and requires at least one to accept or retrieve the exact hash;
integrity reads and receipts still require provider agreement. The running solver retries
automatically, and restarting `run` does the same. Do not replace the nonce until the operator
has accounted for the persisted transaction and its canonical receipt.

If an auction becomes canonically terminal while its durable bid is still only `bid_broadcast`, the
runner does not discard that transaction or release its nonce. It rebroadcasts the exact bytes and
waits for a canonical receipt. The call may revert because the auction is closed; that receipt is
accepted only as proof that the nonce was consumed, after which the swap may become terminal.

The Ethereum signer is a dedicated nonce domain. State validates every raw envelope's recovered
signer, chain, contract, calldata, hash, and contiguous nonce sequence. The first transaction in a
new state domain uses the account nonce from provider-agreed confirmed state at the common block.
After that, the durable local high-water mark assigns each nonce; provider mempools may legitimately
differ and are not polled for agreement. Never send from this EOA outside the solver. If that
assumption is violated, stop the solver and investigate; it will not skip or repair the sequence
automatically.

## Deadline loss

At `block.timestamp >= deadlineTimestamp`, settlement is invalid. Do not spend proving credits for
a proof that cannot be included. The contract's permissionless `expire` path transfers the
principal and bond to the user; the solver has no recovery claim.

The runner treats the bond as lost as soon as an exact provider-agreed deadline block reaches the
configured confirmation depth while the configured signer remains the live winner. It also
reconstructs deleted swap state from provider-agreed `SwapExpired` and `BestBidChanged` logs, waits
for the terminal block's confirmation depth, and compares the final bidder with the configured
signer. Either form of evidence is written atomically with the swap's terminal state. The resulting
bid halt is separate from `recoveryRequired`, is reported by `status`, survives restart, and cannot
be cleared by later successful recovery.

## Resuming bidding after an investigated loss

Do not delete the loss, edit the JSON state, or initialize a new state file. Those actions discard
the evidence and can also discard nonce, payment, and proof recovery history. First investigate the
recorded block and transaction, correct the root cause, and let every other committed swap continue
to a terminal state. Then stop the autonomous runner and inspect the exact loss:

```bash
chainjump-solver --config config/solver.toml status 0xSWAP_ID
```

With the runner stopped, acknowledge that one loss:

```bash
chainjump-solver --config config/solver.toml \
  resume-bidding --acknowledge-loss 0xSWAP_ID
```

The one-process deployment rule requires the runner to remain stopped for this command. It requires
an exact recorded loss, atomically adds `acknowledged_at_unix_seconds`, and never removes or changes
the canonical evidence. Repeating it is idempotent and retains the first timestamp. If multiple
losses are recorded, run it once for each swap; its JSON report keeps `bondLossHaltActive: true`
until none remain. `newBiddingAllowed` can still be false if a committed-swap recovery hold exists.

Restart normal operation only after the report shows no unacknowledged losses:

```bash
chainjump-solver --config config/solver.toml run
```

An acknowledged historical loss remains visible in every later `status` result. Any newly
confirmed loss creates a new unacknowledged record and immediately halts fresh bidding again.
