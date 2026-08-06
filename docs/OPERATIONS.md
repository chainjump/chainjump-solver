# Operations and recovery runbook

## Before bidding

1. Verify the sibling protocol revision and clean worktree.
2. Reproduce or checksum the reviewed guest artifact.
3. Confirm the configured primary and secondary Ethereum providers are independently operated. The
   solver itself requires them to agree on chain ID, runtime hash, contract reads, canonical blocks,
   simulations, and receipts. Provider hostnames must be distinct and every non-loopback RPC URL
   must use HTTPS.
4. Confirm every Monero daemon is independently operated, mainnet, synchronized, and within the
   configured tip skew. Quorum daemon hostnames must be distinct.
5. Confirm authenticated `monero-wallet-rpc` is loopback-only, has the expected configured account
   open, and is fully refreshed. Independently derive and check the configured Ethereum signer,
   Monero primary address, and SP1 requester address.
6. Confirm wallet unlocked balance, bidder ETH balance, prover balance, fee caps, and deadlines.
7. Start `run`; it executes the mandatory preflight immediately before signing the bid. Use the
   read-only `preflight` command separately only when retaining its JSON as operational evidence.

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

`payment_preparing` is a durable retry marker for an unrelayed wallet call. `proof_submitting`
records the dedicated requester nonce and local submission time so the runner can automatically
reconcile a paid remote request even when its response is lost.

The runner starts one worker per active swap. The earliest outstanding settlement deadline owns the
serialized wallet/prover/settlement path until it completes; a durable operation already in
progress is recovered first. EVM signing allocates contiguous nonces, confirms the lowest durable
nonce before signing another transaction, and prioritizes proof-ready settlements over fresh bids.
Independent discovery and canonical confirmation can continue concurrently. Multiple wins
therefore queue instead of being rejected. Before a new bid is signed, a conservative serial
schedule assumes every signed bid wins and gives every unresolved obligation one complete
`policy.per_swap_processing_seconds` slot. For equal deadlines, admission therefore requires the
resulting swap count multiplied by this duration to fit; for differing deadlines, it checks every
cumulative slot in earliest-deadline order. The configured duration must contain payment
propagation, complete proof, EVM, and safety reserves. It is admission accounting only.

Once a bid is signed, estimated processing/proof durations no longer gate progress: payment
preparation/relay, payment confirmation, proof submission/recovery, and settlement signing continue
until the provider-agreed EVM timestamp reaches the immutable intent `deadlineTimestamp`.
Dependency, price-cap, identity, proof-validity, and canonical-chain checks still fail closed and
retry; only estimated elapsed time is ignored.

A pending bid remains part of the aggregate XMR, ETH, and PROVE admission reservation. Once the
canonical award check establishes that it lost, the swap becomes `expired` and all prospective
reservations for it are released automatically.

## Operating modes

- Normal: no recovery hold exists. Healthy observed intents may be priced and bid while committed
  workers advance.
- Recovery-only: any committed worker error sets `recoveryRequired: true` in durable status. All
  new bids stop, but every committed worker continues retrying. A restart conservatively re-arms
  the hold for existing commitments; it clears automatically as each recovery makes progress.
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
Pricing health is therefore deliberately absent from every phase after `observed`.

| Boundary | Safe to stop without capital loss? | Required behavior |
| --- | --- | --- |
| Intent discovery and `observed` pricing/preflight | Yes | Refuse to sign a bid; retry while continuing all committed swaps. |
| `bid_broadcast` and `bid_confirmed` | No | Rebroadcast the exact raw bid and resolve the canonical auction result; it may already have consumed nonce/gas or won. |
| `awarded`, `payment_preparing`, and `payment_prepared` | No | Continue award revalidation and payment preparation/relay; the bond and expected execution are exposed. |
| `payment_relayed` through `witness_built` | No | Confirm the payment and build the witness; XMR has already left or is irrevocably committed. |
| `proof_submitting`, `proof_requested`, and `proof_ready` | No | Recover/finish the paid proof and proceed to settlement; stopping can lose both XMR and bond. |
| `settlement_broadcast` | No | Rebroadcast and confirm the exact signed settlement until terminal state. |
| `settled` or `expired` | Yes | No further action is required for that swap. An unacknowledged `expired` winning swap retains the global bond-loss halt. |

Integrity failures after a commitment still fail closed against unsafe new actions—for example, the
solver will not relay under a divergent award or submit an invalid proof. Those are not safe pause
points: alert and repair the dependency while the runner keeps retrying within the deadline.

## Interrupted payment creation

Do not delete or edit state. The running solver retries this phase itself. After a process or host
restart, resume the entire workflow with the same normal command:

```bash
chainjump-solver --config config/solver.toml run
```

The solver recognizes `payment_preparing`, repeats every live award, deadline, height, fee, txid,
and raw-byte check, and asks the official wallet to construct a replacement with
`do_not_relay = true`. The original call did not invoke the wallet commit path, so it was not
broadcast, was not entered into unconfirmed wallet history, and did not mark its selected outputs
spent. If its response was lost, no retained transaction exists to relay.

The replacement need not have the same inputs, decoys, fee, or txid. The solver durably records the
successful response before relay can use it. Once relay may have started, recovery never
constructs a replacement: it checks the stored txid and resends only the stored transaction bytes.

## Stalled payment propagation

The relay step records the quorum-backed common Monero tip before its first wallet relay attempt.
While the runner waits for confirmation, it rechecks the trusted daemon quorum. At the first poll
where the transaction is still not included and the common tip is at least two blocks beyond that
recorded tip, the solver:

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

No operator command is required. Before submission, the runner ensures that the reviewed program is
registered, then durably records the dedicated requester's nonce and the local start time. If the
request ID was recorded, it resumes that ID. If the submit response was lost, it filters requester
history by the program vkey, Groth16 mode, creation window, cycle/PGU limits, auction period, and
price cap. A match is recorded and resumed automatically.

If no match is visible and the nonce is unchanged, the solver waits through a 30-second visibility
grace period before trying again. If the nonce advanced, it keeps searching rather than submitting
another paid request. This makes a dedicated prover requester identity mandatory: do not use its key
with another solver state file, command, or external process. `chainjump-prover adopt-request`
remains a last-resort diagnostic override, not part of normal recovery. The state machine serializes
paid requests and will not start one swap's request while another swap remains in
`proof_submitting` or `proof_requested`.

The configured request timeout must leave at least 60 seconds of the proof latency for local steps,
and the auction timeout must fit within that request timeout. `proof_latency_seconds` covers the
complete payment-confirmed through locally-verified-proof path, including witness construction,
setup, request, download, and verification; the example reserves 300 seconds total and 240 seconds
for the paid request. A timeout is a maximum exposure window, not a prediction that proof
fulfillment will succeed. Re-measure current cycle and PGU requirements before funding the
requester.

The same requester/program/quote path is checked live immediately before every new autonomous bid.
The slow read never holds the global state lock; the subsequent locked aggregate admission requires
that balance to cover the configured maximum request cost for the new bid and every existing swap
which can still need a proof, plus `proof.requester_balance_cushion_prove`. The cushion must be at
least one additional `proof.maximum_total_cost_prove` request. The price cap is configured as whole
`proof.maximum_price_per_billion_pgu_prove`; internal SP1 base units are not operator inputs. No
cached readiness result can authorize exposure. These are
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
accounts for pending/mempool divergence and records the new raw transaction safely.

The Ethereum signer is a dedicated nonce domain. State validates every raw envelope's recovered
signer, chain, contract, calldata, hash, and contiguous nonce sequence. The first transaction
requires every provider to agree on the account's live pending nonce; after that, a pending nonce
from any provider above the next durable nonce is treated as unexplained external use and no new
transaction is signed.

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

The command acquires the same lifetime instance guard as `run`, so it fails if the runner is still
active. It requires an exact recorded loss, atomically adds `acknowledged_at_unix_seconds`, and never
removes or changes the canonical evidence. Repeating it is idempotent and retains the first
timestamp. If multiple losses are recorded, run it once for each swap; its JSON report keeps
`bondLossHaltActive: true` until none remain. `newBiddingAllowed` can still be false if a separate
committed-swap recovery hold exists.

Restart normal operation only after the report shows no unacknowledged losses:

```bash
chainjump-solver --config config/solver.toml run
```

An acknowledged historical loss remains visible in every later `status` result. Any newly
confirmed loss creates a new unacknowledged record and immediately halts fresh bidding again.
