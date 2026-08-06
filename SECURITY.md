# Solver security model

This software controls an Ethereum bond, an XMR-spending wallet, and a paid proving account. Treat
the host as a high-value signing system. The protocol remains the research construction described
in `../chainjump/SPECIFICATION.md`; a correct solver does not strengthen its certificate into
canonical-chain validation.

Do not deploy with real funds until every gate in
[docs/DEPLOYMENT_CHECKLIST.md](docs/DEPLOYMENT_CHECKLIST.md) is independently signed off. In
particular, historical gateway evidence for another vkey does not validate the current guest.

## Irreversible actions

The state file is an operational safety boundary. Keep it on durable local storage, back it up, and
never run two independently configured instances for the same bidder/deployment. An adjacent
lifetime lock rejects a second autonomous runner and state-mutating diagnostic processes sharing
the file. Separate short cross-process locks serialize Monero payment calls and paid prover-request
calls, while state locks serialize durable updates and signer nonce allocation.

- EVM transactions are locally signed and durably recorded before broadcast. A retry sends the
  identical raw envelope. State validation recovers the signer and rejects a wrong chain,
  contract, swap/payment calldata binding, hash, duplicate nonce, or nonce gap. The first raw
  transaction may start at the dedicated account's live pending nonce; later unexplained external
  nonce advances stop signing.
- Auction finality is bound to the exact number and hash of an auction-closed canonical block. Its
  configured confirmation depth and live award are rechecked immediately before Monero relay, so a
  deep EVM reorganization fails before the irreversible payment.
- Integrity-critical Ethereum reads, simulations, canonical block hashes, and confirmed receipts
  must agree between the primary and every configured independent secondary provider. Only pending
  nonce selection is constrained by every provider: the first transaction requires exact pending
  nonce agreement and later providers may not exceed the next contiguous durable nonce. The same
  persisted raw transaction is offered to every provider; at least one must accept or already know
  its exact local hash. Confirmation depth uses the lowest agreed provider height, while deadline
  and fee decisions use the greatest observed timestamp and base fee within the configured skew
  bound.
- The wallet call is preceded by `payment_preparing`. Because it uses `do_not_relay = true`, the
  official wallet does not commit or broadcast the temporary transaction and does not mark its
  selected outputs spent. If the response is lost, the runner revalidates every live boundary and
  safely constructs a replacement. After a response is durably stored, relay and propagation use
  only those exact bytes.
- The prover call is preceded by `proof_submitting`, which records the dedicated requester nonce
  and start time. If the response is lost, the runner searches exact-parameter requester history,
  adopts a match automatically, and refuses to resubmit after an unexplained nonce advance. A
  request ID already in state is resumed directly.
- Intent discovery requires exact `IntentCreated` log agreement across all configured Ethereum
  providers. Bid calculation weights KuCoin's provider-local ETH-USDT/XMR-USDT executable ratio at
  80% and Kraken's ETH-USD/XMR-USD ratio at 20%, using exact integer arithmetic. Both providers must
  return a complete 60-minute OHLC4 TWAP. Every used bid/ask must remain within 10% of its own TWAP,
  and each provider-local ETH/XMR ratio must remain within 10% of the ratio implied by those TWAPs.
  Pricing is an off-chain pre-bid input, not part of the settlement proof.

Before a new bid, the runner also checks the exact SP1 requester key, reviewed ELF/vkey, program
registration, live request quote/caps, and enough requester balance for the configured maximum cost
of every outstanding swap which can still need a proof. The slow live prover read runs immediately
before the state lock; aggregate reservation and signing admission run inside it so committed
recovery is not blocked on the prover. Deadline admission pessimistically gives every unresolved
swap one complete configurable processing slot and checks the cumulative slots in deadline order.
That duration can reject a bid but is never consulted to stop progress after commitment. It pins
the signer, wallet/account,
requester, confirmation depth, proof-request parameters, and reviewed artifacts into a durable
trust-domain digest. A different key, open wallet, or recovery-critical configuration cannot be
silently adopted by an existing state file.

The pricing circuit breaker applies only while a swap is `observed`. It may safely refuse discovery,
pricing, preflight, or a new bid before any raw bid is signed. It must never gate recovery from
`bid_broadcast` or any later phase. At that point a bid may already be public and awarded, so award
resolution, payment, witness construction, proof submission/recovery, and settlement remain live
even during a total pricing outage.

Any error after `bid_broadcast` sets a durable recovery hold. The hold disables new bids globally,
does not stop committed workers, is re-armed after a restart, and clears automatically when recovery
makes progress. State corruption/trust-domain mismatch and worker panic are process-fatal because
continuing around either would make internal invariants unknowable. Ordinary dependency failure is
not process-fatal after commitment: the runner retries it because stopping proof or settlement can
lose XMR and bond.

Estimated timing reserves prevent new exposure but never prevent payment, proof
generation/recovery, or settlement after a bid is signed. Those actions continue until the actual
immutable intent deadline. This deliberately prefers an attempt with diminishing success
probability over guaranteeing loss by stopping committed work.

Replacement relayed transactions are intentionally not automated. Resolve a stuck EVM nonce
deliberately; changing fee fields changes the signed transaction hash and must be recorded as an
audited recovery.

## Secrets and RPC isolation

Ethereum and prover private keys and the wallet RPC password are loaded only from owner-only regular
files. They are not accepted as command-line arguments, URLs, or TOML values. The wallet RPC must be
authenticated and loopback-only. Plain HTTP is accepted only on loopback for other sensitive RPCs;
every remote Ethereum, Monero daemon, rebroadcast, and prover endpoint must use HTTPS. HTTP Basic
and Digest challenges are supported without placing credentials in URLs. Integrity providers must
use distinct hosts; two paths or API keys on one provider host do not count as independence.

The prover requester key must be dedicated to this solver and state file. Automatic interrupted
submission recovery treats its nonce and filtered request history as one serialized request domain;
using the same key elsewhere invalidates that assumption. The solver allows only one unresolved paid
request in that domain at a time, brackets paid creation/adoption with a cross-process lock, and
excludes request IDs already assigned to another local swap when reconciling history. Before each
new bid, local admission accounting reserves the configured worst-case request cost for every
committed swap through `proof_ready`, plus a dedicated requester-balance cushion of at least one more
maximum-cost request. SP1 does not lock these future reservations, so external use of the requester
balance can still invalidate the guarantee.

`monero-wallet-rpc` can spend the wallet. Bind it to loopback, use authentication, firewall it, and
run it as a dedicated OS account. The primary daemon must be locally trusted, fully synchronized,
mainnet, and not using an untrusted bootstrap response. Independent endpoints reduce accidental or
single-endpoint equivocation risk but are not a consensus proof.

The private witness is sent to the remote prover and may be retained there. It contains the payment
transaction representation, payment proof tuple, block paths/blobs, and RandomX key. It does not
contain the Monero transaction secret key. Settlement publishes the txid and links the EVM swap to
the Monero payment.

The raw payment transaction is sent to one configured propagation-only Monero node if it remains
unconfirmed for two quorum-observed blocks. That node learns the same transaction already sent to
the wallet's daemon. Its URL is persisted before transmission and it never participates in tip,
block, difficulty, or transaction-data quorum decisions.

Payment begins as soon as the auction-closed EVM award reaches configured finality. The minimum
payment-time reserve nevertheless budgets three later Monero blocks: two to reach the fallback
threshold if the initial relay stalls and one more for inclusion after repropagation. It imposes no
three-block delay before payment. EVM submission time must cover configured
confirmation depth, and EVM submission plus the safety margin must cover the receipt timeout.
Configuration cannot weaken the model below three Ethereum confirmations, 12-second Ethereum slots,
120-second Monero blocks, a two-hour settlement window, a 99.9% qualification probability, one
Monero block of safety margin, or set a zero difficulty multiplier, trusted-daemon skew above three
blocks, or payment polling above 60 seconds. There is no solver-imposed upper bound on the
operator-selected difficulty multiplier; probability, link-count, and deadline feasibility checks
still apply independently.

## Deployment binding

The solver rejects any chain other than Ethereum mainnet and verifies all of the following before a
bid:

- configured deployed runtime Keccak-256;
- canonical SP1 gateway address;
- reviewed parent program vkey;
- SP1 v6.1.0 Groth16 route selector;
- exact configured bond, auction duration, and settlement-window bounds; and
- the reviewed minimum refund-gas behavior.

It also asks the official wallet for `get_address` and `get_height`: the configured account's index
zero address must exactly match `expected_primary_address`, and the wallet height must lie within
the synchronized trusted-daemon range before bid, preparation, or relay.

The configured runtime hash must come from the post-deployment verification record because Solidity
immutables alter runtime bytes. If the protocol source, guest ELF, vkey, compiler, verifier route,
or deployment constants change, stop and review a new release.

## Monero-specific checks

Witness construction rejects noncanonical varints and Base58, unsupported address/transaction/block
versions, nonzero transaction `unlock_time`, non-16 rings, non-tagged outputs, wrong RingCT type,
malformed `tx_extra`, proof tuple count mismatch, wrong pruned txid, inconsistent block roots,
malformed tree paths, broken block links, wrong seed height, and nonqualifying daemon PoW hashes. It
then invokes the production predicate with a zero-output test hasher to validate every bounded
structural/payment check without performing RandomX. The SP1 guest later recomputes complete
RandomX; no host-provided PoW result enters the witness.

The solver intentionally uses one distinct Monero transaction per swap. It creates one requested
destination; ordinary wallet change is permitted. It requires one-block inclusion, matching wallet
and daemon height, no observed double spend, and the signed height floor before witness generation.
Preflight accepts a height floor through `common_tip + 1`, the earliest possible height for the new
payment, and rejects anything higher. Payment preparation and relay repeat the same rejection and
never wait for a later floor. Wallet history must later report exactly the awarded single
destination and amount.

## Dependency advisories

The lockfile must be audited at every release freeze. The current direct dependency set has no
known vulnerability-class RustSec advisory. SP1 6.3.1 transitively pins `lru 0.12.5`, for which
RustSec reports an `IterMut` soundness defect. Inspection of SP1 6.3.1's source found only `get`,
`put`, and `push` use of that cache, not the affected iterator, but an upstream-patched SP1 release
or an explicit independent acceptance is still required for mainnet release. Upgrading SP1 must be
treated as a reviewed host/protocol dependency change, not a blind lockfile refresh.

## Reporting

Report vulnerabilities privately to the maintainers of the deployment you intend to use. Include
the solver revision, protocol revision, chain/contract address, non-secret logs, and a minimal
reproduction. Never attach keys, wallet metadata, private witnesses, or funded prover credentials.
