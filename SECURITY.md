# Solver security model

This software controls an Ethereum bond, an XMR-spending wallet, and a paid proving account. Treat
the host as a high-value signing system. The protocol remains the research construction described
in `../chainjump/SPECIFICATION.md`; a correct solver does not strengthen its certificate into
canonical-chain validation.

Before deploying with real funds, the operator must complete the technical and operational
requirements in [docs/DEPLOYMENT_CHECKLIST.md](docs/DEPLOYMENT_CHECKLIST.md). Independent review
is not required before real-fund deployment; it is strongly recommended before large amounts
of real funds are risked. Historical gateway evidence for another vkey does not validate the
current guest.
The supported trust and operating boundaries are defined in
[docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md). They are part of the security model, not optional
deployment suggestions.

## Irreversible actions

The state file is an operational safety boundary. Keep it on durable local storage and back it up.
The deployment model is one solver process on one machine. That process shares one in-memory state
repository and atomically replaces the file after validated transitions. Process-local async gates
serialize the irreversible wallet, ambiguous prover-submission, and EVM boundaries across worker
tasks. If recovery state contains multiple commitments, their chain confirmation, qualifying-PoW,
and sleeps between known-proof-request polls may still proceed concurrently. Active SP1 proof
status and artifact-download calls share one client lock; bounded decoding runs outside it.

State and task growth are bounded by `maximum_concurrent_swaps`. Existing commitments are never
abandoned and always receive workers if the operator later lowers that limit. Completed records are
removed only after their EVM nonces are canonically consumed, no Monero input reservation remains,
and every unresolved proof invocation has been resolved or expired; bond-loss evidence is retained
separately. Saves refuse to replace the last
recoverable state if the result would exceed 16 MiB. EVM nonce allocation has its own durable
high-water mark, so terminal cleanup cannot permit nonce reuse.

The supported concurrency cap is 16 while SP1 status/artifact transfer remains serialized. One
candidate may hold the shared client for the complete ten-second status/artifact deadline, and one
swap may retain
three candidates; a full worst-case polling round at the cap can therefore consume 480 seconds of
serialized service time. Bounded decoding and proof generation do not hold the lock. Admission
treats long proof waits as parallel and does not separately multiply this 480-second bound, so this
cap is containment rather than a concurrency fix. Deployment timing margins must absorb the queue, and the
cap must not be raised without parallelizing read/download work and revising timing admission.

Aggregate XMR accounting is not used as UTXO allocation. Before every EVM bid, the wallet constructs
the exact unrelayed payment under a process-wide gate. The solver independently decodes its real
input key images, compares them with the official wallet response, journals the complete payment
and logical reservation, freezes every input, and verifies each freeze. It reapplies every durable
logical freeze before later coin selection and thaws frozen, unspent account-zero outputs absent
from that authoritative set. Changed flags are stored through the wallet RPC. An unspent
reservation is not cleared from solver state until its thaw has been verified and the wallet accepts
`store`; failure re-freezes it in memory. A confirmed payment advances without wallet-cache writes
because its inputs are already spent, and recovery returns its durable height before any daemon or
wallet readiness call. A single mature 10 XMR output may numerically cover two 4 XMR payments, but
after the first candidate freezes it the second transfer fails before its bond exists. The solver
does not rely on the roughly 6 XMR change becoming usable after inclusion plus ten blocks. The
operator must fund enough independently mature account-zero outputs for configured
concurrency; a large payment may legitimately combine several free outputs.

The runner reduces future consolidation pressure without treating output count as solvency. When
confirmed unspent inventory is below `monero.output_target_count`, low-priority maintenance asks the
official wallet to sweep the largest unlocked, unfrozen key image back to account zero as exactly
16 outputs. The target is restricted to 1 through 120 to retain headroom below the approximate
140-input Monero transaction limit. The solver binds the returned raw transaction to that one
source, its txid, nonzero fee, and 16-output count, then journals the exact raw bytes and relay
metadata before freezing the source and authorizing relay. The maintenance fee cannot exceed
`fee_reserve_xmr`. Only one rebalance may be unresolved, and its source is disjoint from every
payment reservation. The other outputs remain
eligible for bids; neither a maintenance failure nor the replacements' ten-block lock activates a
fresh-bid halt. Locked confirmed replacements count toward the target, while clearing recovery
state requires inclusion plus one canonical successor. No `incoming_transfers` inventory snapshot
is durable, and output count does not imply the wallet can fund all slots or any configured maximum.

Autonomous witness and proof files live in a state-specific directory. A bounded fulfilled-proof
response is atomically persisted under its swap and request ID before decoding or verification, so
restart can re-run every local proof check without relying on the remote URI. Terminal cleanup
removes only the exact paths and request IDs derived from that swap, and startup repeats cleanup
interrupted by a process exit. Each artifact is completed and synced at an owner-only exact
`.partial` path before an atomic replacement at its final path; retry removes only that exact stale
partial. There is no general garbage collector and unknown files are never removed. Reaching the
configured MiB threshold disables fresh bids while committed proof/settlement recovery continues.

- EVM transactions are locally signed and durably recorded before broadcast. A retry sends the
  identical raw envelope. State validation recovers the signer and rejects a wrong chain,
  contract, swap/payment calldata binding, hash, duplicate nonce, or nonce gap. A new state domain
  initializes once from the confirmed account nonce at the exact head selected by one freshly
  attested provider; later transactions use the durable local nonce sequence without treating
  provider mempools as consensus. Before an unconfirmed bid can become terminal, its exact
  persisted transaction must obtain a canonical receipt; a revert is acceptable only for consuming
  that otherwise-abandoned nonce.
- Auction finality is bound to the exact number and hash of an auction-closed canonical block. Its
  configured confirmation depth and live award are rechecked immediately before Monero relay, so a
  replaceable current tip cannot authorize the irreversible payment under the supported one-block
  reorganization model. Reorganizations replacing two or more blocks remain unsupported.
- Every logical Ethereum read probes all configured endpoints, rejects ineligible endpoints, and
  starts the complete operation through the freshest eligible provider at one exact block hash. A
  retryable endpoint or method failure discards all partial results. A fallback may restart the
  operation only after reproducing the originally selected block number, hash, timestamp, and base
  fee; semantic EVM reverts and completed anchor or state-integrity failures do not fail over. No
  response quorum or provider cohort exists, so every configured read provider is assumed honest.
  Before new exposure only, responsive providers must remain within the configured head skew and
  cannot report different hashes at the same height. Receipts and logs use their method-specific
  canonical checks. The same persisted raw transaction is offered to every provider, and at least
  one must accept or already know its exact local hash. Every provider is therefore required to be
  a private, MEV-protected submission service which withholds initial and repeated raw transactions
  from the public mempool and from any unprotected delivery path until inclusion. One public
  endpoint would invalidate this protection. The EOA may be used to deploy the contract only before
  the deployment is canonically confirmed, all of its pending transactions are clear, and the
  solver signs its first durable EVM transaction. That first signature is the nonce-domain handoff:
  the EOA must not send an external transaction afterward, even while the solver is stopped, until
  this state domain is permanently drained and retired. External nonce use is unsupported; inbound
  funding does not consume the EOA nonce.
- Before an EVM bid, `do_not_relay = true` returns the payment, transaction keys, relay metadata,
  and selected key images. The solver validates and journals the complete transaction plus a
  logical reservation before setting wallet freezes. An interrupted uncommitted reservation is
  thawed and discarded; after `bid_broadcast`, relay and propagation use only the exact bound bytes.
  Input reservations remain until confirmed spend, verified auction loss, or clear bid revert. A
  confirmed spend is released in solver state without waiting for irrelevant wallet-cache cleanup;
  subsequent recovery bypasses wallet synchronization entirely. An unspent release requires
  verified thaw and `store`. A possibly relayed unconfirmed terminal payment remains frozen and
  halts new bidding. The runner never releases it from transaction absence. With `run` stopped, the
  operator may use `recover-terminal-payment` to adopt a trusted confirmation or, only by supplying
  the exact durable txid plus `--acknowledge-delayed-rebroadcast-risk`, authorize abandonment after
  the trusted daemon and every configured relay report absence and the trusted daemon reports every
  key image unspent. Relay sightings are conservative vetoes, not trusted confirmations. Wallet
  thaw is verified and stored before state release. This cannot eliminate the acknowledged risk
  that an unqueried peer later rebroadcasts the signed transaction.
- Every prover attempt records its fixed requester nonce, start, deadline, and fee limits before a
  single paid RPC. If the response is lost, the runner recovers every matching request by exact
  stdin URI and transaction nonce. It polls all candidates and accepts only the first proof whose
  exact public values and Groth16 proof verify locally. The shared client is owned before the signed
  window begins and through the durable invocation marker and RPC. A valid older candidate may settle
  while a replacement response remains ambiguous; that tombstone still reserves the requester and
  pauses fresh bids while existing swaps continue, and survives terminal cleanup until resolution or
  expiry. Attempts are durable and capped at three.
- Intent discovery performs a bounded `IntentCreated` log scan through one selected provider and
  verifies that the scan's canonical end-block hash is unchanged before and after the request; it
  does not vote log responses across endpoints. The creation-block hash remains attached to a fresh
  candidate through speculative payment preparation. Immediately before signing, one coherent
  exact-block operation requires a selected head at or above `N + 1`, the unchanged hash at `N`, and
  the complete live preparation snapshot; mismatch releases the uncommitted inputs. This relies on
  the documented assumption that only the current tip may reorganize—reorganizations replacing two
  or more blocks are unsupported. Bid calculation weights
  the Binance ETH/USDT best bid divided by the Bitfinex XMR/USDT best ask at 50%,
  and the Kraken ETH/USD best bid divided by its XMR/USD best ask at 50%, using exact
  integer arithmetic. All four markets must supply the full previous 60 minutes of
  completed OHLC data. A missing Bitfinex minute blocks admission. Every used bid/ask
  must remain within 10% of its own OHLC4 TWAP, each live ratio within 10% of its
  corresponding TWAP ratio, and the two live ratios within 2% of the lower ratio.
  Pricing governs off-chain bid admission. A failed refresh blocks fresh bid commitments until all markets recover.
  Already signed bids continue through their normal recovery paths. When worker
  capacity is full, additional intents are intentionally ignored as a safe loss of opportunity.

Before a new bid, the runner also checks the exact SP1 requester key, reviewed ELF/vkey, program
registration, live request quote/caps, and enough requester balance for three configured
maximum-cost attempts for every outstanding swap which can still need a proof. The slow live prover
read runs before the
short irreversible-operation gate; the balance is refreshed inside that async gate and aggregate
reservation is revalidated before persistence, without holding the state mutex across an await.
Deadline admission pessimistically gives every unresolved
swap one complete configurable processing slot and checks the cumulative slots in deadline order.
That admission duration can reject a bid but is never consulted to stop progress after commitment.
The state file directly records Ethereum mainnet, the contract, and the EVM address derived from the
signing key. The account-zero wallet and SP1 requester are derived or queried at use time rather than
duplicated in configuration. The operating model therefore requires the same wallet, requester key,
release, and configuration until every active swap is terminal.

The pricing circuit breaker applies only to a transient discovered candidate. It may safely refuse
discovery, pricing, preflight, or a new bid before any raw bid is signed. It must never gate recovery from
`bid_broadcast` or any later phase. At that point a bid may already be public and awarded, so award
resolution, payment, witness construction, proof submission/recovery, and settlement remain live
even during a total pricing outage, subject to the independent live award, height, and pre-payment
deadline checks.

Invalid or presently unfillable intents must not hold admission slots until their auctions end.
Discovery filters running IDs before its limit and rotates eligible candidates across scans.
An ordinary rejection with no durable record releases its worker. Immutable-term rejection and
economic undersize are suppressed until expiry, while transient errors receive a slot-free retry
cooldown. Undersize means failing the fixed XMR subtraction or the enabled ETH cost/profit checks
against a healthy quote and the creation-bound candidate snapshot. This intentionally forgoes
later price improvements. Classification uses typed errors, never RPC error text; later unbound
preflight failures cannot permanently reject an earlier observation. Oversize, outbid, oracle,
liquidity, and RPC failures retain their retry behavior. Rejections
are bound to the creation block hash, are not persisted, and occupy a separate cache capped at
4,096 entries. Eviction permits revalidation and never bypasses a bid check. Durable reservations
and signed work cannot exit through this rejection path and retain their existing recovery rules.
This prevents rejected-intent worker starvation; it is not an unlimited-load or free-RPC guarantee.

Within each fair pass, same-block candidates are considered by descending funded ETH principal
before the slot limit. Value comes from a strictly decoded canonical event and must match the live
read before pricing. Discovery-order tickets prevent concurrent preflights from reversing resource
admission. Their queue is bounded by the existing worker limit, releases on rejection/cancellation,
and ends at broadcast acknowledgement rather than receipt or settlement. This preference adds no
profitability guarantee, reserved capacity, or ability to displace previously committed swaps.

Any error after `bid_broadcast` sets a durable recovery hold. The hold disables new bids globally,
does not stop committed workers, and clears automatically when recovery makes progress. Restart
adds a hold only for a phase interrupted inside an ambiguous prover-submission or EVM operation;
an uncommitted payment reservation is discarded, and an ordinary confirmation, qualifying-PoW, or
known-proof wait does not become unhealthy merely because the machine restarted. Wallet cleanup
failures retry in the reservation's worker and cannot terminate unrelated workers. Cleanup,
reconciliation, and output maintenance yield the serialized wallet to a committed `awarded` relay;
output maintenance also yields to prepared payment work. State
corruption/trust-domain mismatch and worker panic are process-fatal because continuing around either
would make internal invariants unknowable. Ordinary dependency failure is not process-fatal after
commitment: the runner retries it because stopping proof or settlement can lose XMR and bond.

Fulfilled SP1 artifacts remain locally verified even though new requests are restricted to the
configured, operator-trusted prover whitelist. The solver bypasses the SDK's unbounded download path:
status lookup and streamed download have a ten-second deadline, while bounded decoding runs outside
the client lock with its own ten-second deadline. Both input and bincode decoding are capped at 8
MiB. Download, decoding, size, public-values, and cryptographic failures share a durable retry
counter and backoff. Unusable files are discarded, and oversized bodies are never buffered beyond
the limit. Before SDK verification, fixed proof-shape checks numerically parse and normalize every
decimal public input within a 78-byte encoded bound, require the exact Groth16 encoding length and
pinned SP1 version, and strip the unused development proof representation. Bounded trailing bincode
data and numerically equivalent input spellings are accepted to match the pinned SDK. No failed
proof advances settlement. After the quick retry budget, a replacement paid attempt may proceed
under the three-attempt cap while the earlier request remains eligible for slow retries until the
settlement deadline.
Artifact URIs, request domains, and persisted signed requests have fixed bounds, and production
client startup rejects `SP1_CIRCUIT_MODE=dev`.

Estimated processing and proof reserves prevent new exposure but do not stop committed recovery.
The separate `minimum_seconds_before_payment` cutoff stops pre-bid reservation and the first relay attempt
when too little time remains; the default is 600 seconds, with equality accepted. This deliberately
risks the bond instead of also risking XMR on a payment unlikely to settle. The solver durably marks
relay as possibly started before the wallet call. That marker bypasses the cutoff on recovery
because a lost response may conceal a broadcast; only the actual deadline then gates
exact-transaction relay reconciliation. After relay, payment confirmation, proof
generation/recovery, and settlement also continue until the actual immutable intent deadline.

For a canonically terminal auction, the solver automatically rebroadcasts an unconfirmed exact raw
bid until it receives a canonical receipt, accepting a revert solely to consume the nonce. Fee-bumped
replacement transactions are intentionally not automated: changing fee fields changes the signed
transaction hash and requires an audited recovery.

Settlement is permissionless, and public proof input lets the assigned prover submit before the
solver downloads the proof. A canonical `SwapSettled` event is accepted without local proof files
only after provider confirmation, exact event refetch, and final-winner verification. The event's
proof-bearing Monero txid is stored separately from the solver's durable payment txid and may differ
from it because the contract always pays the recorded winner. An exact match proves the durable
payment was included and releases its spent-input reservation immediately. After a mismatch, an
unrelayed prepared payment is thawed; a payment whose relay may have started remains reserved and its
exact transaction is independently propagated and confirmed. That terminal payment cleanup neither
activates the global recovery hold nor consumes fresh-exposure capacity. External event evidence can
never be mistaken for a transaction signed with the solver EOA. If such a local settlement already
exists, its nonce must first be canonically consumed even though the transaction will revert.
Terminal proof-submission ambiguity remains durable, so external settlement cannot release the
dedicated requester nonce prematurely.

## Secrets and RPC isolation

Ethereum and prover private keys and the wallet RPC password are loaded only from owner-only regular
files. They are not accepted as command-line arguments, URLs, or TOML values. The wallet RPC must be
authenticated and loopback-only. Plain HTTP is accepted only on loopback for other sensitive RPCs;
every remote Ethereum, Monero daemon, rebroadcast, and prover endpoint must use HTTPS. HTTP Basic
and Digest challenges are supported without placing credentials in URLs. Integrity providers must
use distinct hosts; two paths or API keys on one provider host do not count as failover diversity.
This diversity does not create a response quorum.

HTTPS alone does not provide transaction privacy after an RPC receives the bytes. The operator must
separately approve every configured Ethereum provider's private, MEV-protected
`eth_sendRawTransaction` behavior and verify that it has no public-mempool fallback. This property is
an adopted service assumption and cannot be validated from configuration syntax.

The prover requester key must be dedicated to this solver and state file. Automatic interrupted
submission recovery treats its nonce and filtered request history as one serialized request domain;
using the same key elsewhere invalidates that assumption. Only one paid response may be unresolved
in that domain at a time, while known candidate IDs and different active swaps are polled
concurrently.
IDs assigned to another local swap are excluded when reconciling history.

The solver does not call SP1 SDK 6.10.0's retrying high-level request method. It uses the SDK's exact
protobuf and signing format to send one request with the already-durable nonce, base fee, per-PGU
cap, auction parameters, stdin URI, and expected-public-values hash. All history matches are stored;
an unusable fulfilled download is discarded and retried without blocking other candidates. A new
attempt is allowed after no known or accepted-but-unindexed request remains timely, including when
all downloaded candidates have exhausted their quick retries. The append-only attempt history is
capped at three. Before each new bid, local admission
accounting reserves three configured worst-case request costs for every committed swap through
`proof_ready`, plus a requester-balance cushion of at least one more maximum-cost request. SP1 does
not lock these future reservations, so external use of the requester balance can still invalidate
the guarantee.

`monero-wallet-rpc` can spend the wallet. Bind it to loopback, use authentication, firewall it, and
run it as a dedicated OS account. The primary and every approved recovery relay must provide
synchronized mainnet data without untrusted bootstrap responses. They are trusted for canonical
chain and transaction data under the honest-provider assumption. Automatic witness-data checks
and height agreement detect unsuitable endpoints but do not provide consensus verification.
Any unavailable or excessively skewed relay can deny new admission. Primary failure creates an
independent persistent bidding halt while qualified relays finish existing commitments.

The complete witness is submitted as public stdin to Succinct and may be retained by network
participants, while the signed request permits only the configured prover whitelist to bid. This
disclosure and assignment policy belongs to the solver: the Chainjump protocol and settlement
contract verify the proof and public values but cannot enforce how a solver transports or restricts
its witness. The example whitelist is an explicit trust assumption, although local proof
verification is still required. The witness contains the payment transaction representation, payment
proof tuple, block paths/blobs, and RandomX key; it does not contain the Monero transaction secret
key. Settlement publishes the txid and links the EVM swap to the Monero payment.

Each confirmation poll observes the exact payment txid through the trusted daemon before wallet
proof verification. A well-formed missing observation bypasses wallet proof verification, whose
official implementation otherwise reports an RPC error when its daemon cannot find the
transaction. If the payment remains unconfirmed for two trusted-daemon blocks and that exact lookup
is absent, the same immutable raw transaction is first resubmitted directly to the trusted daemon
and is then sent to every configured Monero relay. Those nodes learn the same
transaction already sent to the wallet's daemon. One clear remote send acknowledgement completes
the one-time propagation fallback without proving inclusion. Following a primary failure, qualified
relays also supply trusted recovery data and wallet connectivity under the honest-provider
assumption. They can observe additional transaction lookups and wallet traffic. Primary failure
persistently halts all fresh bids; recovery cannot clear that halt. Qualification checks witness
capabilities and consistency, not independent Monero consensus or local RandomX computation. See
[BIDDING_HALTS.md](docs/BIDDING_HALTS.md) for recovery and operator acknowledgement.

Payment relay begins as soon as the auction-closed EVM award reaches configured finality. The minimum
payment-time reserve nevertheless budgets three later Monero blocks: two to reach the fallback
threshold if the initial relay stalls and one more for inclusion after repropagation. It imposes no
three-block delay before payment. EVM submission time must cover the configured confirmation depth
and receipt timeout.

Repropagation is permitted only while the freshest eligible provider's exact-block EVM timestamp
remains strictly before the immutable settlement deadline. The solver reselects and checks that
clock at each outbound Monero relay boundary, so an expired stalled payment is not made live after
settlement has become impossible.

The code fixes Ethereum timing at 12-second mainnet slots and Monero timing at the 120-second target
interval. The configurable minimum settlement window covers the common Monero/proof path, one
safety margin, and one serialized EVM confirmation budget per configured concurrent slot.
Configuration requires at least two Ethereum confirmations, which provides one successor-block
buffer for receipts and post-auction/terminal anchors. It still cannot weaken the model below a
99.9% qualification probability or one Monero block of safety margin, or set a zero difficulty
multiplier, remote-daemon skew above three blocks, a zero pre-payment deadline cutoff, or payment
polling above 60 seconds.
The full award
receipt timeout plus that cutoff must fit within the deployment's maximum settlement window. There
is no solver-imposed upper bound on the
operator-selected difficulty multiplier; probability, link-count, and deadline feasibility checks
still apply independently.

## Deployment binding

The solver rejects any chain other than Ethereum mainnet and verifies all of the following before a
bid:

- configured deployed runtime Keccak-256;
- canonical SP1 gateway address;
- reviewed parent program vkey;
- SP1 v6.1.0 Groth16 route selector;
- nonzero and internally consistent live bond, auction-duration, and settlement-window getters; and
- the reviewed minimum refund-gas behavior.

It also asks the official wallet for `get_address` and `get_height`: account zero must expose a valid
mainnet standard primary address, and the wallet height must equal the synchronized trusted-daemon
height before bid, preparation, or relay. The intent recipient must differ from that primary address;
the solver checks this before bidding and again before payment preparation and relay so account-zero
change cannot inflate the recipient's exact transaction-proof amount.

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
Preflight accepts a height floor through `trusted_tip + 1`, the earliest possible height for the new
payment, and rejects anything higher. Payment preparation and relay repeat the same rejection and
never wait for a later floor. Wallet history must later report exactly the awarded single
destination and amount.

Output maintenance is not a swap payment. Its official `sweep_single` request names one exact
unlocked key image, the account-zero primary address, 16 outputs, ring size 16, zero transaction
unlock time, and `do_not_relay`. Raw-byte parsing verifies the real input and output count before
the transaction can be relayed. One canonical successor is sufficient to forget its recovery
record under the supported reorganization model; the wallet's normal ten-block output lock remains
enforced by coin selection.

Terminal relay ambiguity is not resolved automatically. The stopped-service
`recover-terminal-payment` command validates the durable raw transaction and can safely record a
trusted-daemon confirmation. Its default absence result retains every input. Explicit abandonment
requires the exact durable txid, all configured daemons to be responsive and currently absent,
relay heights at or beyond the recorded relay tip and near the trusted tip, unspent key images at
the trusted daemon, and a second trusted tx lookup. These checks reduce operator error; they do not
prove that no other Monero peer holds the signed transaction. The acknowledgement flag makes that
residual delayed-rebroadcast risk an explicit operator decision.

## Dependency advisories

Inspect `cargo audit` when freezing a release. Record the affected dependency,
reachable operation and operating assumptions separately from whether an exploit
has been demonstrated. An advisory match alone does not establish a solver bug or
an additional launch requirement; a passing functional test does not disprove one.

The pinned release has these findings:

- [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html):
  `crypto-bigint 0.5.5` is used through `elliptic-curve`/`k256` in the Ethereum and
  requester signing dependencies. The published patch is 0.7.6 or newer, outside
  the current transitive constraint. The signer uses fixed-width arithmetic and
  fixed-sequence inversion rather than the reported boxed inversion; its older
  subtraction implementation also differs from the implementation in the upstream
  fix. No secret-dependent leak or practical exploit has been demonstrated against
  these compiled solver binaries. Source inspection does not certify their timing
  behavior. The finding remains recorded without claiming a clean audit or an
  automatic requirement to replace the signing stack.
- [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253.html):
  `lru 0.16.4` has a panic-safety unsoundness warning. The trigger requires a key
  destructor to panic, caught unwinding, and cache reuse. The pinned Alloy caches
  use `B256` and `u64` keys, which have no such destructor. Reassess if those uses
  change; 0.18.2 is outside the present dependency constraint.

The host `rustix` dependency is already 1.1.6, which fixes RUSTSEC-2026-0486.
Upstream maintenance warnings remain visible in the raw audit. Keep findings
separate from independent review recommendations and from deployment-specific
operator decisions. The previous dated assessment is preserved in Git history.

## Reporting

Report vulnerabilities privately to the maintainers of the deployment you intend to use. Include
the solver revision, protocol revision, chain/contract address, non-secret logs, and a minimal
reproduction. Never attach keys, wallet metadata, witness artifacts, or funded prover credentials;
the solver's approved prover-network disclosure policy does not authorize unrelated publication.
