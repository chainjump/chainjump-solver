# Solver operating assumptions

This document is the design contract for the solver. The implementation should solve this operating
model directly and should not add distributed, multi-tenant, or adversarial-local-host machinery
unless the model is deliberately changed. If an assumption is false, stop the solver and change the
design rather than adding a hidden fallback.

These assumptions simplify deployment and coordination. They do not remove the requirement to
recover safely from a process or machine being killed at any instruction or RPC-response boundary.

## Adopted operating model

| Assumption | Simplification it permits |
| --- | --- |
| One person owns and operates the solver. | There is no RBAC, approval workflow, multi-user API, tenant isolation, or defense against the owner. Configuration changes, bond-loss acknowledgements, and explicitly risk-acknowledged terminal-payment abandonment are deliberate operator actions. |
| Exactly one `chainjump-solver run` process runs on one machine. A service manager enforces this. | Coordination is process-local. There is no distributed lock, lease, leader election, fencing token, cluster membership, or failover replica. Network clients are constructed once and shared for the life of that process. |
| Up to `policy.maximum_concurrent_swaps`, hard-bounded to 16, may be active. Account zero has enough total XMR and independently mature outputs for the bids the operator expects to serve; aggregate balance or `maximum_xmr` alone is not evidence of that capacity. | The official wallet selects inputs for each exact unrelayed payment, and the solver durably freezes those key images. Low-priority maintenance splits the largest unused output into 16 whenever confirmed unspent inventory is below `monero.output_target_count`; it does not partition slots, cap a payment per output, or promise that total funds can fill every slot. Payments may combine several available outputs. |
| No second solver command, read-only or mutating, runs while `run` is active. The operator stops the service before invoking a diagnostic or recovery command. | The runner is the sole state owner during operation. Withdrawal reconciliation takes an exclusive lock on the checkpoint directory while ordinary checkpoint users hold shared locks. |
| The program release, deployment, identities, state path, and artifact path remain unchanged while any swap is active. Configuration is read once at startup and edited only while the process is stopped; supported connectivity repairs must preserve each endpoint's trust role. | There is no hot reload, rolling deployment, or blue/green handoff. Drain all swaps before upgrading; state files written by another release are unsupported. |
| A supervisor restarts the same release promptly after a process or machine failure. | Recovery resumes the durable state with the same identities and paths. The solver need not implement a second standby process, remote takeover, or operator-selected phase recovery. Chain time continues during the restart. |
| Initial state is explicitly created once with `init-state` for a new deployment. | Normal runs and stateful diagnostics reject missing state. Initialization is never included in automatic restart commands and never replaces an existing checkpoint. |
| State and artifacts are on one durable local filesystem with normal atomic-rename and file/directory `fsync` semantics. The OS, root user, solver account, installed binary, configuration, and local paths are trusted. Only the solver creates, moves, or links files in its managed artifact directory. | A local JSON state file is sufficient; no database, consensus log, network filesystem protocol, or defense against a malicious administrator is required. Startup syncs the containing directory of the first existing state-directory component to repair an interrupted prior creation, then makes every newly created entry durable before descending; atomic snapshot persistence and validation remain necessary for crashes, torn writes, disk faults, and operator mistakes. |
| One state file belongs to one mainnet contract deployment and one set of identities. | There is no multi-network, multi-contract, multi-wallet, or multi-tenant abstraction inside one process. Run a separately configured installation only after the first instance is stopped and with completely separate state and keys. |
| The Ethereum EOA, Monero wallet account, and SP1 requester are dedicated to this solver after their explicit operational handoff. | The EOA may deploy the contract before handoff only if deployment is canonically confirmed and no transaction remains pending before the solver signs its first durable EVM transaction. The operator may send one ETH withdrawal to an address they control while the solver is stopped and drained, then reconcile it with [`record-withdrawal`](OPERATIONS.md#withdraw-earned-eth) before resuming. All other outgoing Ethereum transactions, Monero transfers and SP1 requests remain exclusive to the solver. The operator may add funds at any time. |
| Configured Ethereum RPC providers are honest but may lag, become unresponsive, or fail individual methods. They support EIP-1898 block-hash selectors with `requireCanonical`, and they never all stall on the same stale canonical tip at once; at least one reachable provider continues following canonical mainnet. The solver host clock is synchronized closely enough for the configured head-age/future bounds. | Each logical read begins with one freshly probed, chain/runtime-attested, time-valid provider at one exact block hash. Any retryable endpoint or ambiguous JSON-RPC failure discards the partial operation and may restart through another provider only after it reproduces the originally selected canonical block and with the same clock/hash; inability to serve that block fails closed. A recognized `eth_call` EVM revert or completed anchor/state-invariant failure stops without failover. No provider response quorum or cohort exists. Polls reselect every iteration. Before new exposure only, responsive providers must remain within the configured skew and cannot report different hashes at the same height. Receipt decoding and numbered-block method failures continue to another provider in the same poll, while parsed identity/depth/canonicality failures stop; logs retain their own canonical checks, and durable block-hash anchors remain the reorganization defense. |
| An Ethereum reorganization may replace the current tip block, but cannot replace a block after it has one canonical successor. Reorganizations replacing two or more blocks are unsupported. | A fresh bid carries its transient `IntentCreated` block hash through speculative pricing, preflight, and Monero transaction preparation. Immediately before signing, one coherent exact-block operation requires height `N + 1`, the original hash at `N`, and the complete live intent snapshot. Configuration likewise requires at least two confirmations—inclusion plus one successor—before accepting receipts or post-auction, deadline, and terminal anchors. The intent anchor need not be persisted after the bid is signed. |
| Every explicit `ethereum.submission_rpc_urls` endpoint is an operator-approved private, MEV-protected service. Each keeps every initial and repeated `eth_sendRawTransaction` submission out of the public mempool and exposes it only through a protected builder/validator delivery path which does not permit copying or front-running before inclusion. At least two submission endpoints use distinct hosts. | The solver fans the same persisted transaction out only to these private writers. Read endpoints receive no raw transactions unless explicitly included in the submission list too; submission-only services need not support EIP-1898 reads. The public-witness assigned prover may still settle independently; a confirmed canonical event is reconciled as an external settlement because the contract pays the recorded winner, whether or not its proof-bearing Monero txid matches the solver's prepared payment. MEV protection is an external service guarantee which configuration syntax cannot attest; there is no public-broadcast fallback in the supported deployment. |
| Every private submission path admits otherwise valid, sufficiently funded transactions even when EVM execution reverts, including a transaction that passed simulation before competing state changes. Every persisted solver EVM transaction, including reverting bids and settlements, uses the configured fee caps and is included at the configured confirmation depth within `ethereum.receipt_timeout_seconds`. | A canonical reverted receipt consumes the nonce even though the contract call failed. Revert-filtering services violate this operating model: exact-byte recovery cannot clear a nonce if its transaction is never included, and later transactions can be blocked. A receipt timeout is a recovery guard, not authorization for cancellation or replacement; the solver implements neither same-nonce cancellation nor fee replacement. See the [RPC revert-inclusion requirement](OPERATIONS.md#required-rpc-behavior-revert-inclusion). |
| Every awarded swap progresses through award confirmation and first Monero relay promptly, and its payment inclusion and qualifying Monero work complete within the time allocated by admission. Process or dependency recovery never delays the first relay into the `policy.minimum_seconds_before_payment` emergency cutoff. | The cutoff remains a final loss guard, but it is not part of the live deployment's normal or recovery timing path. The solver need not construct a second schedule for initiating XMR near the settlement deadline. |
| Every admitted swap completes its short serialized Monero wallet, paid-proof submission, SP1 status/artifact, and EVM-signing calls within the configured timing budgets. At the hard cap, the deployment margin absorbs a worst-case 480-second serialized proof-polling round. | Long inclusion, qualifying-PoW, proof generation, bounded decoding, and sleeps between proof polls run concurrently. Active status/download calls do not; the cap contains this known queueing limit without fixing it. No normal-deployment timing argument depends on change from one committed payment becoming spendable for another. |
| The configured SP1 proof network remains reachable; requester history and nonce reads remain available; paid attempts are initiated early enough to preserve the remaining EVM settlement budget; and at least one of the solver's three permitted attempts returns a locally valid proof within `policy.proof_latency_seconds`. Paying for two or three attempts is accepted policy. | There is no proof-network failover or late proof-purchase scenario. The solver can use a bounded replacement when no existing attempt can produce a timely proof, but it never needs an unbounded retry service or another proving backend. |
| The configured Succinct RPC is trusted for canonical requester history, nonce/status data, quotes, and the auction authorization parameters it returns, including the domain, auctioneer, executor, verifier, and treasury. It does not provide an assumed linearizable fence between `GetNonce` and an earlier failed `RequestProof`. Its server-assigned proof-request `created_at` timestamp is never more than 15 seconds behind the synchronized solver host clock. Production always uses release circuit mode. | Authorization fields, resource identifiers, and signed requests receive strict shape and size checks but need no independent source or deployment-local pin. An unchanged nonce never proves non-submission; exact signed bytes and ambiguous-attempt tombstones provide recovery instead. Requester-history recovery uses the bounded clock skew to find and associate an accepted request whose direct response was lost. Downloaded proof bytes and public values are bounded and verified locally before settlement; startup rejects `SP1_CIRCUIT_MODE=dev`. |
| Every address in `[proof].prover_whitelist` is operator-reviewed and trusted not to submit maliciously chosen proof representations. At least one listed prover remains available for each admitted request. | Every newly signed request carries the exact nonempty whitelist, while already-persisted attempts retain their original signed list for safe recovery. Network proof decoding matches the pinned SDK for bounded trailing bincode data and numerically equivalent decimal public inputs. Size, SP1 version, Groth16 route, exact public values, vkey, and cryptographic verification checks remain independent of this trust assumption. |
| The Monero wallet is an authenticated local official `monero-wallet-rpc` for account zero and is used only by this solver for outgoing payments. Its freeze flags and account-zero outputs are not changed manually. An included solver payment remains included. | Wallet RPC chooses inputs, change, and source addresses. The solver uses official key-image `freeze`/`thaw` calls as its pre-bid allocation primitive, independently checks those key images against the signed transaction, and treats its durable reservation set as authoritative when reconciling wallet freezes. It calls wallet `store` before forgetting released unspent inputs; a confirmed-spent input is released immediately because its freeze flag cannot reserve usable funds. There is no source-subaddress policy, incoming-payment workflow, wallet sharing, or separate UTXO database. |
| The primary Monero daemon and configured recovery relays are honest sources of canonical chain, block, transaction, difficulty and any supplied PoW-hash data. Each must support full witness inputs; missing PoW hashes are computed locally. At least one must remain usable until a committed witness is cached. | Automatic [qualification](OPERATIONS.md#required-monero-rpc-behavior-pow-hashes) checks capability, data consistency and bounded height agreement, not Monero consensus. RPC-supplied PoW hashes remain trusted. Primary failure creates a durable, operator-acknowledged [bidding halt](BIDDING_HALTS.md). Qualified relays may finish existing commitments only, and wallet daemon selection follows them through `set_daemon`. Propagation acceptance alone never proves inclusion. Manual terminal-payment abandonment still requires the original primary and every relay; automated rollover does not weaken that exceptional procedure. |
| The pinned protocol code, deployed contract, guest artifact, verifier route, and recorded deployment constants are correct for this release. | The solver binds and checks their identities but does not implement a second protocol, contract-version negotiation, or a generic plugin layer. |
| The host clock is synchronized, persistent storage has monitored free space, and ETH/XMR/PROVE balances are maintained by the operator. | The solver may fail closed and alert instead of implementing clock consensus, automatic storage provisioning, treasury management, or fleet orchestration. |
| Sending the stalled raw Monero transaction to every configured relay and making the complete witness available as public Succinct stdin are accepted privacy tradeoffs. Only the configured prover whitelist may bid, and the assigned prover may submit the permissionless settlement itself. | Witness confidentiality and prover eligibility are solver policies, not properties enforced by the Chainjump protocol or settlement contract. The whitelist does not make public stdin confidential. A canonical external settlement is terminal because payout remains bound to the recorded winner; its proof-bearing txid is kept separate from the solver's prepared payment, whose unrelayed inputs are thawed or whose may-have-relayed transaction is independently propagated and confirmed. There is no relay anonymity layer, rotating privacy policy, or local proof cluster abstraction. |

Trusting the operator does not mean accepting every configuration value. Unknown-field rejection,
the state file's chain/contract/EVM-signer binding, financial limits, and cheap cross-field
validation remain useful protection against ordinary mistakes.

At least one Ethereum endpoint must be explicitly approved in both the read and private
submission lists. Pre-signing `eth_call` simulations disclose full bid/proof calldata and use only
that intersection, retaining exact-block attestation and failover without a public-read fallback.
The operator's private-service guarantee must cover simulation confidentiality as well as raw
transaction delivery. An endpoint providing only private raw submission need not support reads.

## Boundaries that remain untrusted or fallible

The single-owner model does not make inputs trustworthy unless the table above explicitly says so.
Individual Ethereum RPC providers, Monero endpoints, exchange APIs, intent creators, and ordinary
network transport may return errors, stale data, or malformed data. Ethereum providers and approved
Monero recovery endpoints are explicit exceptions for fabricated internally consistent chain data:
the design assumes their honesty. Ethereum uses freshness, exact canonical hashes, durable anchors,
and read-only failover instead of voting.
This accepts single-provider read integrity under that assumption rather than allowing a lagging or
method-failing peer to cause bond or XMR loss. The aggregate deployment liveness and timing bounds above still hold despite
individual failures: at least one Ethereum provider remains current, reachable, and able to answer
the required method, EVM transactions
confirm within their receipt timeout, short shared stages fit the safety margin, and one proof
completes within the proof budget. The configured
Ethereum submission services are additionally trusted to preserve the explicit pre-inclusion
privacy guarantee above even though their read results remain fallible. Succinct RPC
metadata has the explicit trust grant above, but every proof and its public values remain untrusted
and are verified locally. Failure of a dependency must not cancel an already committed swap merely
because that dependency is temporarily unavailable.

A configured Monero relay's clear `send_raw_transaction` acceptance completes the one-time
propagation attempt. Acceptance alone is never evidence that the exact txid remains observable,
is included, or is safe to release. Independently qualified recovery reads can establish inclusion
under the honest-provider assumption above.

The following are requirements, not assumptions that may be simplified away:

- the machine may die after an external side effect but before receiving or persisting its response;
- several swaps may be active while one waits tens of minutes for qualifying Monero PoW;
- individual RPC calls may fail or time out, provided the aggregate deployment timing bounds above
  remain satisfied;
- signed transaction bytes, nonces, payment txids, proof requests, and phase transitions must remain
  recoverable and idempotent;
- chain reorganization and deadline checks still matter; and
- remote intent and RPC data must remain strictly parsed and bounded.

## Explicitly ignored residual issue

At the first Monero relay boundary, the solver permits an intent whose
`min_payment_height` is one greater than the trusted daemon's current tip; it does not wait for the
tip to reach that minimum before broadcasting. In theory, a competing replacement for the already
observed tip block could then include the newly broadcast transaction one height below the signed
minimum, making that payment unusable for settlement.

This issue is deliberately ignored. The exact transaction is private and unrelayed until after the
solver has observed the existing tip block. A competing block at the same height can contain it only
if a miner receives the transaction while still mining the old parent despite that tip already
existing, and that competing block must then win the reorganization race. Under honest Monero
mining and normal block/transaction propagation this conjunction is considered exceedingly
unlikely. A transaction first included at `min_payment_height` remains at a sufficient height if
that tip is replaced by another block at the same height. Waiting until the trusted tip reaches the
minimum would remove the theoretical race, but its additional latency is not considered justified
by the accepted risk.

## Choices deliberately retained

- The mutating phase commands and `chainjump-prover` remain as stopped-service diagnostic tools.
  Removing them would make the runner the only state-transition entry point, but is not required for
  the one-process operating model. Their artifact-producing forms accept only a swap ID and use the
  runner's deterministic managed paths; arbitrary witness/proof exports are not supported.
- A possibly relayed terminal Monero payment remains reserved automatically even when every
  configured daemon reports it absent. `recover-terminal-payment --abandon` is retained as a
  stopped-service operator escape hatch: it requires the exact durable txid, unanimous current
  absence, unspent key images, and explicit delayed-rebroadcast risk acknowledgement, then stores
  the wallet thaw before state release. This is a manual acceptance of the residual risk that an
  unqueried peer later rebroadcasts the transaction, not a new automated liveness assumption.
- Ethereum RPCs remain independently fallible. A simple responsive-provider skew/same-height-hash
  circuit breaker remains the new-exposure boundary, while every read prioritizes the freshest
  healthy endpoint and uses EIP-1898 for state consistency.
  If the operator later runs and trusts one fully validated execution/consensus node, a separate
  design decision could remove the admission skew check and multi-endpoint broadcast fanout.
  One-person operation alone does not justify that change.

## Assumptions we explicitly do not make

The design must not assume only one active swap, graceful shutdown, zero-latency transaction
inclusion, continued availability of the primary or every relay, unlimited disk or balances,
that a short restart erases ambiguity around an external call, or that
absence from every configured Monero daemon proves a signed transaction cannot later propagate.
The adopted aggregate provider, inclusion, shared-stage, and SP1 timing bounds are deployment
liveness assumptions only; the explicit provider-honesty assumptions above remain necessary,
and independently verifiable contents retain their local checks.
