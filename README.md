# Chainjump solver

This repository is the deployment-candidate host-side solver for Chainjump protocol v0.5. It
prepares and reserves one ordinary Monero payment before bidding in the ETH-to-XMR auction, relays
that exact transaction only after the award is final, constructs
the fixed guest witness, submits a resumable SP1 Groth16 request, and settles the immutable
Ethereum contract.

This implementation is not yet an approval to use real funds. The current offline Rust and
solver-owned Solidity suites pass. The SP1 6.10.0 guest's proof passed local SP1,
two-endpoint mainnet gateway, and production-settlement fork verification on 2026-11-12.
The retained evidence is in `../chainjump/evidence/sp1-6.10.0-network-proof/`.
The solver-driven deployment test remains separate. Independent review is not
required before real-fund deployment. Cryptographic, Solidity, economic, privacy,
and operational review is strongly recommended before large amounts of real funds
are risked. See [docs/DEPLOYMENT_CHECKLIST.md](docs/DEPLOYMENT_CHECKLIST.md) for the exact remaining gates and
[docs/VALIDATION.md](docs/VALIDATION.md) for local evidence. The solver-facing specification mapping
is recorded in [docs/SPEC_TRACEABILITY.md](docs/SPEC_TRACEABILITY.md). The intentionally narrow
single-owner, single-machine design contract is recorded in
[docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md); new implementation complexity should be rejected when it
serves a deployment outside that model.

The solver is fail-closed around money-moving actions:

- a signed EVM transaction is stored before it is broadcast, so retries resend the same bytes;
- a fresh bid must leave more than one Ethereum block (12 seconds) before auction close on
  both the canonical-chain and host clocks, rechecked after simulation and before persistence;
  this admission margin does not guarantee inclusion or cancel an already durable transaction;
- every Ethereum read operation uses one freshly selected provider and pins applicable state reads
  to one canonical block hash with EIP-1898; every failover retains that same hash, while EVM
  reverts and providers unable to serve the selected block fail closed;
- the complete unrelayed Monero payment and its exact input key images are durable before wallet
  freezes and before an EVM bid; interrupted pre-bid reservation is discarded safely, while every
  exact signed proof request is persisted before invocation and no swap may exceed three paid
  attempts;
- the Monero transaction is created with `do_not_relay`; its official-wallet metadata, exact raw
  bytes, and locally derived `OutProofV2` are persisted together before relay, and the raw bytes,
  fee, transaction keys, proof, and wallet-returned txid are cross-bound;
- downloaded proofs are checked against the exact 352-byte journal, including the authenticated
  selected output key, and verified locally before settlement. The key is persisted with the
  witness and bound to recovered settlement calldata; both payment nullifiers are checked before
  paid proving; and
- durable state is bound to Ethereum mainnet, the contract, and the address derived from the actual
  EVM key; account-zero wallet readiness, the requester derived from its key, runtime, gateway,
  guest vkey, verifier route, and proof-request limits are checked before use.

Normal operation is one continuous, state-driven `chainjump-solver run` command. It scans intents
emitted by the configured deployment, calculates bids itself, and runs admitted swaps through
settlement. It uses the official Monero daemon and wallet RPC interfaces for payment, the official
SP1 SDK for the Groth16 request, and the pinned Chainjump protocol types and guest artifact for
witness/proof binding. The individual phase commands and `chainjump-prover` binary remain available
only as stopped-service diagnostic tools; `bid` can resume a bid already signed by `run` but cannot
create a fresh bid without the transient discovery anchor. Artifact-producing diagnostic commands
always use the same deterministic per-swap paths as `run` and accept no caller-selected output path.

The Cargo workspace has a deliberate dependency boundary. The root `chainjump-solver` package is
the solver core: configuration, durable state, Ethereum, Monero, pricing, workflow, scheduling, and
the small `ProofService` interface. It has no dependency on `sp1-sdk`. The
`chainjump-solver-sp1` package under `crates/sp1` implements that interface and owns all SP1 SDK,
gRPC, artifact-decoding, and local-proof-verification code, as well as the two production binaries.
The production adapter is still process-scoped and shared by every swap; this split changes build
boundaries, not runtime concurrency, state, RPC ordering, proof policy, or CLI behavior.

Plain `cargo test --locked` intentionally tests only the default root core package and therefore
does not compile or link the SP1 proving stack. Use the explicit workspace or adapter commands in
the Tests section when changing proof behavior or preparing a release.

## Source and release pins

The solver consumes `chainjump-protocol` from a sibling checkout at
`../chainjump/crates/protocol`. That checkout must be exactly:

```text
chainjump revision: f15a5a5b7409d968e8c10b6382ae7f2ced364870
guest ELF SHA-256:  32c40b4af7818afbe7d4be7c95b4814ee86b816bf065179c8eb53c12c08f2ec2
EVM program vkey:   0x006945b62356b350b569ca073dd722f3987c09f7aa0210aceb8bf592458d0796
network VK hash:    0x34a2db1155acd42d2d3940e75d722f3943e04fbd280842b35717eb24458d0796
```

Local PoW hashing also requires the sibling `../randomx-sp1/randomx-sp1` crate.
The release harness pins its repository to `af41b2c51b19d7a540ecbae781ad24ed569900d8`.
When a Monero RPC omits a requested PoW hash, the solver computes it locally and
caches the result across swaps and providers; see
[the RPC requirements](docs/OPERATIONS.md#required-monero-rpc-behavior-pow-hashes).

These are distinct SP1 encodings of the same verifying key. The contract uses
the BN254-compressed EVM vkey; Succinct program registration, signed requests,
and history filters use the native network hash. Local SP1 verification uses
the full verifying key. Both identifiers are derived from and checked against
the pinned ELF during offline release validation. The complete public key is
pregenerated in [artifacts/chainjump-program-key.json](artifacts/chainjump-program-key.json)
and embedded in the production binaries. Startup validates its exact checksum,
SDK/circuit version, guest hash, and both identifiers before creating network
clients. There is no runtime key derivation, writable cache, or new configuration.
The configured guest ELF still has its own SHA-256 check. See
[artifacts/README.md](artifacts/README.md) for offline reproduction instructions.

The guest includes RandomX v0.1.1's superscalar correction. Its public journal and settlement
ABI remain v0.5, but its ELF and both verification-key identifiers change. This release requires
a new immutable deployment using that guest. Old guest proofs
and witness records without the output key cannot be reused. Finish existing swaps with their
matching release before switching deployments. The contract now consumes
`keccak256(abi.encode(recipientAddress, outputKey))` on successful settlement, and the solver
queries that hash using the recipient from the live canonical-block snapshot. This protocol
change requires a new contract and matching solver, while preserving the guest ELF, both vkeys,
the journal, and settlement ABI. A duplicate key for another recipient cannot consume this
recipient's payment; duplicate keys for the same recipient are still rejected. Collisions across
different recipients or with outputs never settled here remain outside the uniqueness guarantee.

The sibling layout is deliberate: the solver compiles the predicate's own `Witness` and
`PublicValues` types instead of maintaining a second wire-format implementation. Do not build a
release against an uncommitted or different protocol checkout. The shared canonical encoder and
decoder enforce the release's inclusive 100,000,000-byte limit on the complete witness, including
all transaction bytes. Witness construction rejects an oversized encoding, and proof-job reload
decodes it again before any SP1 stdin upload.

## Prerequisites

- the exact Rust 1.97.1 toolchain selected by `rust-toolchain.toml` and the checked-in `Cargo.lock`;
- Foundry 1.7.1 commit `4072e48705af9d93e3c0f6e29e93b5e9a40caed8`, with Solidity 0.8.35 selected by `foundry.toml`;
- the pinned `chainjump` repository as a sibling;
- one fully synchronized, non-bootstrap primary Monero mainnet daemon which the operator trusts
  for chain, transaction, block, difficulty and requested PoW-hash data;
- one primary and at least one secondary Ethereum mainnet RPC entry, each with
  EIP-1898 block-hash/`requireCanonical` support; use independent services in production
  (repeated URLs are accepted for testing);
- multiple independently hosted HTTPS Monero relay nodes, approved for the same data trust and
  witness capabilities when recovering existing commitments after a primary failure;
- authenticated `monero-wallet-rpc` bound to loopback, with the expected account open, unlocked,
  and refreshed through the trusted daemon height; and
- authenticated or otherwise access-controlled RPC services; every non-loopback Ethereum, Monero
  daemon, and prover endpoint must use HTTPS.

Monero wallet RPC supports the `set_daemon`, `get_address`, `get_height`, `transfer`, `sweep_single`, `freeze`,
`thaw`, `frozen`, `incoming_transfers`, `store`, `relay_tx`, `check_tx_proof`, and
`validate_address` calls used here. The daemon must support `get_block`,
`get_block_header_by_height`, `get_info`, `get_transactions`, and `send_raw_transaction`. The solver requests
`prune=true, split=true` for the payment representation and `false, false` for the complete miner
transaction. See the
[official wallet RPC](https://docs.getmonero.org/rpc-library/wallet-rpc/) and
[daemon RPC](https://docs.getmonero.org/rpc-library/monerod-rpc/) references.

## Configuration

Copy `config/example.toml` to a non-secret operational path and replace every example value. The
TOML file itself contains no private key or password. Secrets are read from separate files that
must be regular files with mode `0600`:

```bash
install -d -m 0700 state
install -m 0600 /dev/null state/ethereum.key
install -m 0600 /dev/null state/wallet-rpc.password
install -m 0600 /dev/null state/prover.key
```

The repository ignores `/state/`, `*.key`, `*.password`, `*.secret`, all managed artifact
suffixes, and the default operational `config/solver.toml`. Keep all secret files under the private
state directory even when using a different filename; Git cannot infer that an arbitrary configured
path contains a secret.

The `[logging]` section controls both production binaries. It defaults to `level = "debug"`,
`format = "json"`, `redact_urls = false`, and stderr output when the section is omitted. The example
leaves direct file output disabled. The [fresh deployment guide](docs/FRESH_DEPLOYMENT.md) installs
a persistent `chainjump` journal with a configurable 5 GiB retention budget for the solver and wallet
RPC service output. Debug is deliberately detailed during early deployment: it records per-swap
phases and actions, state-save deltas, provider tips and selection, RPC method/status/size/timing
metadata, quotes and checked arithmetic, monetary amounts, block and
transaction identifiers, serialized-operation queue time, retry decisions, and the complete SP1
request/candidate lifecycle. Ethereum and Monero failures include the server-supplied JSON-RPC
error message and optional error data. Non-success HTTP and JSON-decoding failures include the
complete accepted response body, up to the existing 32 MiB RPC response limit; invalid UTF-8 is
represented as complete hexadecimal bytes. By default those diagnostics preserve complete HTTP(S)
locators, including paths and queries that can identify a failing endpoint but can also expose API
keys or signed tokens. Set `redact_urls = true` to replace each such locator with `[redacted URL]`.
The enabled redaction scan is linear, so dense URL-like text cannot amplify synchronous recovery
work quadratically. A panic produces a
structured event with its source location, thread, message, and forced backtrace before the normal
Rust panic report.

Logging never authorizes recovery and is not a substitute for the state file. Events intentionally
omit secret-file contents, credentials, authorization headers, raw or signed EVM/Monero
transactions, Monero key images and transaction secrets, recipient addresses, witness/proof
contents, signed proof requests, artifact URLs, RPC request bodies, successful RPC response bodies,
and configured RPC URLs from solver-authored fields. Failure response text is server-controlled and
can echo otherwise omitted request material or complete URLs, especially with URL redaction disabled,
so logs must be treated as potentially containing sensitive transaction diagnostics in
addition to balances, amounts, public identities, txids, request IDs, deadlines, provider hosts,
and filesystem paths. Protect stderr/journal access accordingly. A direct log file is created mode
`0600` on Unix and an existing public, symlinked, or non-regular target is rejected. Its directory
must already exist. File output is synchronous and append-mode; the solver does not rotate or delete
it, and the journal budget does not cover it. Use the documented journal deployment for automatic
retention. If opting into a direct file, restart a drained solver when rotating it so its open handle
is replaced. Monitor both log and state/artifact filesystem capacity. See
[docs/OPERATIONS.md](docs/OPERATIONS.md) before collecting incident data.

`contract_code_keccak` is the Keccak-256 of the actual deployed runtime, including constructor
immutables. Obtain it independently from the reviewed deployment record. A source-build hash is
not a substitute. `deployment_block` is the block containing that deployment; the runner uses it as
the lower bound for stable, bounded `IntentCreated` log scans. On a new state file it scans a
generous recent block tail first, because only still-open auctions can receive a new bid; prior bids
are resumed from durable state.

Autonomous bids use public KuCoin
[Level-1 tickers](https://www.kucoin.com/docs-new/rest/spot-trading/market-data/get-ticker) and
[one-minute candles](https://www.kucoin.com/docs-new/rest/spot-trading/market-data/get-klines), plus
Kraken [tickers](https://docs.kraken.com/api-reference/market-data/get-ticker-information) and
[one-minute OHLC](https://docs.kraken.com/api-reference/market-data/get-ohlc-data). The executable
rate is `0.8 × (KuCoin ETH-USDT bid / XMR-USDT ask) + 0.2 × (Kraken ETH-USD bid / XMR-USD ask)`.
Weighting provider-local ratios avoids treating USDT as exactly equal to USD. For an intent
principal `P` ETH, multiplier `M`, and fixed subtraction `S` XMR, the bid is
`floor_to_12_decimals(P × weighted_rate × M) - S`. The example config sets
`pricing.bid_price_multiplier = "0.99"` and `pricing.bid_fixed_subtraction_xmr = "0.003"`.
Both are strings so parsing remains exact and no floating-point value enters bid arithmetic. The
fixed XMR subtraction is the primary, manually selected all-in allowance for transaction fees,
proof requests, profit, and other per-swap costs or risks. It may be exactly zero for a deliberate
test configuration; doing so disables this manual allowance but does not disable the independent
wallet-fee, EVM gas/bond, and PROVE balance and exposure checks.

`policy.enable_eth_profitability_check` optionally adds the separate ETH-denominated affordability
model using `minimum_profit_eth`, `estimated_proof_cost_eth`, and `estimated_evm_cost_eth`. It
defaults to `false`, including when omitted, because those costs are normally represented by the
fixed XMR subtraction. When disabled, the three ETH values are still syntax-checked but do not
limit a bid. Enabling the check applies it in addition to the fixed XMR subtraction; it does not
replace that primary deduction. Independent wallet fee, EVM gas/bond, and PROVE balance and
exposure reservations remain enforced in both modes.

Every currency-valued configuration parameter is likewise a quoted canonical decimal in the unit
named by its key, never a base-unit integer. Gas settings use gwei, so the example writes
`max_fee_per_gas_gwei = "10"` and `max_priority_fee_per_gas_gwei = "0.1"`; up to nine fractional
gwei digits resolve exactly to whole wei. Other ETH settings use names such as `maximum_bond_eth`
and `minimum_profit_eth`, while XMR and PROVE settings follow the same unit-naming rule. Leading
zeros, trailing fractional zeros, excess precision, signs, exponents, and unquoted TOML numbers are
rejected so conversion to wei, piconero, or SP1 base units is exact. Existing configurations must
rename the removed `max_fee_per_gas_eth` and `max_priority_fee_per_gas_eth` keys and convert their
values to gwei; there are no legacy aliases or automatic unit migration.

Each executable price must be within 10% of its one-hour TWAP, defined as the equal-time average of
OHLC4 over exactly 60 completed one-minute candles. Each provider-local ETH/XMR ratio must also be
within 10% of the ratio implied by those component TWAPs. KuCoin's and Kraken's executable ETH/XMR
ratios must additionally be no more than 2% apart: the higher ratio may be at most 1.02 times the
lower ratio. Exactly 2% is accepted. A provider error, stale ticker, missing/duplicate candle,
malformed response, or greater deviation blocks new bids. It does not pause any durable phase from
`bid_broadcast` onward. Floating point is not used, and the configured bid formula, balance,
timing, and exposure limits remain independent rejection checks.

Repeated OHLC prices and zero-volume minutes are accepted; they are normal for a thin XMR market.
"Duplicate candle" means two rows with the same minute timestamp, not two candles with the same
price. A missing minute still blocks bidding because neither exchange documents a safe value with
which to fill it (KuCoin explicitly may omit no-tick intervals). The next bid requires a newly
complete, healthy window; won swaps continue independently of market-data health.

`maximum_bond_eth` and `maximum_xmr` are independent loss-exposure caps. The example XMR cap is
`maximum_xmr = "2"`; `monero.fee_reserve_xmr` and the fixed bid subtraction are exact decimal XMR
strings. The example reserve is `0.001` XMR. It is charged in bid economics, required as unlocked
payment headroom, and caps both payment and output-maintenance transaction fees; it is not a
minimum wallet balance retained after a transaction. The example
`monero.output_target_count = 100` selects the desired account-zero output inventory; it does not
change `maximum_xmr` or assert that the wallet can fill every concurrent slot. Its accepted range
is 1 through 120; the ceiling leaves room for the fixed 16-output split below the approximate
140-input Monero transaction limit. Three proof-request timeout windows must leave at least 60
seconds inside
`proof_latency_seconds` for local steps. The example therefore reserves 1,860 seconds for the
complete payment-confirmed through locally-verified-proof path: three possible 600-second request
windows plus 60 seconds for local work. The release fixes
the request limits at 8,000,000,000 cycles and 10,000,000,000 PGU in code. The current complete
local guest run measured 6,504,527,758 cycles and 7,877,040,142 PGU; a fresh fulfilled release
proof is still required before deployment.
New requests and restart recovery require that same release pair. Requests signed with earlier
resource limits are unsupported; drain all swaps before upgrading.

`policy.minimum_settlement_window_seconds` and `policy.maximum_difficulty_multiplier` are
operator-selectable admission limits. The minimum window must cover the award/payment/proof path,
one common safety margin, and the serialized EVM confirmation budget. With the example's four-swap
limit, the derived reserve is 3,420 seconds; the example independently selects a 7,200-second minimum.
The example difficulty multiplier is `5`, while the website continues to offer at most `4x`.
This leaves 25% headroom between their difficulty observations. It is a policy margin, not a change
to the solver's last-mined-block difficulty reference or the website's next-block reference, and
does not guarantee admission after larger changes. The higher cap also applies to custom intents.
Validation accepts any nonzero integer; the qualification-probability and usable-link checks remain
independent admission limits. Existing operator configurations must explicitly select the new cap;
changing this template does not rewrite journal-bound deployment-test configurations.
`minimum_qualification_probability_ppm` is also configurable from `999000` (99.9%) through
`1000000`. The example gives each two-confirmation Ethereum receipt 120 seconds; a timeout enters
recoverable exact-transaction rebroadcast rather than abandoning or replacing the transaction.
`minimum_seconds_before_payment` is the hard runtime cutoff for starting XMR payment;
the example uses 600 seconds. Pre-bid preparation and the first post-award relay boundary use the
freshest healthy provider and one exact-block snapshot of the live swap plus EVM clock.
That clock must leave at least the configured time before `deadlineTimestamp`, so exactly 600
seconds is accepted and 599 is rejected with the example. The award receipt timeout plus this cutoff
must fit within the solver's minimum accepted settlement window. Validation accepts
`maximum_concurrent_swaps` from 1 through 16; the example selects 4. Sixteen is an implementation
containment ceiling, not a throughput target. Every existing commitment gets
a recovery worker even if the operator later lowers the limit.

Concurrency is enforced by actual wallet input allocation, not aggregate XMR arithmetic. Before
signing a bid, the solver asks account zero to construct the exact `do_not_relay` payment, parses its
real-input key images from the signed bytes, checks them against the wallet response, journals the
complete transaction and a logical reservation, then freezes and verifies every selected input.
It then waits for one canonical successor to the observed `IntentCreated` block and, immediately
before signing, rechecks the original creation hash and complete live intent in one exact-block
operation through the freshest healthy provider. A mismatch releases the uncommitted reservation. This
implements the documented assumption that only the current tip can reorganize; reorganizations of
two or more blocks are unsupported. Only then may it sign the EVM bid. The serialized wallet gate
and replay of every durable logical freeze before later coin selection prevent two candidate
transactions from selecting the same output, including after a wallet-service restart. Startup,
fresh-bid preflight, and every fresh coin-selection boundary also thaw frozen, unspent account-zero
outputs absent from the durable
reservation set. Any changed freeze set is sent through the wallet's `store` RPC. Releasing an
unspent reservation likewise thaws, verifies, and stores the wallet before solver state forgets the
key images; a storage failure re-freezes them in memory and preserves the logical reservation. Once
payment inclusion is verified, the inputs are already spent: confirmation advances immediately and
does not depend on wallet-cache maintenance.

For example, one mature 10 XMR output may numerically appear to cover two 4 XMR payments plus fees.
The first prepared payment freezes that sole output, so construction of the second payment fails
before its bid and bond exist. The solver never assumes the roughly 6 XMR change will become usable:
that change would require first-payment inclusion and then Monero's ten-block spendable age, roughly
20 target minutes. To sustain four concurrent bids, fund account zero with enough independently
mature outputs. This is not a fixed one-output-per-swap partition: a larger payment may combine
several free outputs, and that exact set is then unavailable to other bids.
`get_balance(strict = false)` remains an additional current-spendability check which excludes a
height-zero pool spend, but it is not treated as a pre-bid reservation mechanism.

The runner separately maintains account-zero fragmentation. On each Monero poll, it counts every
confirmed, unspent output returned by `incoming_transfers(available)`, including locked and frozen
outputs. If the count is below `output_target_count` and no earlier maintenance transaction is
unresolved, it selects the largest unlocked, unfrozen output and asks the official wallet to
`sweep_single` that exact key image back to the primary address as 16 outputs. The signed
`do_not_relay` transaction must consume exactly that one source, contain exactly 16 outputs, match
the returned txid and fee, and stay within `fee_reserve_xmr`; it is journaled and its source is
frozen before relay. Only this selected source is unavailable to payments.

One successful split adds 15 outputs, so the configured target is a floor and, absent unrelated
inventory changes, maintenance may overshoot it by at most 14 (for example, 49 → 64 → 79 → 94 →
109). Configuration rejects targets above 120; at that ceiling, maintenance alone stops no higher
than 134. Only one rebalance transaction is unresolved at a time. Its record is cleared after
inclusion plus one canonical successor, not
after the new outputs mature. Those locked outputs already count toward the target, and another
mature output may be split on a later poll while they finish their ten-block wallet lock. Payment
preparation and committed relays outrank maintenance at the shared wallet gate; all other unlocked
outputs remain usable by fresh bids throughout. No eligible source, an output too small for 16
positive outputs plus fee, or a maintenance RPC failure merely defers maintenance and does not
disable bidding. This fragmentation policy improves parallel spendability but cannot create XMR or
guarantee that total funds can satisfy any particular set of bids.

`storage.maximum_artifact_storage_mib` is the fresh-bid admission threshold for autonomous
witness/proof files; the example permits 1,024 MiB. Existing recovery continues above the
threshold. Runner artifacts live in a directory derived from the exact state filename, and terminal
cleanup removes only the three exact files belonging to that swap. Unknown files are never deleted.
Proof monetary configuration uses operator-facing PROVE units:
`maximum_price_per_billion_pgu_prove` is exact decimal PROVE per 1,000,000,000 PGU, while
`maximum_total_cost_prove` and `requester_balance_cushion_prove` are exact decimal PROVE balances.
The price must resolve to an integer SP1 base-unit amount per PGU, so its effective precision is nine
PROVE decimals per billion PGU. The other PROVE values accept all 18 token decimals. The cushion
must be at least one maximum-cost request and is never allocated to new bid exposure. The solver
performs checked conversion to SP1 base units only at the SDK boundary.

The example selects the minimum EVM confirmation depth of two blocks. The inclusion block counts as
confirmation one, so two requires one canonical successor; three would require two. A depth of one
is rejected because the supported reorganization model permits replacement of the current tip,
which must not authorize XMR relay, settlement acceptance, or terminal cleanup.

Validate local configuration without network access:

```bash
cargo run --locked -p chainjump-solver-sp1 -- --config config/solver.toml check-config
```

`ethereum.secondary_rpc_urls` is mandatory. The solver assumes configured providers are honest but
may lag or stop responding. Before each logical read operation it probes all endpoints concurrently,
rejects wrong-chain/runtime, EIP-1898-incompatible, stale, future-dated, and failed endpoints, and
orders the rest by freshest block. The operation uses one provider only. `eth_call`, balance, code,
and confirmed-nonce reads use `{blockHash, requireCanonical: true}` for that exact head. If a
transport, HTTP, malformed-response, or recognized endpoint-capacity failure occurs midway, all
partial results are discarded. A fallback must first return the originally selected block at its
canonical height with the exact number, hash, timestamp, and base fee; the complete operation then
restarts with the original clock and EIP-1898 block hash. It never moves to the fallback's older
head, and fails closed if no endpoint can serve the selected block. An `eth_call` execution revert
is a completed state observation: decoded
contract errors (including `SwapNotFound`), standard Solidity reverts/panics, and provider-reported
execution reverts stop immediately and are never retried against an older view. A structured but
otherwise ambiguous `eth_call` error uses the same exact-block failover path. Completed anchor/state
invariant failures likewise stop immediately. No cross-provider response quorum or cohort is
maintained.

Receipt and log methods are handled explicitly because they do not accept ordinary EIP-1898 state
selectors. A null receipt is non-authoritative, so every healthy provider may be checked; the first
positive receipt must match the transaction and a canonical block at configured depth. If decoding
that receipt or fetching its numbered block fails at the endpoint, the same polling iteration tries
the next healthy provider. A parsed wrong transaction hash, insufficient depth, or noncanonical
receipt block remains a completed safety observation and stops that failover rather than allowing an
older view to hide it. A bounded log scan rechecks its end-block hash around the request and restarts
if it changes. Long block and receipt waits reprobe every endpoint on each polling iteration, so a
stalled former leader cannot pin recovery.
Each anchor-confirmation iteration checks both the required tip depth and the exact anchor hash
through the same provider, and the final live-state boundary requires that depth again.
Before new bid exposure only, responsive providers must remain within
`maximum_provider_block_skew` and must not report different hashes at the same height. This admission
circuit breaker does not gate a durable swap. A new state domain initializes the dedicated signer's
nonce at the same exact block used for simulation; later nonces come from durable local state.
Every persisted raw transaction is offered only to the explicit `ethereum.submission_rpc_urls`,
and one acceptance or exact-hash lookup is sufficient for a writer acknowledgement. Failed
rebroadcasts do not prevent canonical receipt recovery through the read providers: an already-mined
transaction may no longer be accepted or retrievable by a private writer. Only the validated receipt
consumes its nonce; a write error alone never does. This required submission list contains at least two
entries; use independently hosted endpoints in production. Read endpoints never receive signed raw
transactions unless also explicitly listed for submission; submission-only endpoints need not support EIP-1898 reads.
At least one endpoint must be in both lists. Pre-signing `eth_call` simulations disclose the full
bid/proof calldata, so they use only that private/read intersection with the same exact-block
attestation and failover rules. They never fall back to an ordinary read endpoint. The privacy
guarantee must cover these simulations as well as signed submissions.
Every submission endpoint must provide private, MEV-protected
`eth_sendRawTransaction` submission for initial broadcasts and exact-byte recovery rebroadcasts. It
must keep the transaction out of the public mempool and withhold its bytes and calldata from third
parties outside a protected builder/validator delivery path which prevents copying or front-running
before inclusion. This is an operator-verified service property, not something the solver can derive
from an HTTPS URL, and a public-broadcast fallback is outside the supported deployment.

Each private submission path must also include otherwise valid transactions whose EVM execution
reverts. Services with "revert protection" that rejects or drops these transactions are unsupported:
the solver retries the same signed bytes and needs a canonical receipt to consume the nonce. It has
no same-nonce cancellation or fee replacement. Private delivery and revert inclusion are separate
requirements; qualify both for every submission endpoint. See the
[RPC revert-inclusion requirement](docs/OPERATIONS.md#required-rpc-behavior-revert-inclusion).

Ethereum read and submission lists may repeat URLs or hostnames for testing with one service.
All configured entries remain in the existing read/failover and submission-fanout paths; repeated
URLs cause redundant requests, not independent redundancy or outage coverage. No separate mode is
required. Use independently operated endpoints in production. Read/submission lists may overlap.
The trusted Monero daemon and every Monero relay must still use distinct hostnames—not merely
distinct URL paths or API keys on one host.
`monero.daemon_url` is the primary data source. `monero.rebroadcast_daemon_urls` contains
propagation nodes also approved as recovery data sources. Startup checks qualify the primary
and every relay once for synchronized mainnet data, requested
PoW hashes and complete witness inputs. Bid and payment paths use the recorded qualification
results without running full probes. Fresh-bid preflight still checks current heights. Every relay must be within
`maximum_tip_skew_blocks` of the primary. An unavailable or divergent relay blocks new admission.
A primary RPC failure durably halts new bids and excludes the primary until operator acknowledgement;
qualified relays can finish existing commitments,
including confirmation and witness construction. The wallet's daemon is selected through
`set_daemon` at wallet workflow boundaries under the existing operation lock, including after a wallet restart.
HTTPS selection verifies a fresh connection's certificate chain and hostname using
`monero.wallet_daemon_ca_file` (default `/etc/ssl/certs/ca-certificates.crt`, readable by the solver),
then supplies the verified certificate's SHA-256 fingerprint to wallet RPC. Each selection
refreshes the fingerprint, including after certificate renewal; certificate verification stays enabled.
If payment submission fails and the exact transaction cannot be observed, recovery selects a relay
and persistently halts new bids, even when the primary's reads still work. The existing workflow
rechecks deadlines before retrying the same payment through the wallet. Restart or return
of the primary does not resume bidding: explicit acknowledgement and fresh qualification are
required. See [the checks](docs/OPERATIONS.md#required-monero-rpc-behavior-pow-hashes) and
[persistent bidding halts](docs/BIDDING_HALTS.md). The exceptional stopped-service
`recover-terminal-payment` procedure retains its original-primary and all-relay checks; it does
not use automatic rollover to authorize abandonment.

There are no duplicated expected-address settings. The Ethereum signer and SP1 requester addresses
are derived from their configured private-key files; the official wallet's account-zero primary
address is read and validated directly. Durable state records the derived EVM signer because its
nonce sequence and signed transactions are recovery-critical. The operating model requires all
three identities and the configuration to remain unchanged while any swap is active. Wallet
transfer priority remains configurable; input selection is left to `monero-wallet-rpc` account zero.

Ethereum's 12-second mainnet slot and Monero's 120-second target interval are constants in the
solver. They are planning inputs for admission and deadline reserves, not settings that change either
network's block production.

## Safe workflow

For a fresh dedicated host, follow the [deployment guide](docs/FRESH_DEPLOYMENT.md),
including its solver and wallet RPC systemd units and persistent journal policy.

Build once, explicitly initialize state for a new deployment, then start the solver:

```bash
cargo build --release --locked -p chainjump-solver-sp1 --bins
./target/release/chainjump-solver init-state
./target/release/chainjump-solver run
```

That uses the default `config/solver.toml`; pass `--config PATH` only when the production file lives
elsewhere.

`init-state` creates and syncs an empty checkpoint bound to the configured deployment and
Ethereum signer, then exits without network access or starting the solver. It refuses to
replace any existing file. Run it only once for a new deployment. Normal runs and stateful
diagnostics require existing state; a missing checkpoint is an error, never permission to
forget active swaps or release wallet reservations. Recover the original state after loss;
do not initialize a replacement. Service start/restart commands must contain only `run`.

The `run --deployment-test-hold-after-bid` option is test instrumentation for the separate
deployment harness. It pauses each swap after its bid is durably confirmed and before award
confirmation or Monero relay, allowing that harness to attest a concurrent-bid boundary. The
option is disabled by default, does not alter durable swap state, and plays no role in the
Chainjump protocol or in an ordinary solver deployment. Never enable it for a live solver.

The command continuously scans `IntentCreated` logs through a freshly selected provider with a
stable range-end anchor. It admits up to `maximum_concurrent_swaps` and runs one independently
resumable task for each. Existing commitments still run if the operator later lowers the cap.
Committed swaps are scheduled before transient auction candidates and then by earliest settlement
deadline. When admission is full, additional uncommitted intents are skipped before persistence or
bidding; this intentionally sacrifices opportunity instead of allowing an RPC burst to exhaust the
host. Discovery excludes both durable records and already-running transient candidates before
applying the available-slot limit. Each fair discovery pass orders by creation block, then by
descending funded ETH principal within that block, with swap ID as a deterministic tie-breaker.
The cursor advances through that same order so already-due failures do not repeatedly displace
untried smaller candidates. A replacement creation block restarts its value order. Ranking reads
the principal from the existing `IntentCreated` log, with strict ABI decoding; it adds no RPC calls.
Discovery also retains the event's auction-end timestamp and skips expired auctions against the
selected chain clock before any creation-header reads, even after rejection-cache pruning. Live
candidates still require a canonical creation-block hash and an event timestamp matching the
creation timestamp plus the deployed auction duration.
The worker revalidates that principal against live state before pricing. Each transient worker
carries the canonical auction-end timestamp derived during discovery. On every attempt, one
freshly selected exact-block operation checks that
timestamp before issuing `getSwap`; it exits and releases its slot at auction end even if the user's
`expire()` call has already deleted the live contract record. A worker obtains current fiat prices,
calculates the bid, performs preflight, constructs and reserves the exact
unrelayed XMR transaction, signs and confirms the bid, waits for the canonical award, and relays only
that transaction after a win. It then confirms and if needed repropagates the payment, builds the
witness, requests and locally verifies the Groth16 proof, and signs and confirms settlement. A
failed pre-bid check without a durable reservation releases its worker immediately. Malformed
recipients and immutable settlement-window mismatches are rejected before pricing and remembered
until auction expiry. Economic undersize is also suppressed for the remaining auction: the healthy
quote cannot cover the fixed XMR subtraction, or the optional ETH cost/minimum-profit checks fail.
These pure policy checks use the worker's creation-bound snapshot before wallet/prover work.
This deliberately ignores later price improvements instead of retrying undersized opportunities.
Oversize, outbid, unhealthy-price, liquidity, and RPC failures instead become retryable after
`pricing.poll_seconds` (two seconds in the example), without retaining a worker or repeatedly
displacing other candidates. Healthy exchange snapshots are cached independently for
`pricing.refresh_seconds` (five seconds by default), shared across concurrent workers.
The transient rejection/cooldown cache holds at most 4,096 entries, is bound to each creation block
hash, and prunes expired entries. Cache pressure evicts the oldest creation for later revalidation;
rotation still applies. Restart discards this cache and rescans normally, without changing durable
state. An uncommitted reservation retains its cleanup worker until safe release; a lost or reverted
bid thaws its never-relayed inputs.

Fresh candidates register admission tickets in discovery order before their workers are spawned.
Pricing and preflight remain concurrent, but a faster lower-priority worker cannot reserve inputs
or sign ahead of an earlier ticket. Rejection and cancellation remove only that candidate's ticket;
successful admission releases its ticket after the durable broadcast acknowledgement, before the
canonical receipt wait. Existing commitments never wait on this fresh-candidate queue. This is
same-block value preference within each fair pass, not global profit ranking, reserved capacity,
or permission to abandon earlier commitments. The configured financial, timing, and concurrency
limits are unchanged; no additional confirmation block is required.

The runner constructs one process-owned client set at startup, including one client for each
configured endpoint; the SP1 clients are initialized once on first use. Each individual client
serializes its calls, including when recovery state contains multiple commitments. The lock covers
only the active call, not the sleep between receipt, block, PoW, or proof-status polls. For a paid
SP1 submission, it is deliberately acquired before the signed request window begins and retained
through the durable invocation marker and immediate RPC. Different endpoints therefore remain
independently usable. Contract deployment attestation is also performed once at startup and reused
by every worker.

The shared SP1 one-shot client currently serializes proof status lookup and fulfilled-artifact
download across swaps. Bounded decoding runs outside that client lock with its own ten-second
deadline; proof generation and the sleep between polls also remain concurrent. One candidate can
occupy the client for the complete ten-second status/artifact deadline. Each swap retains at most
three candidates, so at the hard cap a worst-case complete
polling round has `16 * 3 * 10 = 480` seconds of serialized service time. The timing formula treats
long proof waits as parallel and does not separately multiply this polling bound. The cap contains,
but does not remove, that queueing risk; deployments must leave it inside their configured timing
margin, and the cap must not be raised without parallel read/download clients and a revised timing
argument.

Payment construction, input freeze/thaw, output splitting, and relay calls are serialized, but long
payment-inclusion waits are not. A complete unrelayed transaction is journaled before its selected
key images are frozen, and every durable logical reservation is reconciled before another wallet
coin-selection call. A committed `awarded` payment relay has wallet priority over uncommitted
reservation cleanup, startup reconciliation, new payment construction, and output maintenance;
awarded relays are
earliest-deadline first. Output maintenance also yields to any prepared payment operation.
Cleanup RPC or wallet-store failures retry only in the worker which owns that reservation and do not
stop unrelated recovery workers. Paid proof-request creation is nonce-ordered through the dedicated
requester, but multiple requests already present in recovery state may wait and verify concurrently.
Only an unresolved signed-request invocation holds that nonce-ordering gate. EVM transactions use
contiguous nonces. Unacknowledged or recovering bids and unconsumed settlements retain lowest-nonce
priority; [acknowledged bids may be pipelined](docs/BID_PIPELINING.md) while awaiting receipts. Later
nonces still cannot execute on-chain before earlier ones are consumed. The earliest-deadline
settlement which is actually proof-ready takes priority over fresh bids. A non-ready earlier swap
does not block it. One process-owned state repository serializes durable updates. Independent async
gates serialize only signing, wallet spending, and paid proof submission, without serializing chain,
PoW, or proof waits across swaps.
Before signing each new bid, the solver reserves the exact Monero inputs selected for that payment
and checks aggregate bond, bid-gas, settlement-gas, and three-attempt SP1 funding for every
outstanding swap. Configuration validation charges serialized EVM confirmation time for every
configured concurrent slot while long Monero/proof waits remain parallel. The first
transaction adopts the dedicated signer's confirmed nonce at the exact block used for simulation;
every subsequent allocation advances a durable nonce high-water mark which remains after completed
records are removed. A terminal swap whose signed bid was never confirmed first rebroadcasts the
exact durable transaction and waits for a canonical receipt—even a revert consumes the nonce—before
becoming terminal. State rejects a duplicate, gap, wrong signer, wrong chain/contract, or
calldata/state mismatch. Do not use the dedicated Ethereum signer or SP1 requester outside this solver;
external nonce use violates the operating model and is not repaired automatically.
The Ethereum EOA may first deploy the settlement contract, provided that deployment is canonically
confirmed with no transaction left pending before the solver signs its first EVM transaction. That
first durable solver transaction is the nonce-domain handoff: afterward the EOA is exclusive to this
solver even while the process is stopped, until the state domain has been permanently drained and
retired. Receiving funds does not consume the EOA nonce and remains safe.

An unresolved bid keeps its exact Monero inputs and prospective ETH/proof funding reserved. Once the
canonical auction result proves that the bid lost, the wallet inputs are verified thawed in the same
durable transition that marks the swap `expired`. Multiple wins remain active and wait independently
for payment inclusion, qualifying PoW, or proofs while only short wallet, prover-submission, and EVM
nonce boundaries serialize.

Before committing a bid, failed pricing or preflight releases the transient worker when there is
no durable reservation to clean up. Such rejection is a normal outcome, not a process-fatal worker
error. Once a bid has been durably committed, pricing is no longer consulted: the process remains
active and retries provider, daemon, wallet, and prover failures behind the same safety checks. Every irreversible
boundary is durable, so after a host or process restart, run the same command; it discovers new
intents and resumes every recorded nonterminal swap from its durable phase.

An automatic service restart must use the same OS user, configuration, persistent state/key paths,
wallet account, and artifact filesystem, with no overlapping solver process. Prefer absolute paths;
otherwise configure a fixed systemd `WorkingDirectory` and order the persistent mount before the
service. A short restart is recoverable, but elapsed chain time still counts against each swap's
deadline. Startup launches every existing recovery worker before attempting to reconcile the
dedicated wallet's account-zero freeze flags in both directions. Failure is reported without
stopping those workers; every fresh bid repeats the reconciliation before its balance-gated
preflight and immediately before coin selection, and therefore remains blocked until it succeeds.

The state schema is strict and atomically replaced. It includes each payment's sensitive wallet
relay metadata and selected key images plus, when present, only the selected rebalance source and
the exact unresolved maintenance transaction. It does not persist an `incoming_transfers`
inventory snapshot. Terminal swap records are removed after any persisted EVM
nonce is canonically consumed and all input reservations are released; bond-loss evidence remains
durable separately. A possibly relayed but still unconfirmed payment retains its terminal record
and freezes, halting new bids rather than risking reuse. The autonomous runner never thaws that
reservation based on transaction absence. A save
is refused before replacing the last recoverable file if JSON would exceed 16 MiB. The durable EVM
nonce high-water mark survives terminal-record removal. Each save opens the parent directory before
renaming, syncs the temporary file, atomically replaces the state path, and retries the parent
directory sync up to three times. A failure before replacement restores the prior in-memory
snapshot. If every post-replacement directory sync fails, the process retains the new snapshot,
poisons the shared state store, and stops rather than allowing stale memory to overwrite the new
path. Before trusting the first existing component in the state-directory traversal, startup syncs
that component's containing directory; this closes a prior process interruption between `mkdir`
and its parent sync. Startup then creates each missing component separately and syncs its containing
directory before creating the next component, followed by a sync of the final state directory before
accepting a snapshot. Thus both a newly created directory's namespace entry and later state-file
replacements must be durable; a persistent storage fault prevents automatic recovery from
proceeding.

Witness and proof artifacts are first written and synced at exact `.partial` paths, then atomically
replace the final path followed by a parent-directory sync. Each bounded SP1 response is likewise
saved as an exact request-specific `.network-proof` before decoding. Restart prefers that copy,
repeats every local proof check, and regenerates the SDK and EVM files. A retry removes only its
own interrupted partial before rebuilding. The sibling `<state filename>.artifacts` directory is
an exclusive namespace:
configuration loading rejects the configuration, state, signer/requester keys, wallet password,
reviewed ELF, or log file inside it and rejects an existing symlink in its place. State loading
requires every recorded artifact path to match its derived per-swap path. Only the solver manages
files in this directory; writers and cleanup derive their paths without repeated cross-swap scans.
Manual `build-witness`, `chainjump-prover submit`, and `chainjump-prover resume` commands derive
these paths and provide no arbitrary destination option.
After `settled` or `expired`, the runner removes that swap's exact `.witness`,
`.proof`, `.evm-proof.hex`, request-specific recovery files, and corresponding partial files.
It then syncs the artifact directory so those unlinks are durable and retains the directory even
when empty. The terminal state record remains scheduled recovery work until every required removal
and directory sync succeeds; startup retries cleanup and
defers a failed attempt to the swap's worker. Only then does the runner forget the record. Unknown
files and artifacts belonging to other swaps are never removed. There is no artifact garbage
collector or oldest-file eviction. If files in the managed directory reach
`maximum_artifact_storage_mib`, committed recovery continues and fresh bids stop until usage falls
below the threshold.

The derived settlement timing reserve and proof-latency estimate govern new-bid admission only.
Once a bid is signed, neither estimate blocks recovery. A separate
`minimum_seconds_before_payment` loss limit still applies before pre-bid payment construction and
again before the irreversible relay boundary:
if less than the configured time remains,
the solver does not reserve a new payment or initiate relay of XMR when settlement success is too
unlikely. Immediately before the first relay call, the
solver durably records that relay may have started. From that point the cutoff no longer applies,
because a lost RPC response may hide a sent transaction; exact-transaction relay recovery,
confirmation, proof generation/recovery, and settlement continue while the freshest healthy
exact-block EVM snapshot remains strictly below the immutable `deadlineTimestamp`.

Bid admission additionally verifies the reviewed ELF and both key identifiers, exact requester key, program
registration, current prover quote/caps, and live requester balance immediately before the locked
aggregate reservation/signing boundary. No cached prover result authorizes a bid. Pricing,
prover-readiness, preflight, and candidate-specific failures block new bids only. If any committed
worker encounters an error, a durable recovery hold blocks all new bids while every committed swap
keeps retrying. Restart re-arms the hold only for phases interrupted inside an ambiguous
prover-submission or EVM operation; an uncommitted `payment_preparing`/`payment_prepared` record is
thawed and discarded. Ordinary auction, confirmation, qualifying-PoW, known-proof, and
other read-only waits resume without being classified as failures. A confirmed settlement-deadline
loss or `SwapExpired` event won by this signer instead
sets a separate durable bond-loss halt. It blocks every fresh bid across restarts without stopping
other committed swaps and is shown in `status`; no successful operation or restart clears it
automatically. After investigating and fixing the cause, stop the runner and acknowledge the exact
loss before restarting:

```bash
./target/release/chainjump-solver --config config/solver.toml \
  resume-bidding --acknowledge-loss 0xSWAP_ID
./target/release/chainjump-solver --config config/solver.toml run
```

The one-process operating rule requires the autonomous runner to be stopped before this command. It
preserves all loss evidence and records an acknowledgement timestamp. Every recorded loss must be
acknowledged individually; bidding remains halted while any loss is unacknowledged, and any later
loss halts it again.

Primary Monero RPC failure creates a separate persistent halt. Qualified relay RPCs may finish
existing transactions only; neither successful recovery nor a systemd restart enables new bids.
After repairing the primary, stop the runner and use
`resume-bidding --acknowledge-monero-rpc-failure`. This records acknowledgement without contacting
RPCs and leaves bond-loss and recovery holds intact. The next startup must freshly qualify the
primary and every configured relay before new bids resume. The authoritative list, operator
signals and acknowledgement procedure are in [BIDDING_HALTS.md](docs/BIDDING_HALTS.md).

An expired swap whose first Monero relay result was ambiguous can retain its exact payment inputs
indefinitely. With the autonomous runner stopped, inspect that payment using only its swap ID:

```bash
./target/release/chainjump-solver --config config/solver.toml \
  recover-terminal-payment 0xSWAP_ID
```

The command validates the durable signed transaction and cross-checks the trusted daemon. A trusted
confirmation records the payment height and safely releases the spent-input reservation. A trusted
mempool entry retains it. When the trusted daemon reports absence, the command queries every
configured relay; any relay sighting, unavailable/divergent daemon, or unanimous absence retains the
reservation. Absence is not proof that another peer cannot later rebroadcast the signed transaction.

Only after separate incident investigation may the operator explicitly accept that residual risk
and release the still-unspent inputs:

```bash
./target/release/chainjump-solver --config config/solver.toml \
  recover-terminal-payment 0xSWAP_ID \
  --abandon 0xEXACT_DURABLE_PAYMENT_TXID \
  --acknowledge-delayed-rebroadcast-risk
```

Abandonment requires the exact durable txid, unanimous current absence from the trusted daemon and
all configured relays, relay responses at or beyond the recorded relay tip and near the trusted tip,
and every recorded key image to be unspent at the trusted daemon. It rechecks the trusted daemon
immediately before thaw, then verifies and stores the wallet thaw before clearing the logical
reservation. This is a manual loss-risk decision, not an
automated recovery policy: an unqueried peer may still rebroadcast the transaction later. Clearing
the input reservation does not acknowledge a recorded bond loss; use `resume-bidding` separately
after its root cause is fixed.

Unreadable/inconsistent state or a worker panic terminates the process for supervisor alerting
instead of being hidden by an internal restart.

You do not run `prepare-payment`, `relay-payment`, or `settle` yourself during normal operation.
`resume-bidding` and `recover-terminal-payment --abandon` are only for explicit post-incident
operator decisions. Artifact paths are derived from the state directory and swap ID;
artifact-producing commands do not accept an output path. `status`, `preflight`, and the individual
phase commands are retained for inspection and controlled diagnostics.

Award confirmation persists the exact auction-closed block number and hash, waits for configured
canonical depth, and verifies the live winner against the bid-time intent snapshot. The same anchor
is checked again immediately before the solver sends XMR. The enforced two-block minimum prevents a
replaceable current tip from authorizing relay under the supported one-block reorganization model;
reorganizations replacing two or more blocks remain unsupported. The transaction was already signed
and its inputs frozen before bidding; after the finalized award check the runner does not wait for
any additional Monero blocks before relaying it. The configured `minimum_seconds_before_payment`
cutoff is checked both when reserving the payment and immediately before initiating relay after the
live award and anchor are revalidated.

The solver accepts `minPaymentHeight` through the next block after the trusted Monero daemon's
tip. Thus `tip + 1` is immediately relayable, while `tip + 2` is rejected rather than waited on.
Pre-bid payment reservation and relay repeat that check. If the process stops before the wallet
response is journaled, no bid or freeze exists and the unrelayed result can be forgotten. Once the
complete response is journaled, `payment_preparing` means the logical reservation exists but all
wallet freezes may not yet have been verified; `payment_prepared` means they were. A restart in
either pre-bid phase thaws the recorded key images, deletes the uncommitted record, and returns the
intent to fresh pricing and preflight. Once `bid_broadcast` is durable, recovery never replaces its
bound Monero transaction.

Every confirmation poll observes the exact txid through the selected qualified daemon (primary,
or a recovery relay with bidding halted) before asking the wallet
to verify its proof. A well-formed `missed_tx` response is an ordinary absent observation, not a
wallet-proof failure. If the payment is still not included after two trusted-daemon Monero blocks,
the solver offers the same stored raw bytes directly to the trusted daemon when that observation is
absent, then sends them to every configured `rebroadcast_daemon_urls` endpoint. At least one remote
must clearly accept them. That acceptance durably completes the one-time fallback, but it never
establishes trusted transaction presence or inclusion. A lost response is retried safely because
the bytes cannot change; no new transaction is constructed. Admission and relay timing reserve the
two-block detection delay plus one further inclusion block before proof and EVM reserves. These
three blocks are deadline budget for a stalled payment, not a pre-payment delay. The freshest
healthy EVM timestamp is checked before the direct trusted-daemon send and again immediately before
every remote relay call. Once the immutable settlement deadline is reached, the solver sends the
stalled payment to no additional Monero daemon.

Proof recovery is automatic too. Stdin is uploaded before the paid boundary, then every attempt
durably records its exact signed `RequestProof` bytes, fixed requester nonce, start, deadline, base
fee, price cap, and configured prover whitelist before invocation. New and recovered requests
require a nonempty whitelist. Recovery reuses the exact signed list without rewriting it. The SP1
SDK's retrying high-level request method is deliberately not used. A crash before invocation leaves
a provably prepared request which recovery sends; once invocation begins, the attempt remains ambiguous until a direct
response or exact history match.
Recovery may retransmit only the identical signed bytes and never allocates a fresh nonce for that
attempt. The shared SP1 client is acquired before the request start/deadline are chosen and remains
owned across signing, both durable markers, and the RPC. Expiry while queued therefore leaves the
attempt prepared and provably unsent instead of consuming a paid slot. Stdin resource identifiers
are limited to 4 KiB, the request domain must be exactly 32
bytes, and the complete signed protobuf is limited to 8 KiB both before persistence and during state
validation.
If a response is interrupted, the runner recovers every history match bound to the exact stdin URI,
Network VK hash, limits, time window, transaction nonce, and dedicated requester. All matching IDs remain in
state; fulfilled candidates are tried until one has the exact expected public values and passes
local Groth16 verification. Status plus artifact retrieval has one ten-second end-to-end timeout;
bounded decoding runs outside the client lock with a separate ten-second timeout. Proof bodies are
streamed and decoded under a fixed 8 MiB ceiling; the SDK's unbounded artifact download path is not
used. Missing URIs, transport/stream errors, timeouts, decoder-task failures, and declared or streamed
size violations are retryable; an oversized response is discarded without buffering more than 8
MiB. Before the SDK verifier runs, the solver requires the pinned SP1 version, numerically parses and
canonicalizes five decimal public inputs of at most 78 encoded bytes each, and requires an exact
704-character hexadecimal Groth16 encoding; leading-zero and other numerically equivalent forms
accepted by the pinned SDK are therefore accepted locally. Bounded trailing bincode data in a
network artifact is ignored, matching the SDK decoder. The solver removes the unused development
proof representation. Download, decoding, public-values, and cryptographic failures share one retry
policy. An unusable cached or fresh download is discarded, and the request remains eligible for a
fresh download. Retry count and next time are durable: failures receive 2-, 4-, and 8-second
backoffs, then 30-second polling until the immutable settlement deadline. Exhausting the quick
budget permits a replacement paid attempt under the existing three-attempt cap while the earlier
request continues slow retries. Production client startup rejects `SP1_CIRCUIT_MODE=dev`.

The complete witness is made available as public stdin to Succinct, but only the configured prover
addresses may bid on the solver's proof requests. The example pins the reviewed six-prover active
pool and assumes those identities are not malicious. The whitelist is assignment policy, not witness
confidentiality: the Chainjump protocol and settlement contract do not enforce who can retrieve a
public artifact. Local exact-public-values and cryptographic verification remain mandatory even for
the trusted pool.

The solver waits while any known request is assigned, any auction is still inside
`auction_timeout_seconds`, or an accepted-but-not-yet-visible attempt remains inside its deadline.
Only when none can produce a timely proof may it issue another attempt, and the durable total can
never exceed three requests which exist or may exist. An unchanged requester nonce plus empty
history is never treated as proof of non-submission. Ambiguous attempts remain durable, count toward
the cap, and remain eligible for history matching; no replacement is authorized before their request
deadline. A merely prepared attempt which was provably never invoked may be replaced without using a
paid slot. Old requests are not canceled: late proofs remain eligible and are still polled after a
replacement is submitted. Known candidates are polled before resolving an ambiguous replacement, so
a valid older proof advances immediately to settlement. The replacement tombstone continues to
reserve the requester nonce independently and pauses fresh bids without stopping existing swaps;
after settlement, terminal state is retained until that attempt is found, its nonce advances, or its
signed deadline expires, and it is never replayed merely for cleanup. The
configured prover identity must therefore be dedicated to this solver and must not be used by a
separate process. Multiple candidate IDs may wait concurrently; different swaps do so only when
recovering pre-existing commitments. Only one unresolved paid-response boundary exists across the
requester.

Every paid attempt signs the exact validated base fee and per-PGU cap, so its maximum
base-fee-plus-PGU cost cannot exceed `maximum_total_cost_prove`. Before a new bid is signed, the live
requester balance must cover three full `maximum_total_cost_prove` reservations for that bid and for
every other committed swap below `proof_ready`, plus `requester_balance_cushion_prove`. This is
conservative local accounting rather than an SP1-side lock; exclusive use of the requester key is
therefore mandatory.

The settlement call is permissionless, but the contract always pays the recorded winner. The
assigned prover can derive and submit the settlement from the public witness even before the solver
downloads the completed proof. The runner therefore treats a canonically confirmed `SwapSettled`
event as terminal when the final winner is this solver, including when the proof-bearing txid differs
from the solver's prepared payment. The event txid and canonical block evidence are stored separately
from both the durable local payment and solver-signed EVM transaction. An exact txid match releases
the spent-input reservation immediately. For a different txid, an unrelayed local payment is thawed;
a payment whose relay attempt was already durable is propagated if necessary and retained until its
exact inclusion is independently confirmed. This payment reconciliation does not halt unrelated new
bids. If the solver had already signed its own settlement, that local transaction is confirmed
(normally reverting) to consume its nonce before cleanup. Any ambiguous paid-request tombstone
remains recoverable after either settlement origin. Private, MEV-protected submission endpoints still
keep the solver's own proof calldata out of the public mempool until inclusion; ordinary
public-mempool copying is outside the operating model.

## Preflight policy

Before every bid, the implementation checks:

- exact fixed-guest mainnet address decoding, checksum, curve points, and wallet-RPC agreement;
- a synchronized, non-bootstrap primary Monero daemon and approved recovery relays, with
  successful startup witness-data/PoW-hash qualification and fresh height checks within the configured skew;
- an authenticated loopback official wallet whose account-zero primary address is a valid mainnet
  standard address, differs from the intent recipient, and whose height equals the trusted daemon
  height;
- a non-stale `minPaymentHeight` no greater than the trusted Monero tip plus one;
- a settlement window at least the configured floor and derived settlement timing reserve, and
  intent difficulty no greater than the configured nonzero multiplier of trusted-daemon network
  difficulty;
- unlocked wallet balance, XMR and bond exposure caps, fee reserve, and the primary manually
  configured fixed XMR deduction, plus the ETH cost/profit model only when explicitly enabled;
- exact checked bond-floor arithmetic and bidder ETH balance;
- an EOA bidder with no contract bytecode, plus fixed-gas refund compatibility;
- usable settlement time for award finality, payment inclusion, proof latency, EVM inclusion, and
  safety margin;
- live SP1 requester/program/quote/balance readiness for autonomous bid admission; and
- the exact conservative probability floor for finding a qualifying block within both the time
  budget and the guest's 64-link limit.

These checks are solver policy. They do not turn the protocol into a Monero light client or price
oracle. Read [SECURITY.md](SECURITY.md) and the sibling protocol specification before risking funds.

## Tests

```bash
cargo fmt --all -- --check
cargo test --locked -p chainjump-solver
cargo test --locked -p chainjump-solver-sp1 --all-targets
cargo test --locked --workspace --all-targets -- --test-threads=1
cargo check --locked -p chainjump-solver-sp1 --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --release --locked -p chainjump-solver-sp1 --bins
cargo audit
forge fmt --check
forge lint
forge test --force
```

Foundry tests import the actual sibling production contract and exercise bid/settlement calldata,
proof-to-txid binding, deadline behavior, payout accounting, and a byte-for-byte Rust/Solidity
public-values fixture. Tests never contact Ethereum, Monero, or the SP1 prover network.
The 2026-09-06 host dependency patch updates `h2` to 0.4.16 and `chacha20` to
0.10.2. `cargo audit --deny yanked` passes with no vulnerability-class findings
or yanked packages; nine upstream maintenance warnings and three `lru`
unsoundness warnings remain for separate review. SP1 6.3.1, the guest ELF,
both program-key identifiers, and proof formats are unchanged, so this patch
does not require a new network proof. That SP1 6.3.1 guest's previously pending
proof gate was subsequently closed by the retained protocol evidence.
Validation and earlier dependency reviews are recorded in
[docs/VALIDATION.md](docs/VALIDATION.md).
