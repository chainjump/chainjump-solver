# Chainjump solver

This repository is the deployment-candidate host-side solver for Chainjump protocol v0.4. It bids
in the ETH-to-XMR auction, creates one ordinary Monero payment after the award is final, constructs
the fixed guest witness, submits a resumable SP1 Groth16 request, and settles the immutable
Ethereum contract.

The implementation and offline test suites are complete, but this is not yet an approval to use
real funds. The pinned protocol release explicitly has no proof for its current ELF/vkey and still
requires independent cryptographic, Solidity, economic, privacy, and operational review. No
network proof was generated while implementing or testing this solver. See
[docs/DEPLOYMENT_CHECKLIST.md](docs/DEPLOYMENT_CHECKLIST.md) for the exact remaining gates and
[docs/VALIDATION.md](docs/VALIDATION.md) for local evidence. The solver-facing specification mapping
is recorded in [docs/SPEC_TRACEABILITY.md](docs/SPEC_TRACEABILITY.md). The intentionally narrow
single-owner, single-machine design contract is recorded in
[docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md); new implementation complexity should be rejected when it
serves a deployment outside that model.

The solver is fail-closed around money-moving actions:

- a signed EVM transaction is stored before it is broadcast, so retries resend the same bytes;
- integrity-critical Ethereum reads and confirmed receipts must agree across the primary and at
  least one independently operated secondary provider;
- Monero payment creation and paid proof submission receive durable pre-commit markers; an
  interrupted unrelayed wallet call is safely retried, while each paid proof RPC is one-shot with
  its fixed nonce persisted first and no swap may exceed three total attempts;
- the Monero transaction is created with `do_not_relay`; its official-wallet metadata, exact raw
  bytes, and locally derived `OutProofV2` are persisted together before relay, and the raw bytes,
  fee, transaction keys, proof, and wallet-returned txid are cross-bound;
- downloaded proofs are checked against the exact 320-byte journal and verified locally before
  settlement; and
- durable state is bound to Ethereum mainnet, the contract, and the address derived from the actual
  EVM key; account-zero wallet readiness, the requester derived from its key, runtime, gateway,
  guest vkey, verifier route, and proof-request limits are checked before use.

Normal operation is one continuous, state-driven `chainjump-solver run` command. It scans intents
emitted by the configured deployment, calculates bids itself, and runs admitted swaps through
settlement. It uses the official Monero daemon and wallet RPC interfaces for payment, the official
SP1 SDK for the Groth16 request, and the pinned Chainjump protocol types and guest artifact for
witness/proof binding. The individual phase commands and `chainjump-prover` binary remain available
only as diagnostic tools.

## Source and release pins

The solver consumes `chainjump-protocol` from a sibling checkout at
`../chainjump/crates/protocol`. That checkout must be exactly:

```text
chainjump revision: 3f32ebc2cb946c0d6ebef1dc587a6c88ad3769d1
guest ELF SHA-256:  83454156e181d5d7d220657a25208b1dbba8cdb82d272dbc2921aab5592cc164
program vkey:       0x00185582261b3ea230df6abf45ea8465a99af45f6b20be2b8a6e93409f56df66
```

The sibling layout is deliberate: the solver compiles the predicate's own `Witness` and
`PublicValues` types instead of maintaining a second wire-format implementation. Do not build a
release against an uncommitted or different protocol checkout.

## Prerequisites

- the exact Rust 1.97.1 toolchain selected by `rust-toolchain.toml` and the checked-in `Cargo.lock`;
- Foundry 1.7.1 commit `4072e48705af9d93e3c0f6e29e93b5e9a40caed8`, with Solidity 0.8.35 selected by `foundry.toml`;
- the pinned `chainjump` repository as a sibling;
- one fully synchronized, non-bootstrap Monero mainnet daemon which the operator trusts for all
  chain, transaction, block, and difficulty data;
- one primary and at least one independently operated Ethereum mainnet RPC provider;
- multiple HTTPS Monero propagation-only nodes, separate from the trusted daemon;
- authenticated `monero-wallet-rpc` bound to loopback, with the expected account open, unlocked,
  and refreshed through the trusted daemon height; and
- authenticated or otherwise access-controlled RPC services; every non-loopback Ethereum, Monero
  daemon, and prover endpoint must use HTTPS.

Monero wallet RPC supports the `get_address`, `get_height`, `transfer`, `relay_tx`,
`check_tx_proof`, and `validate_address` calls used here. The daemon must support `get_block`,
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

The repository ignores `/state/`, `*.key`, `*.password`, `*.secret`, all three managed artifact
suffixes, and the default operational `config/solver.toml`. Keep all secret files under the private
state directory even when using a different filename; Git cannot infer that an arbitrary configured
path contains a secret.

`contract_code_keccak` is the Keccak-256 of the actual deployed runtime, including constructor
immutables. Obtain it independently from the reviewed deployment record. A source-build hash is
not a substitute. `deployment_block` is the block containing that deployment; the runner uses it as
the lower bound for provider-agreed `IntentCreated` log scans. On a new state file it scans a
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
Both are strings so parsing remains exact and no floating-point value enters bid arithmetic.

Each executable price must be within 10% of its one-hour TWAP, defined as the equal-time average of
OHLC4 over exactly 60 completed one-minute candles. Each provider-local ETH/XMR ratio must also be
within 10% of the ratio implied by those component TWAPs. KuCoin's and Kraken's executable ETH/XMR
ratios must additionally be no more than 2% apart: the higher ratio may be at most 1.02 times the
lower ratio. Exactly 2% is accepted. A provider error, stale ticker, missing/duplicate candle,
malformed response, or greater deviation blocks new bids. It does not pause any durable phase from
`bid_broadcast` onward. Floating point is not used, and the existing economic, balance, timing, and
exposure limits remain independent rejection checks.

Repeated OHLC prices and zero-volume minutes are accepted; they are normal for a thin XMR market.
"Duplicate candle" means two rows with the same minute timestamp, not two candles with the same
price. A missing minute still blocks bidding because neither exchange documents a safe value with
which to fill it (KuCoin explicitly may omit no-tick intervals). The next bid requires a newly
complete, healthy window; won swaps continue independently of market-data health.

`maximum_bond_wei` and `maximum_xmr` are independent loss-exposure caps. The example XMR cap is
`maximum_xmr = 5`; `monero.fee_reserve_xmr` and the fixed bid subtraction are exact decimal XMR
strings. Three proof-request timeout windows must leave at least 60 seconds inside
`proof_latency_seconds` for local steps. The example therefore reserves 1,860 seconds for the
complete payment-confirmed through locally-verified-proof path: three possible 600-second request
windows plus 60 seconds for local work. The release fixes
the request limits at 6,500,000,000 cycles and 8,000,000,000 PGU in code. Those constants are not a
substitute for measuring a fresh fulfilled proof for the current ELF.

`policy.minimum_settlement_window_seconds` and `policy.maximum_difficulty_multiplier` are
operator-selectable admission limits. The minimum window must cover one parallel award/payment/proof
path, one common safety margin, and one serialized EVM confirmation budget for every configured
concurrent swap. With the example's three-swap limit that derived reserve is 3,300 seconds; the
example independently selects a 7,200-second minimum. The example difficulty multiplier is `4`, but
validation accepts any nonzero integer; the qualification-probability and usable-link checks remain
independent admission limits.
`minimum_qualification_probability_ppm` is also configurable from `999000` (99.9%) through
`1000000`. The example gives each three-confirmation Ethereum receipt 120 seconds; a timeout enters
recoverable exact-transaction rebroadcast rather than abandoning or replacing the transaction.
`minimum_seconds_before_payment` is the hard runtime cutoff for starting XMR payment;
the example uses 600 seconds. Preparation and the first relay attempt require the provider-agreed
EVM timestamp to leave at least that many seconds before `deadlineTimestamp`, so exactly 600 seconds
is accepted and 599 is rejected with the example. The award receipt timeout plus this cutoff must
fit within the solver's minimum accepted settlement window. `maximum_concurrent_swaps` bounds
admission of uncommitted work; the example permits 3. New intents beyond that limit are ignored
before any bid is signed. Every existing commitment always
gets a recovery worker, so lowering the value below the current commitment count temporarily runs
more workers than the new limit instead of stranding an irreversible operation owner.
`storage.maximum_artifact_storage_mib` is the fresh-bid admission threshold for autonomous
witness/proof files; the example permits 1,024 MiB. Existing recovery continues above the
threshold. Runner artifacts live in a directory derived from the exact state filename, and terminal
cleanup removes only the three exact files belonging to that swap. Unknown files are never deleted.
Proof monetary configuration uses operator-facing PROVE units:
`maximum_price_per_billion_pgu_prove` is whole PROVE per 1,000,000,000 PGU, while
`maximum_total_cost_prove` and `requester_balance_cushion_prove` are whole PROVE balances. The
cushion must be at least one maximum-cost request and is never allocated to new bid exposure. The
solver performs checked conversion to SP1's 18-decimal base units only at the SDK boundary.

The example and minimum accepted EVM finality depth are three blocks. Raising `confirmations` is
supported; lowering it below three is rejected.

Validate local configuration without network access:

```bash
cargo run --locked -- --config config/solver.toml check-config
```

`ethereum.secondary_rpc_urls` is mandatory. Contract calls, canonical block identities, account
reads, simulations, and receipts fail closed on disagreement. A new state domain initializes the
dedicated signer's nonce from provider-agreed confirmed state at the common block. After that, the
durable local nonce sequence is authoritative; provider mempools are not consulted. The solver
offers each persisted raw EVM transaction to every configured provider and proceeds when at least
one accepts or already knows its exact local hash. Confirmation depth uses the lowest agreed
provider height; deadline and fee checks use the greatest observed timestamp and base fee.
Every one of those primary and secondary endpoints must provide private, MEV-protected
`eth_sendRawTransaction` submission for initial broadcasts and exact-byte recovery rebroadcasts. It
must keep the transaction out of the public mempool and withhold its bytes and calldata from third
parties outside a protected builder/validator delivery path which prevents copying or front-running
before inclusion. This is an operator-verified service property, not something the solver can derive
from an HTTPS URL, and a public-broadcast fallback is outside the supported deployment.
Primary and secondary Ethereum providers, the trusted Monero daemon, and every Monero relay must
use distinct hostnames—not merely distinct URL paths or API keys on one host.
`monero.daemon_url` is the sole trusted Monero data source.
`monero.rebroadcast_daemon_urls` contains untrusted propagation-only nodes. During fresh-bid
preflight, every relay must report a synchronized mainnet height within
`maximum_tip_skew_blocks` of the trusted daemon; an unavailable or divergent relay blocks new bids
and produces an error, but no committed recovery phase uses that admission check. Relay responses
never supply trusted blocks, transactions, hashes, or difficulty.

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

Build once, then start the solver with one command:

```bash
cargo build --release --locked
./target/release/chainjump-solver run
```

That uses the default `config/solver.toml`; pass `--config PATH` only when the production file lives
elsewhere.

The command continuously scans `IntentCreated` logs through all configured Ethereum providers and
requires exact agreement. It admits at most `maximum_concurrent_swaps` unresolved swaps and
runs an independently resumable task for each. If the configured value is later lowered below the
number already committed, all commitments still run and only new admission remains capped.
Committed swaps are scheduled before transient auction candidates and then by earliest settlement
deadline. When admission is full, additional uncommitted intents are skipped before persistence or
bidding; this intentionally sacrifices opportunity instead of allowing an RPC burst to exhaust the
host. Each transient worker carries the canonical auction-end timestamp derived during discovery and
checks it before reading the live swap on every retry. It exits and releases its slot at auction end
even if the user's `expire()` call has already deleted the live contract record. A Monero
confirmation or proof wait for one swap therefore does not stop bounded discovery or other admitted
work. A worker obtains current fiat prices, calculates the bid, performs preflight,
signs and confirms the bid, waits for the canonical award, prepares and relays XMR only after a win,
confirms and if needed repropagates that payment, builds the witness, requests and locally verifies
the Groth16 proof, then signs and confirms settlement. Losing or rejecting an auction creates no
Monero transaction.

The runner constructs one process-owned client set at startup, including one client for each
configured endpoint; the SP1 clients are initialized once on first use. Each individual client
serializes its calls so two swap workers never use the same client simultaneously. The lock covers
only the active call, not the sleep between receipt, block, PoW, or proof-status polls. Different
endpoints and independent waiting swaps therefore continue concurrently. Contract deployment
attestation is also performed once at startup and reused by every worker.

Payment preparation and relay are serialized only while a worker is using the shared wallet. A
preparing or prepared unrelayed transaction is resolved before another swap may select outputs;
once it is relayed, other swaps may prepare and relay while the first independently waits for
confirmation and qualifying PoW. Paid proof-request creation is nonce-ordered through the dedicated
requester, but multiple requests with durable IDs may wait and verify concurrently. Only an
unresolved one-shot response holds that nonce-ordering gate. EVM transactions use contiguous nonces:
the lowest durable nonce confirms before another transaction is signed, and the earliest-deadline
settlement which is actually proof-ready takes priority over fresh bids. A non-ready earlier swap
does not block it. One process-owned state repository serializes durable updates. Independent async
gates serialize only signing, wallet spending, and paid proof submission, without serializing chain,
PoW, or proof waits across swaps.
Before signing each new bid, the solver reserves XMR, fee, bond, bid-gas, settlement-gas, and three
configured maximum SP1 request costs for every outstanding swap. Timing admission does not multiply
Monero confirmation or proof-generation waits by the active-swap count because those waits run
concurrently. Instead, configuration validation and each intent's preflight reserve one parallel
award/payment/proof path, one common safety margin, and
`maximum_concurrent_swaps * evm_submission_seconds` for nonce-ordered confirmations. The first
transaction adopts the dedicated signer's provider-agreed confirmed nonce at the common block;
every subsequent allocation advances a durable nonce high-water mark which remains after completed
records are removed. A terminal swap whose signed bid was never confirmed first rebroadcasts the
exact durable transaction and waits for a canonical receipt—even a revert consumes the nonce—before
becoming terminal. State rejects a duplicate, gap, wrong signer, wrong chain/contract, or
calldata/state mismatch. Do not use the dedicated Ethereum signer or SP1 requester outside this solver;
external nonce use violates the operating model and is not repaired automatically.

An unresolved bid keeps its prospective XMR, ETH, and proof funding reserved. Once the canonical
auction result proves that the bid lost, its record advances to `expired` and is excluded from every
future aggregate reservation. Multiple wins are allowed to remain active and queue at the shared
wallet, prover, and EVM nonce boundaries.

Before committing a bid, failed pricing or preflight exits without changing state. Once a bid has
been durably committed, pricing is no longer consulted: the process remains active and retries
provider, daemon, wallet, and prover failures behind the same safety checks. Every irreversible
boundary is durable, so after a host or process restart, run the same command; it discovers new
intents and resumes every recorded nonterminal swap from its durable phase.

An automatic service restart must use the same OS user, configuration, persistent state/key paths,
wallet account, and artifact filesystem, with no overlapping solver process. Prefer absolute paths;
otherwise configure a fixed systemd `WorkingDirectory` and order the persistent mount before the
service. A short restart is recoverable, but elapsed chain time still counts against each swap's
deadline.

The state schema is strict and atomically replaced. Terminal swap records are removed after any
persisted EVM nonce is canonically consumed; bond-loss evidence remains durable separately. A save
is refused before replacing the last recoverable file if JSON would exceed 16 MiB. The durable EVM
nonce high-water mark survives terminal-record removal.

Witness and proof artifacts are first written and synced at exact `.partial` paths, then atomically
replace the final path followed by a parent-directory sync. A retry removes only its own interrupted
partial before rebuilding. After `settled` or `expired`, the runner removes that swap's exact
`.witness`, `.proof`, `.evm-proof.hex`, and corresponding partial files. Startup finishes terminal
cleanup interrupted by a process exit. There is no artifact garbage collector or oldest-file
eviction. If files in the managed directory reach
`maximum_artifact_storage_mib`, committed recovery continues and fresh bids stop until usage falls
below the threshold.

The derived concurrent timing reserve and proof-latency estimate govern new-bid admission only.
Once a bid is signed, neither estimate blocks recovery. A separate
`minimum_seconds_before_payment` loss limit still applies before the irreversible payment boundary:
if less than the configured time remains,
the solver does not prepare or initiate relay of XMR, preferring a possible bond loss over sending
payment when settlement success is too unlikely. Immediately before the first relay call, the
solver durably records that relay may have started. From that point the cutoff no longer applies,
because a lost RPC response may hide a sent transaction; exact-transaction relay recovery,
confirmation, proof generation/recovery, and settlement continue while the provider-agreed EVM
timestamp is strictly below the immutable `deadlineTimestamp`.

Bid admission additionally verifies the reviewed ELF/vkey, exact requester key, program
registration, current prover quote/caps, and live requester balance immediately before the locked
aggregate reservation/signing boundary. No cached prover result authorizes a bid. Pricing,
prover-readiness, preflight, and candidate-specific failures block new bids only. If any committed
worker encounters an error, a durable recovery hold blocks all new bids while every committed swap
keeps retrying. Restart re-arms the hold only for phases interrupted inside an ambiguous wallet,
prover-submission, or EVM operation; ordinary auction, confirmation, qualifying-PoW, known-proof, and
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
preserves all loss evidence and records an acknowledgement timestamp. Every recorded loss must be acknowledged individually; bidding
remains halted while any loss is unacknowledged, and any later loss halts it again.
Unreadable/inconsistent state or a worker panic terminates the process for supervisor alerting
instead of being hidden by an internal restart.

You do not run `prepare-payment`, `relay-payment`, or `settle` yourself during normal operation.
`resume-bidding` is only for explicit post-incident acknowledgement. Artifact paths are derived
from the state directory and swap ID. `status`, `preflight`, and the individual phase commands are
retained for inspection and controlled diagnostics.

Award confirmation persists the exact auction-closed block number and hash, waits for configured
canonical depth, and verifies the live winner against the bid-time intent snapshot. The same anchor
is checked again immediately before the solver sends XMR. A deep EVM reorganization therefore fails
closed before payment. The runner begins payment immediately after this finalized award check; it
does not wait for any additional Monero blocks before preparing or relaying the transaction, but it
does require the configured `minimum_seconds_before_payment` to remain. The same cutoff is checked
again immediately before initiating relay after the live award and canonical anchor are
revalidated.

The solver accepts `minPaymentHeight` through the next block after the trusted Monero daemon's
tip. Thus `tip + 1` is immediately relayable, while `tip + 2` is rejected rather than waited on.
Payment preparation and relay repeat that check. If the official wallet call is interrupted in
`payment_preparing`, the runner automatically revalidates the award and asks
`monero-wallet-rpc` to construct a replacement with `do_not_relay = true`. The lost call did not
commit or broadcast a transaction or mark its selected outputs spent. Only a successfully returned
and durably stored transaction can proceed to relay.

If a relayed payment is still not included after two trusted-daemon Monero blocks, the solver sends
the same stored raw bytes to every configured `rebroadcast_daemon_urls` endpoint. At least one must
clearly accept them. A lost response is retried safely because the bytes cannot change; no new
transaction is constructed. Admission and relay timing reserve the two-block detection delay plus
one further inclusion block before proof and EVM reserves. These three blocks are deadline budget
for a stalled payment, not a pre-payment delay. The provider-agreed EVM timestamp is checked before
rebroadcast processing and again immediately before every remote relay call. Once the immutable
settlement deadline is reached, the solver sends the stalled payment to no additional Monero daemon.

Proof recovery is automatic too. Stdin is uploaded before the paid boundary, then every attempt
durably records its fixed requester nonce, start, deadline, exact base fee, and price cap before one
signed `RequestProof` RPC. The SP1 SDK's retrying high-level request method is deliberately not used.
If a response is interrupted, the runner recovers every history match bound to the exact stdin URI,
vkey, limits, time window, transaction nonce, and dedicated requester. All matching IDs remain in
state; fulfilled candidates are tried until one has the exact expected public values and passes
local Groth16 verification. A bad candidate is durably rejected rather than blocking another valid
duplicate. Status plus artifact retrieval has one ten-second end-to-end timeout. Proof bodies are
streamed under a fixed 8 MiB ceiling and decoded with the same bincode ceiling; the SDK's unbounded
artifact download path is not used.

The complete witness may be made available as public stdin to the open Succinct prover network so a
network prover can execute the guest and produce the proof. Witness confidentiality is not enforced
by the Chainjump protocol or settlement contract; it is solely a solver submission policy. Using
private stdin or restricting eligible provers would change that disclosure policy without changing
which proof or public values the protocol accepts.

The solver waits while any known request is assigned, any auction is still inside
`auction_timeout_seconds`, or an accepted-but-not-yet-visible attempt remains inside its deadline.
Only when none can produce a timely proof may it issue another attempt, and the durable total can
never exceed three requests which exist or may exist. A crash after the durable precommit but before
the RPC is recovered from unchanged requester nonce and empty history; that definitively unsubmitted
record is reclaimed rather than consuming one of the three paid slots. It does not cancel old
requests: late proofs remain eligible and are still polled after a replacement is submitted. The
configured prover identity must therefore be dedicated to this solver and must not be used by a
separate process. Multiple candidate IDs and swaps may wait concurrently; only one unresolved
paid-response boundary exists across the requester.

Every paid attempt signs the exact validated base fee and per-PGU cap, so its maximum
base-fee-plus-PGU cost cannot exceed `maximum_total_cost_prove`. Before a new bid is signed, the live
requester balance must cover three full `maximum_total_cost_prove` reservations for that bid and for
every other committed swap below `proof_ready`, plus `requester_balance_cushion_prove`. This is
conservative local accounting rather than an SP1-side lock; exclusive use of the requester key is
therefore mandatory.

The settlement call is permissionless, but the contract always pays the recorded winner. The
supported deployment's private, MEV-protected submission endpoints keep the proof calldata out of
the public mempool until inclusion; public-mempool settlement copying is outside the operating
model. The solver checks that the payment txid was consumed after configured EVM confirmations.

## Preflight policy

Before every bid, the implementation checks:

- exact fixed-guest mainnet address decoding, checksum, curve points, and wallet-RPC agreement;
- one synchronized, non-bootstrap trusted Monero daemon, plus admission-only relay height checks
  within the configured skew bound;
- an authenticated loopback official wallet whose account-zero primary address is a valid mainnet
  standard address and whose height equals the trusted daemon height;
- a non-stale `minPaymentHeight` no greater than the trusted Monero tip plus one;
- a settlement window at least the configured floor and derived concurrent timing reserve, and
  intent difficulty no greater than the configured nonzero multiplier of trusted-daemon network
  difficulty;
- unlocked wallet balance, XMR and bond exposure caps, fee reserve, a conservatively rounded current
  fiat XMR cost, fixed costs, and minimum profit;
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
cargo test --locked
cargo check --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo audit
forge fmt --check
forge lint
forge test --force
```

Foundry tests import the actual sibling production contract and exercise bid/settlement calldata,
proof-to-txid binding, deadline behavior, payout accounting, and a byte-for-byte Rust/Solidity
public-values fixture. Tests never contact Ethereum, Monero, or the SP1 prover network.
`cargo audit` currently reports no vulnerability-class advisory; the pinned SP1 host dependency
graph's informational warnings and applicability review are recorded in
[docs/VALIDATION.md](docs/VALIDATION.md).
