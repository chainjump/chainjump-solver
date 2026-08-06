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
is recorded in [docs/SPEC_TRACEABILITY.md](docs/SPEC_TRACEABILITY.md).

The solver is fail-closed around money-moving actions:

- a signed EVM transaction is stored before it is broadcast, so retries resend the same bytes;
- integrity-critical Ethereum reads and confirmed receipts must agree across the primary and at
  least one independently operated secondary provider;
- Monero payment creation and paid proof submission receive durable pre-commit markers; an
  interrupted unrelayed wallet call is safely retried, while an ambiguous paid proof response is
  reconciled against the dedicated requester's nonce and request history before any resubmission;
- the Monero transaction is created with `do_not_relay`; its official-wallet metadata and exact raw
  bytes are persisted separately, and the raw bytes must derive the wallet-returned txid;
- downloaded proofs are checked against the exact 320-byte journal and verified locally before
  settlement; and
- the live Ethereum signer, Monero wallet/account, SP1 requester, confirmation policy, proof-request
  parameters, runtime, gateway, guest vkey, and verifier route are pinned into the state trust
  domain and checked before use.

Normal operation is one continuous, state-driven `chainjump-solver run` command. It discovers every
intent emitted by the configured deployment, calculates bids itself, and runs each viable swap
through settlement. It uses the official Monero daemon and wallet RPC interfaces for payment, the
official SP1 SDK for the Groth16 request, and the pinned Chainjump protocol types and guest artifact
for witness/proof binding. The individual phase commands and `chainjump-prover` binary remain
available only as diagnostic tools.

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
- one fully synchronized, non-bootstrap Monero mainnet daemon as the primary data source;
- at least one additional independently operated Monero mainnet daemon for quorum checks;
- one primary and at least one independently operated Ethereum mainnet RPC provider;
- one or more HTTPS Monero propagation-only nodes, separate from the trusted quorum daemons;
- authenticated `monero-wallet-rpc` bound to loopback, with the expected account open, unlocked,
  and refreshed through the trusted daemon height; and
- authenticated or otherwise access-controlled RPC services; every non-loopback Ethereum, Monero
  daemon, and prover endpoint must use HTTPS.

Monero wallet RPC supports the `get_address`, `get_height`, `transfer`, `relay_tx`, `get_tx_proof`,
`validate_address`, and `get_transfer_by_txid` calls used here. The daemon must support `get_block`,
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
principal `P` ETH, the exact atomic-XMR amount remains
`floor(P × weighted_rate × 0.99 × 10^12) - 3,000,000,000`.

Each executable price must be within 10% of its one-hour TWAP, defined as the equal-time average of
OHLC4 over exactly 60 completed one-minute candles. Each provider-local ETH/XMR ratio must also be
within 10% of the ratio implied by those component TWAPs. A provider error, stale ticker,
missing/duplicate candle, malformed response, or greater deviation blocks new bids. It does not
pause any durable phase from `bid_broadcast` onward. Floating point is not used, and the existing
economic, balance, timing, and exposure limits remain independent rejection checks.

Repeated OHLC prices and zero-volume minutes are accepted; they are normal for a thin XMR market.
"Duplicate candle" means two rows with the same minute timestamp, not two candles with the same
price. A missing minute still blocks bidding because neither exchange documents a safe value with
which to fill it (KuCoin explicitly may omit no-tick intervals). The next bid requires a newly
complete, healthy window; won swaps continue independently of market-data health.

`maximum_bond_wei` and `maximum_xmr_atomic` are independent loss-exposure caps. Proof-request
timeout must fit inside `proof_latency_seconds`; this prevents a paid request from remaining live
after the time budget reserved for proving. The example cycle and PGU limits are not a substitute
for measuring a fresh fulfilled proof for the current ELF.

Validate local configuration without network access:

```bash
cargo run --locked -- --config config/solver.toml check-config
```

`ethereum.secondary_rpc_urls` is mandatory. Contract calls, canonical block identities, account
reads, simulations, and receipts fail closed on disagreement. Every provider constrains pending
nonce selection: the first durable transaction requires exact agreement, and afterward no provider
may report a nonce above the next contiguous local nonce. The solver offers each persisted raw EVM
transaction to every configured provider and proceeds when at least one accepts or already knows
its exact local hash. Confirmation depth uses the lowest agreed provider height; deadline and fee
checks use the greatest observed timestamp and base fee.
Primary and secondary providers, and each trusted Monero daemon, must use distinct hostnames—not
merely distinct URL paths or API keys on one host.
`monero.rebroadcast_daemon_urls` contains propagation-only nodes: they never contribute trusted
chain data or quorum votes.

Set `expected_signer_address`, `expected_primary_address`, and `expected_requester_address` from
independently derived public identities. The solver refuses a replaced key or different open wallet
even when the RPC and secret-file paths are unchanged. Once state exists, its trust-domain digest
also prevents silently changing these identities, EVM confirmation depth, reviewed artifacts, or
paid-request parameters during recovery. Connectivity endpoints and tighter bid-admission/exposure
policy remain repairable without rewriting state.
The production wallet policy uses account index zero; `subaddress_indices` may restrict which of
that account's spendable subaddresses fund payments.

## Safe workflow

Build once, then start the solver with one command:

```bash
cargo build --release --locked
./target/release/chainjump-solver run
```

That uses the default `config/solver.toml`; pass `--config PATH` only when the production file lives
elsewhere.

The command continuously scans `IntentCreated` logs through all configured Ethereum providers and
requires exact agreement. Each nonterminal intent gets an independently resumable worker, so a
Monero confirmation or proof wait for one swap does not stop discovery or bidding for another. A
worker obtains current fiat prices, calculates the bid, performs preflight, signs and confirms the
bid, waits for the canonical award, prepares and relays XMR only after a win, confirms and if needed
repropagates that payment, builds the witness, requests and locally verifies the Groth16 proof, then
signs and confirms settlement. Losing or rejecting an auction creates no Monero transaction.

Payment preparation and relay are serialized across workers and processes. A preparing or prepared
unrelayed transaction must be resolved before another swap may ask the wallet to select outputs;
bidding, confirmation, and proof work remain concurrent. A separate lifetime lock rejects a second
autonomous runner or overlapping state-mutating diagnostic command using the same state file.
Before signing each new bid, the solver reserves XMR, fee, bond, bid-gas, settlement-gas, and the
configured maximum SP1 request cost across every outstanding swap. It also derives a local nonce
floor from all persisted raw EVM transactions. The first transaction adopts the dedicated signer's
provider-agreed pending nonce; thereafter an external nonce advance, duplicate, gap, wrong signer,
wrong chain/contract, or calldata/state mismatch is rejected. Do not use the Ethereum signer or
SP1 requester outside this state domain.

Before committing a bid, failed pricing or preflight exits without changing state. Once a bid has
been durably committed, pricing is no longer consulted: the process remains active and retries
provider, daemon, wallet, and prover failures behind the same safety checks. Every irreversible
boundary is durable, so after a host or process restart, run the same command; it discovers new
intents and resumes every recorded nonterminal swap from its durable phase.

Bid admission additionally verifies the reviewed ELF/vkey, exact requester key, program
registration, current prover quote/caps, and live requester balance immediately before the locked
aggregate reservation/signing boundary. No cached prover result authorizes a bid. Pricing,
prover-readiness, preflight, and candidate-specific failures block new bids only. If any committed
worker encounters an error, a durable recovery hold blocks all new bids while every committed swap
keeps retrying; the hold is re-armed after every restart and clears automatically as recovery makes
progress. A confirmed settlement-deadline loss or `SwapExpired` event won by this signer instead
sets a separate durable bond-loss halt. It blocks every fresh bid across restarts without stopping
other committed swaps and is shown in `status`; no successful operation or restart clears it
automatically. After investigating and fixing the cause, stop the runner and acknowledge the exact
loss before restarting:

```bash
./target/release/chainjump-solver --config config/solver.toml \
  resume-bidding --acknowledge-loss 0xSWAP_ID
./target/release/chainjump-solver --config config/solver.toml run
```

The command refuses to run beside the autonomous runner, preserves all loss evidence, and records
an acknowledgement timestamp. Every recorded loss must be acknowledged individually; bidding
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
closed before payment.

The solver accepts `minPaymentHeight` through the next block after the current quorum-backed Monero
tip. Thus `tip + 1` is immediately relayable, while `tip + 2` is rejected rather than waited on.
Payment preparation and relay repeat that check. If the official wallet call is interrupted in
`payment_preparing`, the runner automatically revalidates the award and asks
`monero-wallet-rpc` to construct a replacement with `do_not_relay = true`. The lost call did not
commit or broadcast a transaction or mark its selected outputs spent. Only a successfully returned
and durably stored transaction can proceed to relay.

If a relayed payment is still not included after two quorum-observed Monero blocks, the solver
propagates the stored raw bytes to one deterministic node from `rebroadcast_daemon_urls`. The
selected URL is durably fixed before the call; retries may resend to that node after an ambiguous
result but never widen the set of nodes receiving the payment. Admission and relay timing reserve
the two-block detection delay plus one further inclusion block before proof and EVM reserves.

Proof recovery is automatic too. The solver registers the reviewed program before recording the
requester's nonce and submission time. A recorded request ID is resumed directly. If the submit
response was interrupted, the runner searches the dedicated requester's history for the exact vkey,
Groth16 mode, limits, price cap, and time window. It adopts a match automatically; with an unchanged
nonce it waits through a visibility grace period before safely trying again, and with an advanced
nonce but no visible match it keeps reconciling instead of blindly creating another request. The
configured prover identity must therefore be dedicated to this solver and must not be used by a
separate process. The state machine also permits only one unresolved paid proof request in that
requester domain at a time.

The settlement call is permissionless, but the contract always pays the recorded winner. The
solver checks that the payment txid was consumed after configured EVM confirmations.

## Preflight policy

Before every bid, the implementation checks:

- exact fixed-guest mainnet address decoding, checksum, curve points, and wallet-RPC agreement;
- synchronized, non-bootstrap daemon quorum and bounded tip disagreement;
- an authenticated loopback official wallet whose configured account address matches durable state
  and whose height lies within the trusted daemon range;
- a non-stale `minPaymentHeight` no greater than the current common Monero tip plus one;
- a settlement window of at least 7,200 seconds and intent difficulty no greater than four times
  quorum-backed network difficulty;
- unlocked wallet balance, XMR and bond exposure caps, fee reserve, a conservatively rounded current
  fiat XMR cost, fixed costs, and minimum profit;
- exact checked bond-floor arithmetic and bidder ETH balance;
- EOA/fixed-gas refund compatibility unless explicitly reviewed otherwise;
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
