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
  interrupted unrelayed wallet call is safely retried, while an ambiguous paid proof request is
  never duplicated;
- the Monero transaction is created with `do_not_relay`; its official-wallet metadata and exact raw
  bytes are persisted separately, and the raw bytes must derive the wallet-returned txid;
- downloaded proofs are checked against the exact 320-byte journal and verified locally before
  settlement; and
- the configured Ethereum chain, runtime code hash, gateway, guest vkey, verifier selector, and
  economic immutables are all checked before bidding.

The core solver never generates or requests a proof. Paid proof submission exists only in the
separate, feature-gated `chainjump-prover` executable and requires an explicit `submit` command.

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
- `monero-wallet-rpc` bound to loopback or protected by TLS, with an unlocked solver wallet; and
- authenticated or otherwise access-controlled RPC services; every non-loopback Ethereum, Monero,
  wallet, and prover endpoint must use HTTPS.

Monero wallet RPC supports the `transfer`, `relay_tx`, `get_tx_proof`, `validate_address`, and
`get_transfer_by_txid` calls used here. The daemon must support `get_block`,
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
not a substitute.

`maximum_bond_wei` and `maximum_xmr_atomic` are independent loss-exposure caps. Proof-request
timeout must fit inside `proof_latency_seconds`; this prevents a paid request from remaining live
after the time budget reserved for proving. The example cycle and PGU limits are not a substitute
for measuring a fresh fulfilled proof for the current ELF.

Validate local configuration without network access:

```bash
cargo run --locked -- --config config/solver.toml check-config
```

`ethereum.secondary_rpc_urls` is mandatory. Contract calls, canonical block identities, account
reads, simulations, and receipts fail closed on disagreement. Only the primary `rpc_url` is used
for pending nonce selection and raw EVM transaction broadcast. Confirmation depth uses the lowest
agreed provider height; deadline and fee checks use the greatest observed timestamp and base fee.
`monero.rebroadcast_daemon_urls` contains propagation-only nodes: they never contribute trusted
chain data or quorum votes.

## Safe workflow

Every swap ID and transaction ID is a `0x`-prefixed 32-byte value.

```bash
# Full non-mutating bid preflight.
cargo run --release --locked -- --config config/solver.toml \
  preflight "$SWAP_ID" "$BID_ATOMIC_XMR"

# Sign, persist, broadcast, and confirm the exact-bond bid.
cargo run --release --locked -- --config config/solver.toml \
  bid "$SWAP_ID" "$BID_ATOMIC_XMR"

# Wait for the auction result plus configured EVM finality.
cargo run --release --locked -- --config config/solver.toml \
  confirm-award "$SWAP_ID"

# Create one signed transaction without broadcasting, then relay it explicitly.
cargo run --release --locked -- --config config/solver.toml \
  prepare-payment "$SWAP_ID"
cargo run --release --locked -- --config config/solver.toml \
  relay-payment "$SWAP_ID"

# Require one-block inclusion and build the private guest vector.
cargo run --release --locked -- --config config/solver.toml \
  confirm-payment "$SWAP_ID"
cargo run --release --locked -- --config config/solver.toml \
  build-witness "$SWAP_ID" "state/$SWAP_ID.witness"
```

`confirm-award` persists the exact auction-closed block number and hash, waits for the configured
canonical depth, and verifies the live winner against the bid-time intent snapshot. The same anchor
is checked again immediately before `relay-payment` sends XMR. A deep EVM reorganization therefore
fails closed before payment.

The solver accepts `minPaymentHeight` through the next block after the current quorum-backed Monero
tip. Thus `tip + 1` is immediately relayable, while `tip + 2` is rejected rather than waited on.
Payment preparation and relay repeat that check. Under normal conditions, run `prepare-payment` and
`relay-payment` back-to-back.

If `prepare-payment` is interrupted, run the same command again:

```bash
cargo run --release --locked -- --config config/solver.toml \
  prepare-payment "$SWAP_ID"
```

From `payment_preparing`, the solver revalidates the award and asks the official wallet to construct
a new unrelayed transaction. With `do_not_relay = true`, ordinary `monero-wallet-rpc` does not call
its commit path, broadcast the lost transaction, add it to wallet history, or mark selected outputs
spent. The replacement may have a different txid, inputs, and decoys; only the newly returned and
durably stored transaction can proceed to relay.

If a relayed payment is still not included after two quorum-observed Monero blocks,
`confirm-payment` propagates the stored raw bytes to one deterministic node from
`rebroadcast_daemon_urls`. The selected URL is durably fixed before the call; retries may resend to
that node after an ambiguous result but never widen the set of nodes receiving the payment.

At this point no proof request has been made. Review the deadline, witness digest, requester
balance, and request cap before invoking the separate paid client:

```bash
cargo run --release --all-features --locked --bin chainjump-prover -- \
  --config config/solver.toml account

cargo run --release --all-features --locked --bin chainjump-prover -- \
  --config config/solver.toml submit "$SWAP_ID" \
  --sdk-proof "state/$SWAP_ID.proof" \
  --evm-proof "state/$SWAP_ID.evm-proof.hex"
```

If the process stops after recording a request ID, use `resume`; it never submits another request.
If it stops in `proof_submitting` before recording the ID, first locate the existing request in the
requester's network history, then use `adopt-request`. Do not run `submit` again.

Finally:

```bash
cargo run --release --locked -- --config config/solver.toml settle "$SWAP_ID"
```

The settlement call is permissionless, but the contract always pays the recorded winner. The
solver checks that the payment txid was consumed after configured EVM confirmations.

## Preflight policy

Before every bid, the implementation checks:

- exact fixed-guest mainnet address decoding, checksum, curve points, and wallet-RPC agreement;
- synchronized, non-bootstrap daemon quorum and bounded tip disagreement;
- a non-stale `minPaymentHeight` no greater than the current common Monero tip plus one;
- a settlement window of at least 7,200 seconds and intent difficulty no greater than four times
  quorum-backed network difficulty;
- unlocked wallet balance, XMR and bond exposure caps, fee reserve, configured XMR cost, fixed
  costs, and minimum profit;
- exact checked bond-floor arithmetic and bidder ETH balance;
- EOA/fixed-gas refund compatibility unless explicitly reviewed otherwise;
- usable settlement time for award finality, payment inclusion, proof latency, EVM inclusion, and
  safety margin; and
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
