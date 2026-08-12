# Local validation record

This record covers offline and read-only validation performed through 2026-08-12 UTC. It is
engineering evidence, not an independent audit and not a mainnet authorization. No
Monero/Ethereum write and no SP1 proof generation or request occurred.

## Current worktree static validation

The solver simplification and subsequent restart/concurrency/artifact changes have not been
test-run, per the review request. No test executable was run. Test targets were compiled after the
earlier changes, but were not recompiled after the latest cleanup-isolation and wallet-priority
change. The following static checks passed for the current worktree:

- `cargo fmt --all -- --check` in the solver worktree
- `git diff --check` in both worktrees
- `cargo check --no-default-features --bin chainjump-solver --locked`
- `cargo check --bins --locked`, including the default SP1-enabled solver and prover binaries
- `cargo clippy --bins --locked -- -D warnings -A clippy::needless-borrow`
- `cargo clippy --no-default-features --bin chainjump-solver --locked -- -D warnings -A clippy::needless-borrow`

The existing dependency cache in `target/` was preserved. The default-feature check emitted only the
recorded future-incompatibility warning for `proc-macro-error2`; it did not emit a solver warning.

Before release, the current worktree still needs tests which hard-kill every artifact write, resume
all durable records after restart even when the configured fresh-admission limit is lowered, poll
multiple durable proof request IDs from recovery state, and verify that only ambiguous-operation
phases re-arm the recovery hold. Proof-specific coverage must also
hard-kill each fixed-nonce submission boundary, recover multiple matching request IDs, reject an
invalid fulfilled duplicate without blocking a valid one, enforce the durable three-attempt cap,
prove that a definitively unsubmitted precommit does not consume that cap, enforce bounded proof
download/deserialization against slow and oversized bodies, and prove that a replacement is never
submitted while an existing attempt remains timely. Discovery coverage must also expire a no-bid
candidate after repeated pricing/preflight failures and prove its transient worker releases capacity
after the live contract record has been deleted.

The new concurrent-input reservation path has not been test-run. Before release, validation must
place two 4 XMR candidates against one mature 10 XMR output and prove the first unrelayed payment's
key image is journaled, independently parsed, frozen, and verified before its bid, while the second
fails before signing a bid rather than depending on roughly 6 XMR of ten-block-immature change. It
must hard-kill before/after the logical reservation and each freeze, restart the wallet service to
prove durable freezes are replayed before later selection, exercise durable thaw on a lost/reverted
bid, and prove a possibly relayed unconfirmed terminal payment remains frozen and halts admission.
After verified inclusion, inject thaw and wallet `store` failures and prove `payment_confirmed`,
witness construction, proving, and settlement remain independent of wallet-cache writes. It must
also show a large payment can reserve several free mature outputs and that
different swaps continue block, PoW, and proof waits concurrently. Persist a freeze with wallet
`store`, thaw it, then kill the wallet before a later store and prove startup/fresh-bid reconciliation
removes the orphan. For an unspent release, inject thaw and `store` failures and prove solver state
retains the reservation, best-effort re-freezing occurs, no EVM bid is signed, and unrelated
committed workers continue without a supervisor restart. While that cleanup keeps failing, advance a
different swap to `awarded` and prove its stored payment obtains the next wallet turn and relays;
cleanup may resume only after no awarded relay is ready.

## Preceding validation baseline

The detailed results below predate the simplification and current fixes. They must not be read as
test validation of the current worktree.

The recorded toolchains are Rust/Cargo 1.97.1 and Foundry 1.7.1 commit
`4072e48705af9d93e3c0f6e29e93b5e9a40caed8`; Solidity is pinned to 0.8.35 with the Prague EVM,
via-IR, optimizer, and metadata settings in `foundry.toml`.

## Solver

- `cargo fmt --all -- --check`: passed.
- `cargo test --release --locked --all-targets`: 121 library tests, 1 CLI test, and 1 integration
  test passed, including strict configuration/state tests, exact operator-facing XMR parsing,
  configurable bid-formula arithmetic, whole-PROVE proof-unit conversions, fixed Monero vectors,
  Base58/varint/property regressions, and a complete
  mocked wallet/trusted-daemon witness build, exact official-wallet preparation and daemon propagation
  requests, raw-transaction/txid binding, canonical Ethereum receipt/reorg mocks, and the Rust
  public-values fixture shared with Solidity. Recovery tests permit automatic reconstruction only
  from the unrelayed `payment_preparing` phase and require raw transaction state before relay;
  propagation checks cover the exact two-block threshold and the additional inclusion block
  reserved by timing policy.
  The production preflight policy path rejects malformed and valid-checksum wrong-network addresses,
  wallet/address-domain disagreement, unsupported or uneconomic amounts, stale heights, any height
  above the trusted Monero tip plus one, settlement windows below the configured or
  concurrency-derived floor, difficulty above the configurable nonzero multiplier (which has no
  solver-imposed upper bound), and additional infeasible timing/probability combinations.
  The configurable pre-payment deadline reserve is included in admission timing and enforced before
  wallet preparation and relay; regressions accept the exact 600-second example boundary, reject
  one second less before the first relay attempt, recover a durably ambiguous relay against only the
  actual deadline, and retain actual-deadline-only behavior after payment relay.
  Configuration additionally enforces three Ethereum confirmations, hardcoded conservative
  12/120-second Ethereum/Monero timing, at most three blocks of remote-daemon tip skew,
  60-second payment polling, and a 99.9% qualification floor. Ethereum mocks also require
  secondary-provider agreement, canonical success/revert nonce-consumption recovery for terminal bids,
  exact-hash recovery, broadcast fallback through a secondary, and the conservative lowest provider height for
  finality. Autonomous-runner regressions cover exact 80%
  KuCoin / 20% Kraken provider-ratio arithmetic, complete one-hour candle TWAPs, the exact 10%
  deviation boundary, provider-agreed intent-log decoding, recovery-only multi-swap
  XMR/ETH/prover reservations plus the dedicated PROVE cushion, the single-path timing reserve,
  earliest-deadline shared-stage ordering, bounded nonterminal state/task admission,
  committed-work scheduling, recovery of every commitment after the worker limit is
  lowered below the commitment count, terminal nonce recovery, strict schema rejection,
  oversized-save preservation, deterministic managed-artifact paths, exact terminal cleanup, and
  fail-closed artifact admission. The
  persisted auction-closure block hash must
  remain canonical at the configured depth; mocks reject receipt disagreement and deep
  reorganizations. Configuration regressions reject remote cleartext Ethereum, Monero daemon/wallet,
  and prover RPCs while permitting loopback HTTP (including IPv6). The state-driven runner test
  maps every durable phase to its automatic next action and fixes witness/proof paths from the swap
  ID. Proof recovery tests require an exact capped-request history match, adopt a discovered ID,
  wait after any unexplained requester nonce advance, and permit resubmission only after an
  unchanged nonce and visibility grace period. Hardening regressions additionally require distinct
  integrity-provider hosts, authenticated loopback wallet policy, official wallet identity/height
  reads, trust-domain identity changes, signed EVM chain/signer/calldata/hash binding, contiguous
  nonces, phase-valid durable recovery holds, await-free process-state mutex scopes,
  resource-scoped async operation serialization,
  single unresolved wallet preparation, terminal-state torn-transaction rejection, strict
  terminal/final-bid event evidence, and a
  restart-persistent bond-loss latch that rejects every fresh bid until explicit acknowledgement.
  Bond-loss regressions cover exact and idempotent acknowledgement, evidence preservation, multiple
  outstanding losses and CLI parsing. The TWAP fixture uses 60 equal-value candles,
  confirming repeated low-volume prices are accepted while duplicate timestamps and missing minutes
  are rejected.
- `cargo check --release --locked` and
  `cargo check --release --all-targets --no-default-features --locked`: passed for both the normal
  end-to-end solver and the core-only diagnostic build without invoking a network.
- `cargo test --release --locked --lib --no-default-features`: 112 core tests passed in the preceding
  baseline.
- The default SP1 client ELF/vkey and interrupted-request recovery tests passed without a network
  call.
- `cargo clippy --release --all-targets --all-features --locked -- -D warnings`: passed.
- `forge fmt --check` and `forge lint`: passed for solver-owned Solidity.
- `forge test`: 7 passed against the actual sibling production contract, covering exact
  bid/settlement calldata and payout, public-value ABI bytes, deadline boundaries, txid replay,
  proof-to-txid binding, and wrong-route rollback.

## Pinned protocol

- `cargo test --workspace --locked`: 30 passed, 0 failed, 1 documented fixture-printer ignored.
- `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- `forge fmt --check`, `forge lint`, and `forge test --force`: 38 passed, 0 failed; the two optional
  read-only Ethereum fork tests skipped because no RPC URL was supplied.
- Stateful invariants completed 512 runs and 65,536 calls per invariant with zero handler reverts.

## Dependency audit

`cargo audit` scanned 760 lockfile packages and reported no vulnerability-class advisory. It
reported informational unmaintained warnings in the SP1/transitive graph and one soundness advisory,
RUSTSEC-2026-0002, for SP1 6.3.1's `lru 0.12.5`. The affected API is `LruCache::IterMut`; source
inspection found SP1's cache use limited to `get`, `put`, and `push`. The solver's previously pinned
`anyhow 1.0.100` was affected by RUSTSEC-2026-0190 and was upgraded to patched `1.0.103`.

The remaining informational findings still require explicit release review as described in
`DEPLOYMENT_CHECKLIST.md`.

Rust 1.97.1 also reports a future-incompatibility warning in `proc-macro-error2 2.0.1`, reached only
through `dynasm -> sp1-jit -> sp1-sdk` in the default prover graph. The exact pinned toolchain
still builds it; any Rust/SP1 upgrade must resolve or independently accept this upstream warning
before release.

## Intentionally open evidence

- No proof exists for the current pinned ELF/vkey in the protocol repository.
- Current production-input PGU consumption has not been measured by a fulfilled request.
- No current-vkey mainnet gateway call or deployed Chainjump runtime exists to bind into a real
  solver configuration.
- Independent protocol and solver audits remain external gates.
