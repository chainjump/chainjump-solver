# Local validation record

This record covers offline and read-only validation performed through 2026-08-13 UTC. It is
engineering evidence, not an independent audit and not a mainnet authorization. No
Monero/Ethereum write and no SP1 proof generation or request occurred.

## Current worktree static validation

The solver simplification and subsequent restart/concurrency/artifact changes have not been
test-run, per the review request. No test executable was run. On 2026-08-13, the current test sources
were compile-checked in both supported feature shapes:

- `cargo check --tests --locked`
- `cargo check --tests --no-default-features --locked`
- `cargo fmt --all` followed by `git diff --check`

The existing dependency cache in `target/` was preserved. Both compile-only checks completed without
a solver warning; the default-feature graph emitted only the recorded future-incompatibility notice
for `proc-macro-error2`.

Sixty-seven regression tests were added in the current worktree. They are source and compilation
evidence only until they are executed. The added coverage includes:

- fresh-intent `N + 1` anchoring, changed creation hashes, complete live-snapshot changes, manual
  fresh-bid prohibition, and speculative-reservation cleanup;
- exact proof total-cost arithmetic, fixed signed-request fields, three-attempt accounting,
  unchanged-nonce ambiguity, duplicate request candidates, older-proof progress during an ambiguous
  replacement, terminal requester tombstones, and terminal cleanup eligibility;
- retryable missing/oversized proof URIs, declared and streamed 8 MiB limits, independent bounded
  decoding, pre-verification Groth16 field limits, identical-malformed-body confirmation, durable
  quick/slow backoff, request-specific downloaded-proof paths and cleanup, bounded SDK-orphan
  decoding, bounded local recovery reads, settlement-deadline termination, and production circuit
  mode;
- state-file URI/domain/signature bounds, candidate-to-attempt and timestamp binding, malformed
  artifact retry invariants, exact-deadline history acceptance without timely-request status, strict
  rejection of legacy state/config fields, and atomic artifact replacement/capacity behavior;
- `do_not_relay` one-destination wallet construction with one or several inputs, disjoint concurrent
  key-image reservations, current-spendability balance accounting, primary-recipient rejection,
  durable thaw-before-state-delete ordering, store-failure re-freezing, restart reconciliation of
  active and orphan freezes, and confirmed-payment progress/recovery without daemon or wallet I/O;
- awarded-payment priority over uncommitted cleanup, no-bid expiry before a deleted live-state read,
  restart recovery-hold classification, active terminal tombstone workers, provider-skew boundaries,
  remote-relay height admission boundaries, the exact two-block Monero rebroadcast threshold,
  permissionless settlement before proof download/signing and after local signing, distinct local
  and external origins, consumed local nonce retention, restart persistence, exact txid matching,
  and canonical event refetch/reorg rejection.

Before deployment, these tests still need to be executed. Process-level fault-injection rehearsals
must additionally hard-kill the solver/wallet at each durable state, artifact, freeze, thaw, signed
request, and RPC-invocation boundary. A wallet-backed rehearsal must reproduce the numerical
10 XMR/4 XMR/4 XMR single-output case, and transport fixtures must exercise genuinely delayed or
truncated HTTP/gRPC bodies. Those are runtime and external-component gates, not claims established by
the compile-only work recorded here.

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
  retain every invoked ambiguity despite an unchanged nonce, replay only durable exact signed bytes,
  and permit a replacement only after the original request deadline. Hardening regressions additionally require distinct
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
