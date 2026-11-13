# Local validation record

As of 2026-11-12, independent review is not required before real-fund deployment;
it is strongly recommended before large amounts of real funds are risked. Dated
references below to mandatory independent review or external audit gates describe
the earlier policy. See [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md) for the
current technical requirements and review recommendations.

## Connection-bound wallet Digest authentication (2026-11-13 UTC)

The RPC client now drains the bounded HTTP 401 challenge body before sending its
authenticated request. Monero binds the Digest nonce to the connection; leaving
the challenge unread could make the HTTP pool open a different connection and
receive another 401. A local delayed-body reproduction failed with the previous
release and the regression now verifies both requests use the same connection.
The challenge retains the existing 32 MiB response limit. Authentication failures
do not automatically retry a transaction RPC.

Workspace release tests passed **366 tests, zero failures**. The existing live
wallet integration test remained ignored and the unchanged full guest/key test
was explicitly filtered out. The delayed-body regression passed separately too.
Workspace release Clippy with `-D warnings`, Rust formatting and `git diff --check`
passed. The existing `proc-macro-error2` future-compatibility notice remains.
The earlier funded run used the previous release and failed concurrent admission
after a 30-second wallet preparation timeout; this authentication correction is
not evidence that the separate provider-latency problem has been resolved or
that the full live suite passed.

## Verified wallet TLS fingerprints (2026-11-13 UTC)

HTTPS wallet daemon selection now verifies a fresh connection's certificate chain
and hostname using `monero.wallet_daemon_ca_file`, then passes the verified leaf
certificate's SHA-256 fingerprint to `set_daemon`. Wallet certificate verification
stays enabled and its CA-file argument is empty. Fresh selection handles certificate
renewal without reusing an earlier TLS connection; the configured CA bundle is now
read by the solver.

The former offline wallet test only established that `set_daemon` accepted the
configuration. It missed Monero's rejection of intermediate certificate chains in
that RPC's non-chain certificate mode. The replacement integration test passed
with official Monero v0.18.5.1 and an isolated unfunded wallet: real wallet refreshes
connected to CakeWallet, MoneroDevs and MoneroSafe over HTTPS. An incorrect
fingerprint and an empty CA bundle were rejected. The test remains opt-in because
it requires an installed wallet binary, a CA bundle and reachable public nodes.
It sends no payments or paid proof requests.

Workspace release tests passed **365 tests, zero failures**. The live wallet test
was ignored by that run and passed separately; the unchanged full guest/key
derivation test was explicitly filtered out. Both production binaries rebuilt
successfully. Workspace release Clippy with `-D warnings`, Rust formatting and
`git diff --check` passed. The existing
`proc-macro-error2` future-compatibility notice remains unchanged.

## Local RandomX fallback (2026-11-12 UTC)

The subsequent controlled-failover instrumentation adds a local
`monero_wallet_daemon_selected` event after successful wallet daemon selection.
It records only hostname, port and TLS use, allowing the live harness to check
selection of a recovery relay after restarting the wallet. It sends no external
notification and logs no credentials or URL paths. Workspace release Clippy and
formatting passed for this diagnostic-only change; the funded scenario is recorded
separately by the deployment harness when exercised.

Missing or empty daemon PoW hashes now use `randomx_sp1::hash` on a blocking worker.
The existing block/seed validation is reused, and the provider pool shares a
512-entry cache keyed by block hash and seed hash. One computation runs at a time;
cancelling a waiter does not cancel or duplicate the computation. Malformed
nonempty daemon hashes still fail. Startup qualification allows 30 seconds,
including hashing and queueing. The guest, program key and settlement predicate
are unchanged.

The mainnet block 3804906 regression matched the retained hash and network
difficulty in 3.17 seconds. It exercises concurrent providers, cancellation,
cache eviction, and both parts of the cache key. Restricted-provider regressions
cover startup and witness construction, ordinary reads without PoW, and rejection
of inconsistent blocks and malformed/orphaned seed headers.

`cargo test --release --locked --workspace --all-targets -j2 -- --test-threads=1
--include-ignored` passed **365 tests, zero failed or ignored**, including the
current guest/key derivation check and the isolated unfunded wallet test. This
also rebuilt the production binaries and exercised their offline CLI tests.
Workspace release Clippy with `--no-deps -- -D warnings`, Rust formatting and
`git diff --check` passed. The existing `proc-macro-error2` future-compatibility
notice remains unchanged.

The rebuilt solver library also passed full read-only startup qualification against
`https://node.monerosafe.com`, `https://xmr-node.cakewallet.com:18081`, and
`https://node.monerodevs.org:18089`. All three had returned empty requested PoW
hashes. Qualification completed in 3.786 seconds; a subsequent cached block/seed
read completed in 0.100 seconds. The check used temporary isolated state and no
wallet calls, payments, Ethereum transactions or paid proofs. Production settings
and services were not changed.

## SP1 6.10 release and dependency validation (2026-11-12 UTC)

The solver now pins protocol revision `f15a5a5b7409d968e8c10b6382ae7f2ced364870`.
Its retained current-guest proof passed local verification, Ethereum gateway
verification through both replacement RPC endpoints, and production-contract
settlement on an Ethereum fork. The positive cached-proof recovery regression
now uses that proof and the embedded production key, without a historical-key
override. See the protocol's `evidence/sp1-6.10.0-network-proof/` bundle for the
request, artifact hashes, reproducible guest build, cost and verification evidence.

- `cargo test --release --locked --workspace --all-targets -j2 -- --test-threads=1
  --include-ignored`: **362 passed, zero failed or ignored**. This includes the
  full program/SDK/key derivation test and the official Monero v0.18.5.1 wallet
  HTTPS daemon-selection test, using an isolated unfunded offline wallet.
- Workspace release Clippy with `-D warnings`, Rust formatting, Forge formatting
  and lint passed. All **7 Solidity solver/production-contract tests** passed.
- The final lockfile upgrades `rustix` to 1.1.6. Fresh `cargo audit` still reports
  the `crypto-bigint` timing advisory, an `lru` unsoundness warning and nine
  unmaintained-package warnings. This is **not a clean dependency audit**; see
  [the dependency assessment](DEPENDENCY_REVIEW_2026-11-12.md) for exposure and
  remaining work before increasing funded service capacity.

These are release and provider diagnostics, not a completed live seven-intent
deployment run. No current-release solver service or funded swap is claimed here.

## Fulfillment review of recent simplifications (2026-11-06 UTC)

Reviewed `eb5b214..5cde5f2`, covering removal of earlier-release recovery, unified proof retries,
and startup artifact-path validation with retained directories. No critical regression was found
under the documented same-release restart and trusted-local-filesystem assumptions. Payment relay,
Monero fallback, Ethereum settlement signing, and deadline gates are unchanged by this diff.

The review traced downloaded-proof persistence through final artifact installation and durable
`ProofReady`: the request-specific download remains available until both final files and state are
saved. Invalid downloads remain retryable, replacements retain the three-paid-attempt cap, and a
valid earlier request can finish while a replacement remains ambiguous. Exact public values,
cryptographic verification, and the settlement selector still gate acceptance. Terminal cleanup
continues to sync deletions before forgetting a swap and retains state when cleanup fails.

Added a positive cached-proof regression using the retained real proof and its historical key in
the test only; production still requires the embedded current-release key. The test reopens state
after an interruption between SDK-file installation and EVM-file/state installation. Despite five
earlier artifact failures and an ambiguous replacement, candidate processing recovers the saved
download without a network fetch, installs the EVM proof, persists `ProofReady`, retains the payment
txid and pending-attempt accounting, and survives another state reopen. The focused test passed.
This is local recovery evidence, not a funded live swap or a measured per-swap failure probability.
Production code was not changed by the review.

- Workspace all-target tests: 360 passed, zero failures. The optional real-wallet test remained
  ignored. The unchanged program/SDK/key derivation test
  `prover::tests::reviewed_elf_and_both_vkey_identities_are_fail_closed` was explicitly skipped;
  embedded-key validation and retained-proof verification passed.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting, and `git diff --check`
  passed. The existing `proc-macro-error2` future-compatibility notice remains unchanged.

## Artifact startup validation and retained directory (2026-11-06 UTC)

State loading now requires each saved witness, SDK proof, and EVM proof path to match its derived
per-swap path. Configuration loading retains the operational-file and directory checks. Removed
repeated cross-swap path/alias scans from witness construction, proof polling, and terminal cleanup.
The documented trusted-host model reserves artifact-file management to the solver. Cleanup retains
the artifact directory, including when empty, and still syncs file deletions before forgetting a swap.
This supersedes the historical directory-removal and repeated alias-check behavior below.

- Workspace all-target tests: 359 passed. The optional real-wallet test remained ignored and
  `prover::tests::reviewed_elf_and_both_vkey_identities_are_fail_closed` was skipped as before; the
  program, SDK version, and embedded key are unchanged.
- Regressions cover startup rejection of cross-swap/wrong-kind/external recorded paths, missing
  terminal artifacts, cleanup isolation, retained empty-directory reuse, directory-sync failure and
  retry, and terminal cleanup after restart. Receipt-recovery fixtures now use their actual state
  location and distinct managed paths for each swap; all receipt-recovery tests passed.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting, and `git diff --check`
  passed. The existing `proc-macro-error2` future-compatibility warning remains.
- Net reduction: 159 production Rust lines and 10 test lines, including comments and blank lines.

## Unified proof-download retries (2026-11-06 UTC)

Download, decoding, public-values, and cryptographic failures now share the existing durable retry
counter and 2/4/8/30-second backoff. Unusable cached and fresh downloads are discarded. Removed
malformed-body hashes, identical-response observation counts, and permanent candidate rejection.
After quick retries, the existing logic permits a replacement under the three-paid-attempt cap;
earlier requests remain eligible for slow retries until the immutable settlement deadline. All
proof checks, size/time bounds, cached-download recovery, and paid-request journaling remain.
This supersedes the historical malformed-body and permanent-rejection behavior described below.

- Workspace all-target tests: 359 passed, with the optional real-wallet test ignored and
  `prover::tests::reviewed_elf_and_both_vkey_identities_are_fail_closed` explicitly skipped. The
  unchanged program, SDK version, and embedded key do not require the expensive key-derivation test
  for this cleanup.
- The new regression exercises repeated malformed downloads, public-values mismatch, and failed
  cryptographic verification through cached-download recovery. It checks deletion, durable retry
  counts across restarts, replacement eligibility, continued retries of earlier requests, no
  invalid proof advancing settlement, and stopping at the settlement deadline. Existing cap,
  pending-submission, backoff, proof-shape, and retained-proof verification tests also passed.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting, and `git diff --check`
  passed. The existing `proc-macro-error2` future-compatibility warning remains.
- Net reduction: 279 production Rust lines and 10 test lines, including comments and blank lines.

## Removal of earlier-release recovery (2026-11-06 UTC)

Removed orphan final-SDK-proof recovery, previous-release proof-request limits, empty-whitelist
recovery, and state-loading defaults for missing bid acknowledgement, Monero incident, and output
maintenance fields. Current-version exact-request replay and request-specific proof-cache recovery
remain. This supersedes the historical compatibility results below.

- Core all-target tests: 316 passed; the optional real-wallet test remained ignored.
- SP1 all-target tests: 46 passed with
  `--skip prover::tests::reviewed_elf_and_both_vkey_identities_are_fail_closed`, for 362 passing tests
  across the two runs. The initial workspace run was interrupted during that expensive key-derivation
  test; the program, SDK version, and embedded key were unchanged. Embedded-key validation and the
  retained-proof verification test passed.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting, and `git diff --check`
  passed. The existing `proc-macro-error2` future-compatibility warning remains.
- Net reduction: 204 production Rust lines and 71 test lines, including comments and blank lines.

## Further fulfillment review and real-wallet compatibility (2026-11-06 UTC)

Continued reviewing the startup-only RPC changes against the pre-RPC baseline, tracing signed-bid
recovery, awarded payment relay, confirmation, witness rebuilding, and cached proof/settlement paths.
Two remaining problems were corrected:

- Successful daemon reads could keep a failed payment submission retrying the primary indefinitely.
  A failed submission whose exact transaction cannot be observed now selects a fallback and persists
  the primary bidding halt. The existing workflow retries the same stored metadata through the wallet
  after fresh EVM deadline checks. Initial and alternate-settlement relay share this behavior.
- HTTPS `set_daemon` enabled TLS but omitted the certificate configuration required by official
  Monero wallet RPC. An isolated, unfunded, offline wallet running installed v0.18.5.1 reproduced
  the rejection. Selection now explicitly supplies `monero.wallet_daemon_ca_file`, defaulting to
  `/etc/ssl/certs/ca-certificates.crt`, while retaining certificate verification. Both the default
  and an overridden CA-bundle path succeed in the real-wallet regression. See the upstream
  [wallet RPC implementation](https://github.com/monero-project/monero/blob/v0.18.5.1/src/wallet/wallet_rpc_server.cpp#L4442).

Wallet selection returns the endpoint actually configured, so failure handling applies to the
submission endpoint. Removed the extra direct-raw retry branch and the local-wallet failure tests
and documentation. Startup-only checks, the existing wallet retry path, deadline checks, and the
persistent bidding halt remain; there is no automatic return to a failed primary.

New tests invoke the actual `relay_payment` workflow against local Ethereum, daemon, and wallet
fixtures with valid durable awarded state. They cover submission failure while reads work, successive
relay failures, restart with a persistent halt, exact payment preservation, and expiry during fallback
selection preventing any further send. Existing exact-transaction reconciliation, queue,
single-provider witness, startup, and cached-recovery regressions remain in the suite.

The installed-wallet regression is opt-in because CI need not have `monero-wallet-rpc` installed:
`cargo test --locked --offline -p chainjump-solver --lib -j 2 official_wallet_accepts_verified_https_daemon_selection -- --ignored --test-threads=1`.
It starts its own temporary offline wallet, makes no payment, and changes no running service.
This validates wallet configuration compatibility, not a funded end-to-end outage rehearsal.

Final-source validation:

- Core all-target tests: 315 passed (312 unit and three integration); the optional real-wallet
  test was run separately and passed.
- Solver CLI tests: four passed, for 320 passing tests across these runs.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting, and `git diff --check`
  passed. The existing dependency future-compatibility notice remains unchanged.
- Compared with `ff56fec`, production Rust decreased by five physical lines, including comments
  and blank lines. The remaining additions are tests and documentation.

## Fulfillment review of the simplified RPC changes (2026-11-06 UTC)

Reviewed the implementation at `697966d` against the pre-RPC baseline, concentrating on already
signed bids, exact payment relay, confirmation, witness construction and restart/proof recovery.
Three reproducible issues were corrected:

- Concurrent daemon requests could remain queued on a failed provider, incurring separate
  30-second HTTP timeouts before reaching a working fallback. Shared endpoint selection now
  notifies waiting/in-flight requests when an actual failure causes rollover. Ordinary reads
  follow the fallback; pinned witnesses and broadcasts return to the workflow before retrying.
  Healthy queueing alone does not cause a failure or persistent halt.
- After an ambiguous wallet relay, a valid missing-transaction response could be treated as a
  primary outage, unnecessarily excluding the working primary from all fulfillment. Both wallet
  relay recovery paths now use exact-transaction observation. Absence leaves the payment unresolved
  for the existing deadline-checked retry path. Transaction identity, inclusion/pool consistency
  and double-spend checks remain enforced.
- Raw transaction rejection or accepted-but-not-relayed responses could also unnecessarily
  exclude a working primary. Transaction outcomes are now checked outside provider-failure
  handling. Busy, malformed and untrusted/bootstrap responses still fail over. Rejection is
  still returned as an error and never recorded as successful propagation. These status/flag
  distinctions match the [Monero RPC implementation](https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/rpc/core_rpc_server.cpp).

The new regressions exercise a blackholed primary with three concurrent reads; healthy requests
whose aggregate queue time exceeds 30 seconds; absent-payment recovery using identical stored
metadata; a lost wallet response resolved through a relay; and complete witness construction from
the primary after a transaction rejection while the relays are unavailable. The last case also
checks that busy/bootstrap responses still establish the primary-failure halt.

The review traced the final EVM deadline checks before wallet relay/raw rebroadcast, the persistent
new-bid gate, single-endpoint witness retries, and cached-witness/proof recovery without Monero RPCs.
The acknowledgement CLI help was corrected to describe state-only acknowledgement followed by
startup qualification. Relative to `697966d`, production Rust increased by 23 physical lines and
tests by 290, including comments and blank lines. No live payment or service deployment was performed.

Final-source validation:

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  314 passed (311 unit and three integration), including 21 failover regressions.
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  four passed, for 318 tests across these suites.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting and `git diff --check`
  passed. The existing dependency future-compatibility notice remains unchanged.

## Further Monero RPC simplification (2026-11-06 UTC)

Endpoint selection and read retries now share one ordered candidate list; each ordinary read tries
each eligible endpoint at most once. Pinned witnesses and sends still return to the existing workflow
before retrying. Startup miner/payment checks share transaction fetching, inclusion checks and the
existing transaction-hash routine. The separate halt-reporting functions and timestamp readers are
consolidated.

Operator acknowledgement now only records durable state with the runner stopped. The next startup
must qualify all providers before admitting new bids; a still-failing primary sets the persistent
halt again. Previous entries describing network checks inside acknowledgement are superseded.

Compared with `bc73152`, production Rust decreased by 47 lines, including comments and blank lines.
The net production addition since `014c388` is 591 lines across all RPC-related work:

| Source area | Net added production lines |
| --- | ---: |
| RPC selection and startup coordination (`monero_rpc.rs`) | 253 |
| Startup witness-data validation (`monero.rs`) | 98 |
| Durable state, CLI and runner reporting | 162 |
| RPC/wallet integration and other call sites | 78 |

Validation at the pinned protocol revision:

- Core all-target tests: 309 passed (306 unit and three integration), including 16 failover tests.
  Coverage includes exhausted relays recovering without primary reuse, mandatory startup checks
  after acknowledgement, witness rebuilds, wallet serialization and payment deadline ordering.
- Solver CLI tests: four passed.
- Workspace all-target Clippy with `--no-deps -- -D warnings`, formatting and `git diff --check` passed.
  The existing dependency future-compatibility notice remains unchanged.

Tests use local fixtures. No live payment or service deployment was performed.

## Simplified Monero RPC integration (2026-11-06 UTC)

The existing daemon client now owns provider selection directly. Removed the separate endpoint/pool
wrapper, forwarding methods, typed retry-error layer, wallet HTTP interceptor, wallet relay guard,
extra wallet-selection mutex, provider failure timestamps and separate RPC cooldown. Startup
qualification, current-height validation, the durable bidding halt and operator acknowledgement remain.

Ordinary reads try qualified fallbacks. A witness pins one endpoint for its whole attempt and returns
to the existing workflow recovery loop on failure. Raw transaction sends are also pinned and return
before any retry. Wallet selection is explicit under the existing wallet-operation gate; payment
relay holds that gate across selection, final EVM checks and sending the stored payment. Fresh payment
and maintenance construction check the bidding halt in their workflows. Confirmation skips wallet
selection/proof calls when the trusted daemon reports the payment absent.

Compared with `f2e93e6`, production Rust decreased by 262 lines, including comments and blank lines.
The net production addition since before the RPC work is now 638 lines. Tests now exercise actual
pending-work witness construction and the existing wallet gate, plus a newly failing first fallback
after a primary startup outage. The block, transaction and PoW validation logic is preserved.

Validation in the shared checkout at the pinned protocol revision:

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 308 tests passed (305 core unit and three integration), including 15 failover regressions.
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  all four CLI tests passed.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. The existing dependency
  future-compatibility notice remains unchanged.

Earlier records describe historical implementations. Their separate RPC cooldown and per-call wallet
interception are superseded by this change. No live payment or service deployment was performed.

## Startup-only Monero qualification and one-way failover (2026-11-06 UTC)

At operator request, full Monero suitability checks now run once per client startup. The separate
acknowledgement command creates a fresh client and performs its startup checks before clearing the
durable halt. There is no periodic timer, background requalification, or automatic return to a failed
primary, even after restart. Qualified relays can finish existing commitments; an endpoint that fails
startup qualification requires repair and process restart before it can become eligible.

One immutable batch of startup results replaces mutable qualification caches and probe/RPC race
handling. Ordinary relay failures retain the existing 30-second retry cooldown. Wallet daemon
selection, exact-payment relay and final deadline checks are preserved. The 14 failover tests pass,
covering once-only concurrent initialization, startup height agreement, primary exclusion after
recovery/restart, relay outage recovery, durable bidding halts, witness retry and wallet relay ordering.
Tests specific to the removed periodic refresh and recovered-primary behavior were removed or replaced.

Validation in the shared checkout at the pinned protocol revision:

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 307 tests passed (304 core unit and three integration).
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  all four CLI tests passed.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. The existing dependency
  future-compatibility notice remains unchanged.

Compared with `b93f0e2`, production Rust decreased by 118 lines and tests by 209 lines, including
comments and blank lines. The net production addition since before the RPC work is now 900 lines.
Validation uses local fixtures; no live payment or service deployment was performed.

Earlier records below describe historical implementations; their periodic rechecks and recovered-primary
last-resort behavior are superseded by this change.

## Recovered primary remains available for fulfillment (2026-11-06 UTC)

The primary-failure bidding halt previously also excluded the primary from every recovery operation,
even after it returned. This could strand an existing commitment when the relays were unavailable.
Recovery now prefers qualified relays after failure but retains a qualified, recovered primary as a
last resort. A working recovery provider remains selected. Startup and 15-minute checks continue to
refresh every provider; none of this acknowledges the incident or allows new bids/payment construction.

A regression first failed against the old behavior. It now verifies normal rollover to a working
relay, loss of that relay, primary recovery, exact stored-payment relay and complete witness building
through the primary, rejection of fresh payment construction, and persistence of the bidding halt
across restart. Ordinary recovery uses stored qualification results without extra full probes.

The initial in-place test run was blocked by the protocol source guard because unrelated untracked
protocol fixtures were present in the shared sibling checkout. Validation therefore used isolated
solver/protocol worktrees at the pinned protocol revision `66a3168eae0922a5b862bbe681f5d1f25027f589`.
The modified Rust files were compared byte-for-byte with the working solver checkout. The shared
protocol work was neither staged nor changed.

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 309 tests passed (306 core unit and three integration), including 16 failover tests.
- The recovered-primary regression passed again after adding complete-witness assertions.
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  all four CLI tests passed.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. The existing dependency
  future-compatibility notice remains unchanged.

The isolated Cargo runs used `--config 'build.build-dir="/root/experiment/.cargo-build"'` to share
compiled dependencies. Validation used local fixtures; no live payment, proof request or service
deployment was performed.

## Monero concurrency and payment relay review (2026-11-06 UTC)

A second review closed three additional gaps:

- A successful probe already in flight could erase a newer RPC failure and its retry cooldown.
  Probe publication now preserves failures observed after that probe started.
- Temporary HTTP errors were missing the typed transport cause needed to preserve previously
  verified capabilities. HTTP 5xx, 408 and 429 now use the existing recovery cooldown; invalid
  witness data and other HTTP failures still invalidate qualification. Error URLs remain stripped.
- Wallet `set_daemon` could run after the final payment deadline check. Payment relay now completes
  daemon selection first and holds it through final award/deadline validation and the exact send.
  This also avoids recording relay ambiguity when daemon selection fails before any send is possible.

The first two new regressions failed before their fixes. The payment regression advances its
simulated clock during daemon selection, rejects the expired payment without sending it, and
verifies that an allowed send performs no hidden selection RPC after the final deadline check.
The full-probe schedule and persistent bidding-halt requirements are unchanged.

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 308 tests passed (305 core unit and three integration), including 15 failover tests.
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  all four CLI tests passed.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. The existing dependency
  future-compatibility notice remains unchanged.

Validation used local fixtures; no live provider failover, payment or service deployment was performed.

## Monero cache and recovery review (2026-11-06 UTC)

Review of the scheduled suitability change reproduced and fixed three regressions:

- A relay falling behind after qualification could remain selected during recovery. Normal status
  responses now enforce the configured skew against the highest observed tip inside the failover
  operation, without launching extra capability probes.
- Parallel qualification could publish an early, lagging provider as eligible even though the final
  batch reported a height disagreement. The completed batch now invalidates those results regardless
  of completion order or another provider's failure, and latches a lagging primary.
- A transient scheduled connection failure could strand recovery until the next 15-minute check.
  Previously verified capabilities now survive transport failures for recovery after the existing
  30-second cooldown. Actual capability loss still requires successful full requalification, and
  fresh admission remains blocked after a failed check.

The `prepare-payment` inspection command no longer starts unnecessary Monero probes. The full-probe
schedule and explicit acknowledgement requirement are unchanged.

- All three new regression tests were observed failing before their fixes. The suite also covers
  both a lagging primary and a lagging relay in a batch containing a separate primary outage.
- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 305 tests passed (302 core unit and three integration), including 12 failover tests.
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  all four CLI tests passed.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. The existing dependency
  future-compatibility notice remains unchanged.

Validation used local fixtures. No live service, deployment, wallet or provider configuration changed.

## Scheduled Monero suitability checks (2026-11-05 UTC)

Full suitability probes now run at startup and on their own 15-minute timer. Bid admission and
payment-provider selection read the stored results without launching probes. Normal synchronization,
height, balance and transaction checks remain in place. Wallet-error diagnosis uses only a direct
daemon status lookup; explicit acknowledgement still fully qualifies endpoints before clearing a
persistent primary-failure halt. Background checks continue on recovery relays while that halt is
active. The existing wallet-maintenance/payment-polling interval is unchanged.

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 302 tests passed (299 core unit and three integration), with no failures or ignored tests.
  The nine failover regressions include request-count assertions that unqualified admission and
  provider selection cannot launch probes, and that ordinary reads, admission and wallet selection
  reuse background results even after chain growth. A scheduled refresh detects lost capabilities.
  Restart recovery refreshes relays without clearing the persistent halt.
- `cargo test --locked --offline -p chainjump-solver-sp1 --bin chainjump-solver -j 2 -- --test-threads=1`:
  all four CLI tests passed.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. The existing dependency
  future-compatibility notice remains unchanged.

Validation used local fixtures; no live service deployment or RPC-provider changes were performed.

## Monero suitability and persistent recovery-only failover (2026-11-05 UTC)

The primary and every configured recovery relay are qualified for witness-data and requested
PoW-hash support before fresh bidding. Primary failure records an independent durable halt;
qualified relays finish existing commitments and acknowledgement requires fresh checks. Wallet
daemon selection is reapplied after restart. [BIDDING_HALTS.md](BIDDING_HALTS.md) lists the two
operator-acknowledged latches, automatic recovery holds, fatal errors and operator signals.

- `cargo test --locked --offline --workspace --all-targets -j 2 -- --test-threads=1`:
  all 349 tests passed (296 core unit, three core integration, 41 SP1 adapter, and nine adapter
  binary/integration tests), with no failures or ignored tests. This includes offline reproduction
  of the pinned SP1 program-key artifact and both key identities.
- After the final broadcast-retry boundary and two additional regressions,
  `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 301 tests passed (298 core unit and three integration), with no failures or ignored tests.
- The eight local Monero fixture tests cover missing/malformed PoW and witness data, primary
  outage/restart/return, mid-witness rollover with the whole witness rebuilt on one relay,
  unsuitable-relay rejection, ordinary PoW waiting, wallet restart and selection serialization,
  rejection of fresh wallet transactions during recovery, broadcast errors returning to the
  workflow before another attempt, and draining all qualification results before returning errors.
  State and CLI regressions cover shared/durable halts, old snapshots without the optional field,
  failed-save poisoning, independent bond-loss acknowledgement and explicit command arguments.
- `cargo clippy --locked --offline --workspace --all-targets -j 2 --no-deps -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check` passed. Cargo reports an existing
  future-compatibility notice for dependency `proc-macro-error2` 2.0.1; it is not a current lint failure.

Monero tests use local synthetic daemon/wallet servers. No live daemon/wallet failover, paid proof
request or deployment was performed. Real-provider capability and outage rehearsal remain in the
[deployment checklist](DEPLOYMENT_CHECKLIST.md).

## Explicit state initialization (2026-09-21 UTC)

Normal state opens require an existing checkpoint. The autonomous runner validates it before
creating network clients, so missing state cannot reach wallet reservation reconciliation.
The separate offline `init-state` command writes and synchronizes the first owner-only snapshot
without overwriting any existing file, including one created concurrently. It is a one-time
setup command and must never be included in service restart commands.

- `cargo test --locked --offline --workspace --all-targets -j 2 -- --test-threads=1`:
  all 339 tests passed (287 core unit, three core integration, 41 SP1 adapter, and eight adapter
  binary/integration tests), with no failures or ignored tests.
- New regressions cover missing and lost checkpoints, durable initialization, existing/invalid
  checkpoints, dangling symlinks, a competing checkpoint created during publication, and
  exhausted initial directory-sync retries. Binary tests exercise offline initialization without
  wallet/prover credentials, repeated initialization refusal, and startup rejection before network
  clients or wallet reconciliation. Existing recovery fixtures explicitly initialize once and
  reopen their saved checkpoints when simulating a restart.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 2 -- -D warnings`:
  passed. Only the existing upstream `proc-macro-error2` future-compatibility notice remains.
- Rust formatting and `git diff --check` passed.

Cargo validation ran with only loopback networking available. No dependency, durable-state format,
contract, guest ELF, or program key changed. The deployment harness is updated separately to call
`init-state` only at fresh-suite setup and to require existing state for every process start.
No live checkpoint was initialized or rewritten, and no live solver, wallet RPC, payment,
network proof, or deployment test was started.

## Five-times admission-policy headroom (2026-09-10 UTC)

The checked-in solver configuration now selects `maximum_difficulty_multiplier = 5` while the
website remains at 4x. The 999000 ppm qualification minimum and all runtime admission/RPC logic
are unchanged. This is policy headroom between difficulty observations, not a change from the
solver's last-block difficulty reference to the website's next-block reference.

- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 281 core unit tests and three integration tests passed.
- Boundary regressions accept exactly 5x, reject values above it, and preserve explicitly configured
  2x and 4x policies. The new regression accepts website 4x terms at equal difficulty, a `D + 1`
  increase, and the 25% observation-margin boundary. Larger differences are still rejected.
- At the example two-hour window, 32 candidate blocks give a modeled 999207 ppm probability at
  exactly 5x. Raising the configured probability floor above that value still rejects the intent;
  the multiplier does not bypass the independent probability check.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 2 -- -D warnings`:
  passed for the core and SP1 adapter, including binary/test targets. Only the existing upstream
  `proc-macro-error2` future-compatibility notice remains. Formatting and `git diff --check` passed.
- The two targeted deployment-harness config-rendering tests passed. An isolated renderer check
  confirmed it inherits multiplier 5 and probability floor 999000 from this template.
- The broader harness `test_release_and_render.py` run passed 14 of 16 tests. Two release-source
  checks failed at its pre-existing solver revision pin `47bbe39`, which already differed from
  solver HEAD `83f382c` before this policy change. The broader release checks are not certified by
  these results; no release pins were advanced to suppress that failure.

All test/lint commands ran with only loopback networking available. Existing journal-bound test
configurations were not rewritten, and no solver was started or restarted. No website, harness
source, contract, guest, program key, dependency, or durable-state format changed; no network proof
or deployment test was run. Newly rendered configurations inherit the updated template, subject
to the harness's separate release-pinning requirements.

## Expired-intent discovery filtering (2026-09-10 UTC)

Discovery retains the strictly decoded event auction-end timestamp and skips closed auctions
before creation-header reads. Live candidates still require the canonical creation hash and an
event timestamp matching the creation timestamp plus the deployed auction duration. The existing
bounded rejection cache, value ordering, worker limits, and committed recovery are unchanged.

- The new discovery regression failed against the previous implementation: one live intent and
  expired intents across 60 creation blocks caused 63 numbered-header reads before returning the
  candidate. The fixed path requires only three: two log-range anchors and one live creation
  header. An all-expired scan requires only its two range anchors. The removed creation reads
  also eliminate their associated provider probes.
- Regressions cover exact expiry, repeated scans after rejection-cache pruning/cursor rotation,
  unavailable expired headers, live creation-hash replacement, and inconsistent live auction
  timestamps. Parser assertions retain `u64::MAX` exactly and reject an overflowing timestamp.
- `cargo test --locked --offline -p chainjump-solver --all-targets -j 2 -- --test-threads=1`:
  all 280 core unit tests and three integration tests passed; none failed or were ignored.
- `cargo test --locked --offline -p chainjump-solver --lib discovery_ -j 2 -- --test-threads=8`:
  all five matching tests passed concurrently.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 2 -- -D warnings`:
  passed for the core and SP1 adapter, including binary/test targets. Only the existing upstream
  `proc-macro-error2` future-compatibility notice remains.
- Rust formatting and `git diff --check` passed. Cargo checks ran in a network namespace with only
  loopback enabled; the SP1 adapter was compile/lint checked, not runtime-tested in this change.

No durable-state format, dependency, contract, guest ELF, or program key changed. No live solver,
mainnet RPC probe, payment, network proof, or deployment test was run.

## Canonical receipt recovery after rejected rebroadcast (2026-09-10 UTC)

Bid recovery, settlement recovery, and terminal nonce cleanup no longer require
a fresh private-writer acknowledgement before checking the exact transaction's
canonical receipt. A failed broadcast performs one receipt-read pass; without a
valid receipt it returns for normal worker retry, rather than delaying delivery
retries through the receipt timeout. Acknowledged transactions retain their
existing receipt polling. Both paths use the same hash, confirmation-depth,
canonical-block, and execution-status validation. Signing and admission guards
are released before reading receipts. Only genuine writer acknowledgement sets
the bid acknowledgement field; a failed replay never clears a prior one.

- `cargo test --release --locked --offline --workspace --all-targets -j 1 --
  --test-threads=1`: all 328 tests passed (278 core unit, three core integration,
  41 SP1 adapter, and six adapter binary/integration tests), with no failures or
  ignored tests. The entire run used a network namespace with only loopback
  enabled, including verification of the retained network proof with the saved
  program key.
- The focused `cargo test --locked --offline -p chainjump-solver --lib
  receipt_recovery -j 2 -- --test-threads=1` run passed all nine matching tests
  with only loopback networking enabled.
- The same unoptimized core test binary also passed all 278 unit tests under
  loopback-only isolation with one test thread; none failed or were ignored.
  All nine focused tests also passed with eight parallel test threads.
- Eight new workflow regressions reopen a saved journal after simulated crash,
  independently reject both writers' replay/lookup paths, and serve canonical
  receipts from a separate reader. They cover bids, settlements, both terminal
  nonce kinds, successful and reverted execution, unavailable writer services,
  real/prior/missing acknowledgements, unchanged raw bytes, and release of signer
  priority for another paid, proof-ready swap. The reader never receives raw
  transactions. Successful settlements still require `usedTxid` at the receipt's
  canonical block.
- Twenty negative cases across the four workflow/transaction combinations cover
  missing, failed, wrong-hash, shallow, and reorged receipt reads. Each preserves
  the journal byte-for-byte and leaves signer priority blocked, while returning
  before the normal three-second receipt-poll sleep.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 1 --
  -D warnings`: passed. Only the existing upstream `proc-macro-error2`
  future-compatibility notice remains.
- All seven solver-owned Foundry tests passed with `forge test --offline` under
  the same network isolation. Rust formatting and `git diff --check` passed.

The initial unoptimized workspace build exhausted local disk while compiling
SP1 dependencies. Validation switched to the existing release cache after
removing only rebuildable debug compiler outputs, not saved keys, proofs, or
journals.

Only solver host code, tests, and documentation changed. No durable-state format,
contract, guest ELF, saved program key, dependency, or financial limit changed.
No live solver, network proof, payment, endpoint probe, or deployment test was
run. The requirement that private writers include genuinely unmined reverting
transactions remains unchanged; this patch does not implement nonce replacement.

## Undersize rejection for the remaining auction (2026-09-09 UTC)

Economic undersize no longer receives a five-second/default retry cooldown.
Typed failures cover a bid which cannot exceed the fixed XMR subtraction and
the enabled ETH fixed-cost/minimum-profit checks. The runner evaluates these
against its creation-bound snapshot and healthy quote before wallet/prover work,
then applies the existing permanent-candidate rejection path. A later price
improvement does not readmit that candidate. Outbid, oversize, oracle, liquidity,
and RPC failures remain retryable; durable reservations and commitments retain
their cleanup/recovery workers. Error text alone cannot mark an intent undersized,
and an unbound later preflight observation cannot poison its rejection cache.

- `cargo test --locked --offline -p chainjump-solver --all-targets --
  --test-threads=1`: all 270 core unit and three integration tests passed with
  only loopback networking enabled; none failed or were ignored.
- Five new tests cover atomic rounding/subtraction boundaries, exact economic
  thresholds, optional profitability checks, non-undersize errors, contextual
  typed classification, and real worker/discovery/priority release. The latter
  verifies all three undersize reasons stop after one bound swap read without
  wallet/prover work, remain excluded past the cooldown, and stay excluded after
  a newly viable market quote. Existing recovery and reorg/cache tests also pass.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 2 --
  -D warnings`: passed for the core and SP1 adapter. Only the existing upstream
  `proc-macro-error2` future-compatibility notice remains.
- Rust/Solidity formatting, `forge lint`, all seven solver-owned Foundry tests,
  and `git diff --check`: passed.

Suppression uses the existing bounded, creation-hash-bound, process-local cache:
restart, eviction, or a replacement creation block can cause revalidation. No
persistent rejection records, new RPC calls, contract/guest/key changes, or
financial-limit changes were introduced. No live solver, network proof, payment,
or deployment test was run. SP1 runtime tests were not rerun for this host-only
policy change; the workspace-wide check above covers every adapter target.

## Same-block funded-value admission (2026-09-09 UTC)

Each fair discovery pass now sorts by creation block, descending funded ETH
principal within the block, and swap ID for equal-value ties, before applying
the available-slot limit. The cursor uses the same ordering so already-due
large failures cannot restart the pass ahead of untried smaller candidates.
A replacement creation hash restarts that block's priority order. The principal
comes from strict decoding of the existing `IntentCreated` event and is checked
against the worker's live snapshot before pricing; ranking adds no RPC calls.

Fresh workers register ordered admission tickets before they are spawned.
Pricing/preflight remain concurrent, but a faster lower-priority preflight
cannot acquire the reservation/signing boundary first. Dropping a failed or
cancelled ticket removes only that candidate, including from the middle of the
queue. Successful admission drops both its operation guard and ticket after
the durable broadcast acknowledgement, before awaiting a canonical receipt.
Durable recovery does not use the queue. Its size remains bounded by the
existing worker limit, and it adds no confirmation block or persistent state.

- `cargo test --release --locked --offline --workspace --all-targets -j 2 --
  --test-threads=1`: all 315 tests passed (265 core unit, three core integration,
  41 SP1 adapter, and six adapter binary/integration tests), with no ignored
  tests. The entire run used a network namespace with only loopback enabled.
- All 265 core unit and three core integration tests passed with only loopback
  networking enabled. The focused `cargo test --locked --offline -p
  chainjump-solver --lib admission -- --test-threads=1` run separately passed
  all 25 matching tests under the same isolation.
- The same 25 admission tests also passed five runs with eight test threads
  (125 executions), exercising the queue with concurrent test scheduling.
- Thirteen new regressions cover descending value and ties before limiting,
  unchanged cross-block precedence, fair large retries, reorg cursor reset,
  priority despite reversed preflight arrival, head/middle cancellation,
  release before worker completion, real discovery without per-intent value
  RPC reads, rejected-worker queue release, live-principal mismatch, and strict
  full-uint256 ABI decoding (including malformed/zero/truncated inputs).
- `cargo clippy --release --locked --offline --workspace --all-targets -j 2 --
  -D warnings`: passed. Only the existing upstream `proc-macro-error2`
  future-compatibility notice remains. The fixed nine-field event constructor's
  argument-count allowance is scoped to the macro-generated ABI module.
- Rust/Solidity formatting, `forge lint`, all seven solver-owned Foundry tests,
  and `git diff --check`: passed.

Only the solver host changed. No contract, guest ELF, saved program-key artifact,
dependency, financial limit, or durable-state format changed. This is not global
profit ranking, reserved capacity, or displacement of an existing commitment.
No live solver run, network proof request, payment, or deployment test was
performed; existing live evidence retains its original source attestations.

## Rejected-intent admission starvation (2026-09-09 UTC)

Discovery previously applied its available-slot limit without excluding running
transient IDs, so duplicate candidates could hide later intents despite idle
slots. Failed pricing/preflight attempts also retained their workers until
auction close. Discovery now filters running IDs before the limit and rotates
eligible candidates. Rejected candidates with no durable state release their
workers normally; they do not trigger the process-fatal worker error path.

Immutable malformed terms and fixed settlement-window policy failures are
checked before pricing and suppressed until auction expiry. Mutable pricing,
liquidity, best-bid, and RPC failures remain retryable after the configured
poll interval, without holding slots. The transient cache is limited to 4,096
entries, bound to creation hashes, and discarded on restart. Cache eviction
permits revalidation. A changed creation-tip snapshot cannot poison an earlier
observation's permanent rejection. Durable reservations and signed work retain
their existing cleanup/recovery rules.

- `cargo test --release --locked --offline --workspace --all-targets -j 1 --
  --test-threads=1`: all 302 tests passed (252 core unit, three core integration,
  41 SP1 adapter, and six adapter binary/integration tests), with no ignored
  tests. The entire run used a network namespace with only loopback enabled.
- All 252 core unit tests passed in a network namespace with only loopback
  enabled, including 15 new admission/policy regressions. The targeted
  `cargo test --locked --offline -p chainjump-solver --lib admission --
  --test-threads=1` run separately passed all 13 matching tests in the same
  network isolation.
- Loopback Ethereum fixtures exercise the actual discovery and candidate-worker
  paths: two running IDs leave two slots for later candidates; four malformed
  workers release every slot and discovery reaches the next intent; RPC
  failures defer for retry; and a replacement creation tip is not permanently
  rejected. Other regressions cover due-retry rotation, immutable versus
  mutable policy checks, cache expiry/hash invalidation/eviction/restart, and
  preservation of workers that own durable state.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 1 --
  -D warnings`: passed. Only the existing upstream `proc-macro-error2`
  future-compatibility notice remains.
- Rust/Solidity formatting, `forge lint`, all seven solver-owned Foundry tests,
  and `git diff --check`: passed.

This is a solver-host-only change. No dependency, durable state format, contract,
guest ELF, or program-key artifact changed, and the successful bidding path adds
no RPC calls. No live solver run, paid proof, transaction, or deployment test was
performed. Existing live evidence retains its original source attestations; it
does not demonstrate a live run of this fix.

## Pregenerated public SP1 program key (2026-09-08 UTC)

The production binaries embed a 1,138-byte public program-key artifact with
SHA-256 `2f88960aff3b39f5e6a195a6b83457d2abaf2a59205afa04e314b175979ff77a`.
The artifact binds the complete verifying key to the reviewed ELF, SP1 SDK
6.3.1/circuit v6.1.0, and both existing program identifiers. Startup validates
it before runner readiness; the configured ELF still has its independent
SHA-256 check. The SDK network proving-key wrapper is reconstructed directly
from the loaded key and approved ELF. Runtime key derivation and its lazy
cache have been removed. Program registration and live quote/funding checks
remain unchanged.

- The offline `program-key --check` generator reproduced every artifact byte
  in a network namespace with no network access (`unshare --net`). No signer
  or wallet configuration was supplied.
- A fresh rebuilt `chainjump-prover` process, also with networking disabled,
  loaded and validated the embedded key in 429 microseconds. Its isolated
  fixture deliberately omitted the guest and all credentials; it then rejected
  the missing guest before initializing SP1/Ethereum/Monero clients or swap
  state. This is a local startup measurement, not a new end-to-end bid timing.
- `cargo test --release --locked --offline --workspace --all-targets -j 1 --
  --test-threads=1`: all 287 tests passed (237 core unit, three core integration,
  41 SP1 adapter, and six adapter binary/integration tests). Regressions cover
  complete artifact integrity, mismatched release metadata and actual key,
  byte-for-byte reproduction from the ELF, loaded-key proof verification, and
  key loading before lazy network initialization, including the real CLI.
- All four `program_key::tests` also passed with networking disabled. The
  retained Groth16 proof verified against the loaded key and exact 352-byte
  journal; changing its public values failed verification as expected.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 1 --
  -D warnings`: passed. Only the existing upstream `proc-macro-error2`
  future-compatibility notice remains.
- Rust/Solidity formatting, `forge lint`, all seven solver-owned Foundry tests,
  current proof-bundle checksums, and `git diff --check`: passed.

Neither `chainjump` nor `randomx-sp1` changed. Guest bytes, identifiers, proof
format, contract, and durable solver state are unchanged; the lockfile adds
only a direct edge to the already-pinned `serde` package, with no package
version changes. No paid proof, payment, live solver run, or deployment test
was requested by this update. Completed live-run evidence retains its original
source/binary attestations and is not evidence of a live run of these binaries.

## Fresh-bid auction deadline guard (2026-09-07 UTC)

The live deployment test exposed a fresh bid signed after wall-clock auction
close while its exact canonical head still had an earlier timestamp. Repeated
RPC 429s and log-query timeouts delayed the workflow. An unchanged `getSwap`
result did not prove that its auction was still open; the bid later reverted.

Fresh bidding now requires more than one Ethereum block (12 seconds) before
auction close according to both the selected chain clock and the host clock.
The guard runs during preflight, before private simulation, after simulation
and nonce reads, and after the final live snapshot before persistence. It does
not change durable-bid rebroadcast, nonce recovery, settlement signing, proof
identity, endpoint privacy policy, spending caps, or the state format. The
inclusion margin is not a guarantee that a relay will include the transaction.

- `cargo test --release --locked --workspace --all-targets`: all 272 tests
  passed (230 core unit, three core integration, 33 SP1 adapter, and six
  adapter binary/integration tests). New regressions cover both clock bounds,
  exact inclusion-margin boundaries, timestamp overflow, rejection before any
  RPC for a closed auction, a valid fresh signature, and refusal after an
  eight-second successful simulation consumes the remaining margin.
- `cargo clippy --release --locked --workspace --all-targets -- -D warnings`:
  passed; only the existing `proc-macro-error2` future-compatibility notice
  remains.
- `cargo fmt --all --check` and `git diff --check`: passed.

These are local code-validation results. The full live test has not passed.
Its original deployment, conditioning, first reverted bid, and custody history
must be retained. The stopped live journal has not adopted this release; normal
production binaries must be rebuilt and explicitly reattested before a guarded
continuation with adequate approved RPC access.

## Separate private submission and confidential simulation routing (2026-09-06 UTC)

Deployment preparation found that independently usable exact-block readers and
private transaction gateways are not necessarily the same services. The solver
now requires an explicit, independently hosted private submission list. Initial
and repeated raw transactions use only that list, never public-read fallback.
Pre-signing simulations also disclose bid/proof calldata, so they use only the
explicit read/private intersection and retain exact-block attestation and
fail-closed retry rules. The privacy guarantee remains an operator-reviewed
external-service assumption. No protocol, guest, proof identity, dependency,
journal, or durable-state format changed.

- `cargo test --release --locked --offline -p chainjump-solver -j 1 --quiet`:
  225 unit tests and three integration tests passed. New regressions cover
  missing/invalid private endpoint configuration, exact-byte private broadcast
  routing, and confidential signing simulation with no public fallback even
  when all eligible private endpoints fail.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 1
  -- -D warnings`: passed, including the SP1 adapter; the existing upstream
  `proc-macro-error2` 2.0.1 future-compatibility notice remains.
- Rust/Foundry formatting, `forge lint`, and `git diff --check`: passed.
- All seven solver-owned Foundry tests passed against the pinned protocol.
- Final release binary rebuilding and full cross-repository/live validation
  remain the deployment harness's separately attested preparation gates.

## Verified v0.5 proof and protocol-pin guard (2026-09-06 UTC)

The solver now pins protocol commit
`f6625ded8455d65d8df9c01ab6d5cb9934bb4e3f`, which retains the fresh combined
v0.5 network proof and its local SP1, two-provider Ethereum gateway, and
production-settlement fork verification. The ELF, both program keys, journal,
contract runtime, dependencies, and solver payment behavior are unchanged.
The standalone proof gate is closed; the solver-driven deployment test and
independent reviews remain separate requirements.

A fresh build exposed a stale duplicate protocol revision in `build.rs` from
before the host dependency patch. The build script now exports its checked
revision to the library, so there is only one authoritative pin. It also
watches resolved Git references, ensuring that a source-identical commit
invalidates Cargo's cached revision check. Missing loose or packed references
are handled without registering nonexistent paths that force perpetual reruns.

- `cargo test --locked --offline -p chainjump-solver -j 1 --quiet` passes all
  222 core unit tests and three integration tests. The new guard regression
  uses an isolated local clone to check loose, packed, and detached HEADs,
  the exported revision, rejection of a source-identical unreviewed commit,
  rejection of dirty protocol inputs, and existence of every watched path.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 1
  -- -D warnings` passes, retaining only Cargo's existing upstream
  `proc-macro-error2` future-compatibility notice.
- All seven solver-owned Foundry tests, Rust/Solidity formatting, and Solidity
  lint pass. Solidity retains the existing ignored-return-value warning for
  the contract's intentionally best-effort previous-bid refund.
- Current and archived proof-bundle checksums and protocol artifact checksums
  pass. No guest was rebuilt, and these consumer changes requested no
  additional proof or Ethereum/Monero transaction.

The historical records below describe earlier pins and gate status.

## Host dependency patch (2026-09-06 UTC)

The solver host lockfile updates only `h2` 0.4.15 to 0.4.16 and the yanked
`chacha20` 0.10.1 to 0.10.2. Other package versions and dependency edges are
unchanged. SP1 remains at 6.3.1; the sibling guest lockfiles, guest ELF, both
program-key identifiers, proof formats, and contract behavior are unchanged.
The protocol reference advances to
`967bb9e4c1c070421faad56a7e7d13987609d5ef`, whose only changes are the separate
network requester's host lockfile and documentation.

- `cargo audit --deny yanked --json` passes with zero vulnerability-class
  findings and no yanked packages. Nine upstream maintenance warnings and
  three `lru` unsoundness warnings remain for separate review.
- `cargo test --release --locked --offline --workspace --all-targets -j 2
  -- --test-threads=1` passes all 260 tests: 222 core unit tests, two core
  integration tests, 31 SP1 adapter tests, four CLI tests, and the binary
  logging integration test. Both retained guest verification-key identities
  are checked locally. The rebuilt solver and prover `--help` commands pass.
- After refreshing the protocol reference, `cargo test --locked --offline
  -p chainjump-solver -j 1 --quiet` passes all 222 core unit tests and both
  integration tests.
- `cargo clippy --release --locked --offline --workspace --all-targets -j 1
  -- -D warnings` passes. Cargo retains the existing upstream
  `proc-macro-error2` future-compatibility notice.
- Rust formatting, all seven solver-owned Foundry tests, Solidity formatting,
  and Solidity lint pass.
- The retained protocol artifact checksums pass, including the ELF SHA-256
  `69bf56208584b9c9ae04468c51211c8adc3aae309060c256b0cae498324c67b6`.

No guest was rebuilt, no proof was generated or requested, and no live
transaction was submitted. These host-only dependency changes add no network
proof requirement. The already-pending fresh-proof gate for the current v0.5
guest remains unchanged. Records below describe earlier dependency versions.

## Recipient-bound output nullifier (2026-09-05 UTC)

The solver pins protocol commit `19a2be86291e0ac598f016a07c574afc2574737c`.
Its output-usage lookup now hashes the exact live recipient bytes and durable
raw output key using Solidity-compatible `abi.encode(bytes,bytes32)`. The
recipient and both usage flags come from the same canonical-block snapshot.
The guest ELF, both vkeys, witness/state formats, journal, settlement calldata,
and dependencies are unchanged.

- `cargo test --locked -p chainjump-solver -j 2`: all 222 core unit tests and
  both integration tests passed. The new fixed hash fixture matches Solidity;
  the RPC regression verifies consumed and unused results for two recipients
  sharing an output key, using independent expected nullifier values.
- `cargo clippy --release --workspace --all-targets --locked -j 2 -- -D warnings`
  passed, including the SP1 adapter. Cargo still reports the existing upstream
  future-compatibility notice for `proc-macro-error2` 2.0.1.
- `cargo fmt --all -- --check`, `forge fmt --check`, and `forge lint` passed.
- All seven solver-owned Foundry tests passed against the updated production
  contract. Its separate protocol suite passed 42 tests, including recipient
  isolation, same-recipient replay rejection, rollback, and both invariants;
  four optional mainnet fork tests were skipped without an RPC URL.

No deployment, proof generation, or Ethereum/Monero transaction was performed.
The new contract requires the matching solver lookup despite retaining the
same ABI selectors. Deployment remains deferred. The records below describe
earlier protocol revisions.

## RandomX v0.1.1 compatibility (2026-09-05 UTC)

The solver pins protocol commit `83c04fe1bd2d3ea08e3a4262de737b6728585beb`,
whose guest includes RandomX v0.1.1. The ELF hash, EVM program vkey, and native
network VK hash are updated together. The 352-byte journal, settlement ABI,
output-key nullifier, and 8-billion-cycle/10-billion-PGU limits are unchanged.

- `cargo test --locked -p chainjump-solver -j 2`: all 221 core unit tests and
  both integration tests passed.
- All 31 SP1 adapter library tests passed in the release profile, including
  derivation of both pinned verification-key identifiers from the new ELF.
- All four CLI tests passed in the release profile, completing all 258 Rust
  tests. The newly built test executables were run directly as they finished
  compiling alongside the production binaries.
- The production binaries and test targets built with
  `cargo build --release --locked -p chainjump-solver-sp1 --bins --tests -j 2`.
  Both production `--help` commands passed. Rust formatting and strict release
  workspace Clippy passed.
- All seven solver-owned Foundry tests passed with `forge test --force`.
  Formatting and Solidity lint passed.

The solver lockfile is unchanged. `cargo audit --json` still exits 1 for the
existing `h2` 0.4.15 advisory, `RUSTSEC-2026-0258`, and reports the same 13
informational/yanked warnings. This compatibility update does not resolve that
separate dependency finding.

No proof was generated or requested, and no Ethereum/Monero transaction was
submitted. A fresh combined-guest proof and a new immutable deployment remain
required. The validation sections below describe earlier guest identities.

## Output-key nullifier compatibility (2026-09-05 UTC)

The solver now persists the selected output key with its verified witness,
requires it in the 352-byte public journal and settlement calldata, and rejects
recovered calldata with a different key. The pre-proof canonical-block snapshot
checks both transaction and output usage. Recipient-address reuse is unchanged.

Validation against protocol revision
`f668f9cfb547499dc297dfc0295b182f85ae7b47` completed all 258 Rust tests:
221 core unit tests and two integration tests in the debug profile, 31 SP1
adapter library tests in the release profile, and four CLI tests in the debug
profile. The seven solver-owned Foundry tests also passed, including the exact
352-byte Rust/Solidity journal fixture and settlement against the production
contract.

The initial `cargo test --release --workspace --all-targets --locked -j 2 --
--test-threads=1` run exposed an existing rebalance fixture hang: the mock source
amount equaled the configured fee reserve, so maintenance correctly skipped the
split while the mock server waited for a request. The fixture now leaves room
for the split; only test data changed. The subsequent debug workspace run passed
the core and integration targets. Its slow SP1 key-setup test was stopped, and
the already-built release adapter test executable passed all 31 tests instead.
`cargo test --workspace --bins --locked -j 2 -- --test-threads=1` completed the
four CLI tests. SP1 setup derives verification-key identities; it does not
generate a proof.

The fresh dependency audit reports one pre-existing vulnerability-class finding:
`h2` 0.4.15, [RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258),
with an upstream fix in 0.4.16. It also reports 13 informational/yanked warnings.
`Cargo.lock` is unchanged by the output-key fix; `cargo audit` exits 1 and is not
reported as passing. The dependency finding remains a separate release concern.

No paid proof request or live deployment was performed. The v0.5 guest changes
the program identity, so the retained v0.4 proof does not close the fresh-proof
deployment gate.

## Archived validation through 2026-08-27

The remainder covers offline and read-only validation through 2026-08-27 UTC. It is
engineering evidence, not an independent audit and not a mainnet authorization. No
Monero/Ethereum write and no SP1 proof generation or request occurred.

## Current worktree validation

On 2026-08-27, low-priority Monero output maintenance was added. Focused regressions cover the
official `sweep_single` request, exact one-input/16-output raw-transaction binding, durable relay
authorization and restart state, source/payment disjointness, locked-output inventory counting,
continued fresh-bid admission, and recovery-record removal after one canonical successor. The
example configuration and operator/security documentation cover the default target of 100, +15
inventory progression, maximum +14 algorithmic overshoot, and the fact that output count is neither
solvency nor a relationship to `maximum_xmr`. Configuration boundary coverage accepts the maximum
target of 120 and rejects 0 and 121, retaining headroom below the approximate 140-input transaction
limit for the fixed 16-output split.

- `cargo test --locked -p chainjump-solver config::tests -- --test-threads=1`: all 21 focused
  configuration tests passed.
- `cargo test --locked -p chainjump-solver rebalance -- --test-threads=1`: all 10 focused tests
  passed.
- `cargo test --locked -p chainjump-solver -- --test-threads=1`: 220 core library tests and both
  core integration tests passed.
- The preceding `cargo test --locked --workspace --all-targets -- --test-threads=1` run passed all
  257 then-present tests, including all 36 unchanged SP1 adapter/CLI tests. The final pooled-wallet
  restoration regression was subsequently included in the 222-test final core-package run above.
- `cargo check --locked --all-targets`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check`: passed. Cargo emitted only the existing
  future-incompatibility notice for transitive `proc-macro-error2 v2.0.1`.

On 2026-08-27, the solver's SP1 program identity handling was corrected to keep the two SDK-defined
representations of the same verifying key separate. Ethereum deployment checks retain the
BN254-compressed EVM vkey, while Succinct program registration, signed proof requests, durable
request validation, and requester-history recovery now use the native Network VK hash. A regression
derives both values from the exact reviewed ELF, checks each pinned value independently, and confirms
that the two encodings differ. Request-history coverage also rejects the EVM vkey in the Network
`vk_hash` field. This validation made no paid request and used no network credential.

- The focused exact-ELF identity regression and focused requester-history regression passed.
- `cargo test --locked --workspace --all-targets -- --test-threads=1`: all 247 tests passed.
- `cargo check --locked --workspace --all-targets`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo fmt --all -- --check`, and `git diff --check`: passed.
- `cargo build --release --locked -p chainjump-solver-sp1 --bins` produced both optimized,
  stripped production binaries; both release `--help` smoke tests passed.
- `forge fmt --check`, `forge lint`, and `forge test --force`: all 7 solver-owned integration tests
  passed against the actual pinned sibling contract.

On 2026-08-15, the solver simplification and the subsequent restart, concurrency, settlement, and
proof-artifact changes were executed under Rust/Cargo 1.97.1 and Foundry 1.7.1. The existing build
cache was preserved. The current results are:

- `cargo test --locked -p chainjump-solver`: 174 core library tests and one public-values
  integration test passed. This package has no `sp1-sdk`, SP1 prover, or SP1 JIT dependency.
- `cargo test --locked -p chainjump-solver-sp1 --all-targets`: 27 proof-adapter tests, three CLI
  tests, and one process-level logging integration test passed. Together the split packages contain
  206 tests.
- `cargo test --locked --workspace --all-targets -- --test-threads=1`: all 206 tests passed again
  serially across the exact production composition.
- `cargo check --locked --workspace --all-targets` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings` passed.
- `cargo build --release --locked -p chainjump-solver-sp1 --bins` produced both stripped
  production executables. The first split release build completed in 8 minutes 45 seconds; ordinary
  core tests completed without entering that SP1 thin-LTO link.
- `cargo fmt --all -- --check`, `git diff --check`, the real example `check-config`, and `--help`
  smoke tests for both executables passed. Binary names are unchanged; artifact-producing command
  help intentionally omits the removed arbitrary output arguments.
- `forge fmt --check`, `forge lint`, and `forge test --force` passed; all 7 solver-owned tests ran
  against the actual sibling production contract. Solc repeated the known warning in that assumed-
  correct sibling contract about an intentionally unchecked low-level refund call.

On 2026-08-16, the ETH-denominated profitability model became an optional, default-off secondary
check while the positive manual XMR subtraction remained the primary all-in bid adjustment. The
configuration and preflight regressions cover omitted/default-false, explicit false, valid true,
disabled cost-floor bypass, and enabled cost-floor/rejection behavior. The 155-test core package,
the serial 184-test workspace matrix including the public-values integration test, workspace
clippy with warnings denied, formatting, the checked example, and the real `check-config`
executable all passed.

On 2026-08-16, synchronous structured logging was added to both production binaries and every
funds-relevant core/prover boundary. Configuration tests cover debug/JSON defaults, optional compact
and trace selections, mandatory output, and separation from state/key/password/ELF files. Writer
tests cover owner-only creation, append behavior, rejection of public and symlinked files, resolved
config-path and hard-link aliases, and URL redaction in rendered error chains. A real
solver subprocess test verifies parseable JSON metadata and `0600` direct-file output for both
startup and failure events. The serial 199-test workspace matrix, locked workspace check, clippy
with warnings denied, formatting, `git diff --check`, example `check-config`, and both binary builds
passed without an Ethereum/Monero write or SP1 request.

On 2026-08-16, RPC failure diagnostics were restored after the initial logging pass had replaced
server text with byte counts. Ethereum and Monero now preserve JSON-RPC error messages and optional
error data except for complete HTTP(S) locators, while non-success HTTP and malformed JSON responses
retain their complete accepted body under the existing 32 MiB response limit; invalid UTF-8 is
encoded as complete hexadecimal bytes. Four loopback-server regressions exercise Ethereum and
Monero JSON-RPC errors and HTTP bodies longer than 16 KiB, and a separate renderer regression covers
exact non-UTF-8 preservation. The serial 199-test workspace matrix and workspace clippy with
warnings denied passed.

On 2026-08-16, state persistence was made commit-point aware. The parent directory is now opened
before rename, directory sync is retried three times, pre-replacement failures restore the old
snapshot, and exhausted post-replacement failures retain the new snapshot while poisoning every
later state session. Startup syncs the directory before accepting state. Deterministic injected-I/O
regressions cover pre-replacement rollback and reuse, transient post-replacement recovery, and
exhausted post-replacement retention/poison/reopen behavior. The serial 199-test workspace matrix
and workspace clippy with warnings denied passed.

On 2026-08-16, RPC diagnostic URL redaction was changed from repeated in-place suffix moves to one
forward input scan and append-only rendering while retaining every accepted response byte. A dense
100,000-URL regression specifically covers the one-scheme-present case that would expose two-search
or replacement-based quadratic behavior. Manual witness and proof commands now derive only the
runner's deterministic per-swap paths and expose no arbitrary destination arguments. Configuration
loading reserves the whole managed directory against the loaded config, state, keys, wallet
password, reviewed ELF, and log; writers reject a symlinked directory and preflight each final and
partial destination against normalized and hard-link ownership by another durable swap. The serial
206-test workspace matrix, locked workspace check/clippy with warnings denied, formatting, example
configuration, and both help surfaces passed.

On 2026-08-17, complete HTTP(S) locator redaction became controlled by
`logging.redact_urls`, with both an omitted setting and the example defaulting to `false`. The
default now preserves full server-supplied diagnostic URLs; opting in retains the linear-time
renderer. Both production binaries record the active policy in their startup event. Unit tests cover
raw and redacted rendering plus the dense 100,000-URL case, and a separate process-level regression
covers the actual default-to-enabled initialization path. The serial 207-test workspace matrix,
locked workspace check, clippy with warnings denied, formatting, `git diff --check`, the example
`check-config` execution, and both binary builds passed.

On 2026-08-17, Ethereum reads gained an explicit committed-recovery policy. Fresh work still
requires every configured provider to attest and answer, while a freshness-selected recovery view
can continue with any nonempty subset of successfully attested providers. Every successful answer
still enters the existing agreement, canonicality, and bounded-skew checks; zero successful answers
or conflicting successful answers fail closed. Common-anchor selection likewise tolerates endpoint
errors only when a responding provider from the fresher cohort proves the agreed anchor. Six
regressions cover strict-view failure, common-anchor endpoint failure, agreeing recovery subsets,
conflicting and empty recovery subsets, and receipt recovery after one provider fails. The serial
213-test workspace matrix, locked workspace check, clippy with warnings denied, formatting,
`git diff --check`, the example `check-config` execution, and both binary builds passed.

On 2026-08-17, automatic state-directory creation became namespace-durable. Startup now opens the
containing directory before each individual `mkdir`, synchronizes that containing directory with
the existing three-attempt policy, and only then descends to create the next missing component. It
still synchronizes the final state directory before loading or initializing state. Three regressions
verify the exact containing-directory identities synchronized for a three-component path, refusal
to create the next component after exhausted synchronization failures, and real state
initialization/save through a missing nested path. The serial 216-test workspace matrix, locked
workspace check, clippy with warnings denied, formatting, `git diff --check`, the example
`check-config` execution, and both binary builds passed.

On 2026-08-17, committed Ethereum block-height and transaction-receipt waits began rebuilding their
freshest provider view before every polling iteration. Strict pre-exposure waits retain the fixed
all-provider policy. Canonical-anchor completion performs one final reselection before checking the
exact block. Two regressions start from a recovery view pinned to a responsive stalled endpoint and
verify that canonical confirmation and receipt confirmation move to the advancing provider while
still proving the common lagging anchor and exact receipt block. State-directory traversal also now
synchronizes the containing directory of its first existing component before trusting it, closing a
restart after `mkdir` but before the original parent sync. The inode-recording regression verifies
that restart sync, and fault injection verifies startup does not descend when it fails. The serial
218-test workspace matrix, locked workspace check, clippy with warnings denied, formatting,
`git diff --check`, the example `check-config` execution, and both binary builds passed.

On 2026-08-17, the Ethereum provider quorum/cohort implementation was replaced by one-provider
exact-block operations under the documented honest-but-lagging provider assumption. Every operation
concurrently probes configured endpoints, enforces configurable request and host-time head bounds,
attests chain/runtime plus EIP-1898 support, and orders eligible endpoints by freshness. Applicable
state reads use `{blockHash, requireCanonical: true}`. A transport or endpoint failure discards
partial results and restarts the complete read-only operation on the next endpoint. New exposure retains
only a responsive-provider skew/same-height-hash circuit breaker; durable recovery never waits for
agreement. Polling reselects each iteration, null receipts are non-authoritative, positive receipts
bind the exact transaction and canonical block at depth, log scans recheck their end anchor, and raw
transaction broadcast still fans out to every endpoint. The final pre-bid, award/XMR-relay,
deadline, settlement-simulation/nonce, and post-receipt `usedTxid` boundaries use coherent exact-
block snapshots. Regressions cover exact EIP-1898 parameters, stale/future heads, partial-operation
failover, semantic-mismatch stale-fallback rejection, atomic confirmation depth/anchor checks,
admission skew/hash conflict, stalled-provider selection, only-reachable-provider recovery, null and
positive receipts, canonical reorganization checks, and broadcast fanout. The locked core package
passed 189 library plus two integration tests; the SP1 package passed 27 library and four
binary/integration tests; the serial workspace matrix passed all 222 tests. Locked workspace check,
clippy with warnings denied, formatting, `git diff --check`, `forge fmt --check`, `forge lint`, and
all seven Foundry tests passed without an Ethereum/Monero write or SP1 request.

On 2026-08-17, JSON-RPC `eth_call` errors were split from generic provider failures. The complete
code/message/data payload now remains structured through the call boundary. Reviewed contract
errors, standard Solidity reverts/panics, and provider-reported execution reverts are completed
semantic observations and cannot fall back to an older provider head. Recognized rate/capacity,
transport, HTTP, and malformed-response failures were initially left on ordinary provider failover;
the subsequent change below pins that path as well. Any other ambiguous JSON-RPC call error may
restart the whole operation only through another endpoint at the original EIP-1898 block hash.
Regressions reproduce a fresher `SwapNotFound`, a rejected bid
simulation, and same-block disambiguation through a provider whose earlier tip was lower. The locked
core package passed 192 library plus two integration tests; the SP1 package passed 27 library and
four binary/integration tests; the serial workspace matrix passed all 225 tests. Locked all-target
workspace check and clippy with warnings denied, formatting, `git diff --check`, the example
`check-config`, `forge fmt --check`, `forge lint`, and all seven Foundry tests passed.

Later on 2026-08-17, all read-operation failover—not only ambiguous `eth_call` failover—was pinned
to the first/freshest provider's selected block. Before a fallback may restart an operation, an
exact-height lookup must reproduce that block's number, hash, timestamp, and base fee; state reads
then retain its EIP-1898 hash. A fallback which is still behind, has a different canonical block, or
cannot answer fails closed instead of moving the read backward. Transport/capacity and ambiguous
JSON-RPC errors now share this single retry path, while semantic reverts still stop immediately.
Regressions cover successful whole-operation restart at the selected block and rejection of a stale
provider after a fresher live-state read fails. The locked core package passed 193 library plus two
integration tests; the SP1 package passed 27 library and four binary/integration tests; the serial
workspace matrix passed all 226 tests. Locked all-target workspace check and clippy with warnings
denied, formatting, `git diff --check`, the example `check-config`, `forge fmt --check`, `forge lint`,
and all seven Foundry tests passed.

Later on 2026-08-17, transient intent expiry was moved ahead of `getSwap` inside the same selected
exact-block operation. The discovery-derived auction end is compared to that operation's canonical
block timestamp first; equality or a later timestamp returns the existing no-award outcome without
an `eth_call`, while an earlier timestamp reads the live swap with EIP-1898 at that exact hash. This
prevents an already deleted `SwapNotFound` record from trapping an uncommitted worker and consuming
one `maximum_concurrent_swaps` slot indefinitely. The prior pure timestamp regression was replaced
by an RPC-level boundary regression: the exact cutoff has no `eth_call` expectation, while one second
before the cutoff requires and validates the pinned live-state call. The locked all-target workspace
matrix remained 193 core library tests, two core integration tests, 27 SP1 library tests, and four
SP1 binary/integration tests (226 total). Locked all-target workspace check and clippy with warnings
denied, formatting, `git diff --check`, and the example `check-config` execution passed.

Later on 2026-08-17, terminal artifact cleanup became a durable prerequisite for deleting a swap's
state record. Cleanup now syncs the artifact directory after unlinking known final and partial files;
when that directory becomes empty, it removes it and syncs the containing directory. An unlink or
directory-sync failure retains the terminal record, startup defers it to an active retrying worker,
and a retry after directory removal still establishes the durable parent entry before forgetting the
swap. Existing regressions were extended to inject a parent-sync failure, verify unlink/directory/
parent ordering, preserve unknown files, retain the failed record as active work, and complete on
retry. The locked all-target workspace matrix remained 193 core library tests, two core integration
tests, 27 SP1 library tests, and four SP1 binary/integration tests (226 total). Locked all-target
workspace check and clippy with warnings denied, formatting, `git diff --check`, the example
`check-config`, `forge fmt --check`, `forge lint`, and all seven Foundry tests passed.

On 2026-08-18, the minimum Ethereum confirmation depth was raised from one to two. Because the
inclusion block counts as confirmation one, the former floor allowed a receipt or post-auction,
deadline, or terminal anchor in the replaceable current tip to authorize irreversible state
transitions. The new floor requires one canonical successor, matching the documented operating
assumption; the shipped example now selects that two-confirmation minimum. The configuration
boundary regression rejects zero and one and accepts exactly two, while the existing anchor
regression verifies that depth two returns only after the successor and exact anchor-hash check. The
locked all-target workspace matrix remained 193 core library tests, two core integration tests, 27
SP1 library tests, and four SP1 binary/integration tests (226 total). Locked all-target workspace
check and clippy with warnings denied, formatting, `git diff --check`, the example `check-config`,
`forge fmt --check`,
`forge lint`, and all seven Foundry tests passed.

Later on 2026-08-18, positive-receipt validation began distinguishing provider failures from
completed chain observations. A receipt-field decode failure or a timeout, transport, malformed, or
wrong-number result from the follow-up `eth_getBlockByNumber` now increments the provider-failure
count and immediately tries the next healthy receipt provider in the same poll. A parsed wrong
transaction hash, insufficient confirmation depth, or canonical block-hash mismatch still stops
that failover so an older view cannot hide an integrity failure. Regressions verify successful
canonicalization through a secondary after the preferred provider returns a malformed historical
block and verify that a canonical-hash mismatch is classified as integrity rather than endpoint
failure. The locked all-target workspace matrix passed 195 core library tests, two core integration
tests, 27 SP1 library tests, and four SP1 binary/integration tests (228 total). Locked all-target
workspace check and clippy with warnings denied, formatting, `git diff --check`, the example
`check-config`, `forge fmt --check`, `forge lint`, and all seven Foundry tests passed.

On 2026-08-20, every newly signed Succinct request began carrying the explicit nonempty
`[proof].prover_whitelist`; the example pins the six addresses with accepted proofs in the preceding
seven-day mainnet review. Durable request shape
validation accepts those exact signed lists while retaining recovery compatibility for legacy open
attempts. Network proof decoding now accepts a bounded trailing bincode suffix and numerically
normalizes alternate decimal public-input spellings accepted by the pinned SP1 SDK. The 8 MiB
transfer/decoder bound, version/mode/encoding checks, exact public-values binding, reviewed vkey,
and local cryptographic verification remain unchanged. Regressions cover whitelist configuration
and wire shape, legacy recovery, leading-zero/SDK-equivalent normalization, rejected overlong and
nonnumeric inputs, and accepted bounded trailing data. The all-target workspace matrix passed 196
core library tests, two core integration tests, 29 SP1 library tests, and four SP1 binary/integration
tests (231 total). The matrix and workspace clippy used the lockfile; clippy enabled all features
and denied warnings. Formatting, `git diff --check`, and the real example `check-config` passed.

The earlier monolithic test execution found five failures. One exposed an inaccurate error message
for a chain that had not yet reached the intent's canonical successor; the diagnostic now distinguishes that
wait from provider disagreement. The other four were stale or invalid test fixtures: the Monero
timing expectation predated the three-block propagation reserve, a concurrency fixture violated the
single-unresolved-preparation invariant and failed to restore a deliberately invalid mutation, the
malformed-artifact fixture omitted its matching retry count, and the oversized-state fixture used an
invalid `Observed` record that was rejected before serialization. The fixtures were corrected
without weakening any production invariant, and the complete matrix above passed afterward.

The subsequent package separation moved all SDK, gRPC, proof-artifact decoding, and local SP1
verification into `crates/sp1`. The core retains workflow and scheduling through a four-method
`ProofService` interface plus a lightweight protobuf shape check for crash-recovery state. The
production adapter owns one lazy process-scoped SP1 client set and implements those same boundaries,
so request ordering, retry policy, durable state, proof verification, and worker concurrency did not
change. Validation found and fixed one test-only path that had assumed the old package working
directory and restored the exact prior CLI description after the release help smoke test exposed
Cargo package metadata leaking into Clap output.

The subsequent monetary-configuration refactor was validated with the same matrix. Every ETH, XMR,
and PROVE setting is now a quoted canonical nominal-token decimal; old wei-named settings and
unquoted TOML numbers are rejected. Tests cover 18-decimal ETH/PROVE and 12-decimal XMR conversion,
one-base-unit boundaries, overflow, noncanonical syntax, per-PGU integral-base-unit alignment, and
round-trip preservation of every previous example value. The real `check-config` CLI accepts the
revised example.

On 2026-08-22, canonical external settlement was made terminal even when its proof-bearing Monero
txid differs from the solver's prepared payment. Regressions bind and persist the two identities,
retain a may-have-relayed local payment across restart without consuming fresh-exposure capacity,
exercise crash-safe thaw of an unrelayed payment, and verify exact stored-metadata relay recovery.
The locked serial all-target workspace matrix passed 199 core library tests, two core integration
tests, 29 SP1 library tests, and four SP1 binary/integration tests (234 total). Locked workspace check
and clippy with denied warnings, formatting, `git diff --check`, the real example `check-config`,
`forge fmt --check`, `forge lint`, and all seven Foundry tests passed.

On 2026-08-23, a stopped-service `recover-terminal-payment` command was added for an `expired`
swap whose exact Monero payment may have been relayed but remains unconfirmed and reserved. The
autonomous runner and its scheduling policy are unchanged: they never infer nonrelay from absence
or thaw these inputs. The default command validates the durable raw transaction, adopts only a
trusted-daemon confirmation, treats a trusted mempool or remote-relay sighting as a retention veto,
and retains the reservation even after unanimous current absence. Operator-authorized abandonment
requires the exact durable txid plus an explicit delayed-rebroadcast risk acknowledgement, every
configured relay responsive/at-or-after-marker/near-tip/absent, every key image unspent at the
trusted daemon, and a final trusted txid lookup; verified wallet thaw and `store` precede logical
state release.
Regressions cover exact txid authorization, trusted confirmation, trusted and relay mempool
observations using monerod's field-omitting JSON-RPC representation, unanimous-absence default
retention, relay-sighting retention, wallet-first abandonment, strict daemon observation/key-image
responses, and the CLI's two-part acknowledgement. The locked all-feature workspace matrix passed
207 core library tests, two core integration tests, 29 SP1 library tests, and five SP1
binary/integration tests (243 total). Locked all-target/all-feature workspace check and clippy with
denied warnings, both solver help surfaces, and the real example `check-config` passed.

Later on 2026-08-23, newly signed proof requests raised their fixed release ceilings to
8,000,000,000 execution cycles and 10,000,000,000 PGU. Recovery continues to replay and
history-match the exact durable 6,500,000,000-cycle/8,000,000,000-PGU pair signed by the preceding
release, but rejects crossed or unknown limit pairs. The example's maximum request cost and
dedicated requester cushion each increased from 10 to 12 PROVE, preserving the prior 2 PROVE of
base-fee headroom above its 1 PROVE-per-billion-PGU price cap. Regressions pin the new pair, cover
the previous-pair recovery path and exact history-limit matching, and retain worst-case
base-fee-plus-PGU cost arithmetic. The locked all-feature workspace matrix passed 207 core library
tests, two core integration tests, 31 SP1 library tests, and five SP1 binary/integration tests (245
total). Locked all-target/all-feature workspace check and clippy with denied warnings, formatting,
`git diff --check`, both solver help surfaces, and the real example `check-config` passed.

On 2026-08-24, autonomous payment confirmation began observing the exact txid through the trusted
Monero daemon before wallet proof verification. A well-formed `missed_tx` response now skips the
wallet call that would otherwise fail, allowing the two-block fallback to run. Once due, an absent
transaction's exact stored bytes are sent directly to the trusted daemon before the existing
all-remote fanout. One clear configured-remote acceptance remains the durable completion of that
fallback by operating policy; it is not used as evidence of transaction presence or inclusion and
requires no state-schema change. Focused regressions cover absent-observation proof gating and the
observed-transaction wallet-proof path; existing daemon fixtures cover exact missing observations
and exact raw-transaction submission. The locked all-feature/all-target workspace matrix passed 209
core library tests, two core integration tests, 31 SP1 library tests, and five SP1
binary/integration tests (247 total). Locked all-feature/all-target workspace check and clippy with
denied warnings, formatting, `git diff --check`, both solver help surfaces, and the real example
`check-config` passed.

The regression tests added across the recent fixes now provide executed offline coverage for:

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
  rejection of legacy state/config fields, commit-aware state replacement with parent-sync retry and
  fail-stop poisoning, and atomic artifact replacement/capacity behavior;
- `do_not_relay` one-destination wallet construction with one or several inputs, disjoint concurrent
  key-image reservations, current-spendability balance accounting, primary-recipient rejection,
  durable thaw-before-state-delete ordering, store-failure re-freezing, restart reconciliation of
  active and orphan freezes, and confirmed-payment progress/recovery without daemon or wallet I/O;
- awarded-payment priority over uncommitted cleanup, no-bid expiry before a deleted live-state read,
  restart recovery-hold classification, active terminal tombstone workers, strict new-work provider
  skew, freshest common-chain recovery beyond that skew, only-reachable attested-provider startup,
  visible-fork rejection, post-bid phase routing and full broadcast fanout, remote-relay height
  admission boundaries, the exact two-block Monero rebroadcast threshold, absence-aware wallet
  proof gating and direct trusted-daemon restoration,
  permissionless settlement before proof download/signing and after local signing, distinct local
  and external origins, consumed local nonce retention, alternate-txid terminal adoption, restart
  persistence, independent local-payment reservation cleanup, fresh-exposure liveness, and canonical
  event refetch/reorg rejection.

This establishes readiness for a no-real-funds preliminary deployment. It does not replace the
process-level fault-injection rehearsals that hard-kill the solver/wallet at each durable state,
artifact, freeze, thaw, signed-request, and RPC-invocation boundary. A wallet-backed rehearsal must
still reproduce the numerical 10 XMR/4 XMR/4 XMR single-output case, and transport fixtures must
exercise genuinely delayed or truncated HTTP/gRPC bodies. Those are runtime and external-component
gates, not claims established by the offline suite.

## Preceding validation baseline

The detailed results below predate the simplification and current fixes. They remain historical
context; the current-worktree results above supersede their solver test counts.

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
  Configuration additionally enforces at least two Ethereum confirmations, hardcoded conservative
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

- On 2026-09-02 the solver was repinned to Chainjump revision
  `5f7c903ab0bed6b81cf9c48d2a678a5fa8046224`. Its shared canonical witness
  encoder/decoder rejects a complete witness above 100,000,000 bytes before
  proof upload while retaining no smaller transaction-component cap.
- `cargo test --locked --workspace --all-targets -- --test-threads=1`: all 247
  solver and SP1-adapter tests passed against that clean sibling revision.
- `cargo check --locked --workspace --all-targets`, `cargo fmt --all -- --check`,
  `git diff --check`, and
  `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- The pinned protocol's `cargo test --workspace --locked`: 34 passed, 0 failed,
  1 documented fixture-printer ignored.
- `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- `forge fmt --check`, `forge lint`, and `forge test --force`: 38 passed, 0 failed; the two optional
  read-only Ethereum fork tests skipped because no RPC URL was supplied.
- Solver-owned `forge fmt --check`, `forge lint`, and `forge test --force`: all
  7 integration tests passed against the actual pinned sibling contract.
- Stateful invariants completed 512 runs and 65,536 calls per invariant with zero handler reverts.

## Dependency audit

On 2026-08-14, `cargo audit` refreshed RustSec, scanned 759 lockfile packages, and reported no
vulnerability-class advisory. It reported 12 allowed informational warnings: nine unmaintained
packages and three findings across two `lru` versions. RUSTSEC-2026-0002 affects `IterMut` in SP1
6.3.1's `lru 0.12.5`; source inspection found SP1's cache use limited to `get`, `put`, and `push`.
RUSTSEC-2026-0253 affects `pop` in both SP1's `lru 0.12.5` and Alloy's `lru 0.16.4`, but requires a
panicking key destructor plus unwind recovery. The observed SP1 keys are ordinary value structs or
`Artifact(String)`, and Alloy uses numeric/hash keys, so that precondition is absent. These upstream
soundness advisories are therefore not reachable through the inspected uses, but remain explicit
upgrade-review items. The solver's previously pinned `anyhow 1.0.100` was affected by
RUSTSEC-2026-0190 and was upgraded to patched `1.0.103`.

The remaining informational findings still require explicit release review as described in
`DEPLOYMENT_CHECKLIST.md`.

Rust 1.97.1 also reports a future-incompatibility warning in `proc-macro-error2 2.0.1`, reached only
through `dynasm -> sp1-jit -> sp1-sdk` in the explicit `chainjump-solver-sp1` adapter graph. The root
core graph does not contain it. The exact pinned toolchain
still builds it; any Rust/SP1 upgrade must resolve or independently accept this upstream warning
before release.

## Intentionally open evidence

- The protocol repository now retains one fulfilled proof for the current pinned ELF/vkey and
  distinct Succinct Network VK hash. It measured 6,467,335,910 cycles and 7,818,179,563 PGU, passed
  SP1 local verification, and passed current-proof gateway and production-settlement fork calls
  through two Ethereum-mainnet providers.
- No deployed Chainjump runtime exists to bind into a real solver configuration.
- Independent protocol and solver audits remain external gates.
