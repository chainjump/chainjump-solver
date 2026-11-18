# Chainjump solver

The host-side solver for Chainjump v0.5 prepares and reserves a Monero payment
before bidding, relays that exact transaction after the award is final, constructs
the SP1 6.10.0 witness, verifies the returned proof locally, and settles the
immutable Ethereum contract. One persistent `run` process handles concurrent swaps
and resumes their saved state after interruption.

The [current release status](https://github.com/chainjump/chainjump-website/blob/main/docs/RELEASE_STATUS.md)
is the shared record of the verified deployment, live results and remaining launch
work. It identifies the tested revisions; documentation commits do not change the
installed binaries or replace that evidence. Independent review is recommended
before risking large amounts of real funds, not required before real-fund deployment.

## Documentation

| Task | Reference |
| --- | --- |
| Understand the supported operating model | [Operating assumptions](docs/ASSUMPTIONS.md) |
| Install on a fresh host, including DNS and systemd | [Fresh deployment](docs/FRESH_DEPLOYMENT.md) |
| Configure the solver | [Annotated example](config/example.toml) and [configuration reference](https://docs.chainjump.org/solvers/setup/configuration/) |
| Prepare a release or production installation | [Deployment checklist](docs/DEPLOYMENT_CHECKLIST.md) |
| Operate and recover swaps | [Operations runbook](docs/OPERATIONS.md) |
| Investigate and acknowledge a bidding halt | [Bidding halts](docs/BIDDING_HALTS.md) |
| Review signing, custody and dependency findings | [Security model](SECURITY.md) |
| Run development and release checks | [Validation](docs/VALIDATION.md) |
| Trace protocol requirements and admission ordering | [Specification mapping](docs/SPEC_TRACEABILITY.md), [bid scheduling](docs/BID_PIPELINING.md) |

## Source and release pins

Use clean sibling checkouts of `chainjump` and `randomx-sp1` at the revisions in the
release harness's `revisions.toml`. The verified runtime release is tagged
`sp1-6.10.0-20261118-verified` in all five repositories. Check out those revisions
when reproducing the release; current documentation may be newer.

The solver compiles the protocol's own `Witness` and `PublicValues` types from
`../chainjump/crates/protocol`, and local PoW hashing uses
`../randomx-sp1/randomx-sp1`. The guest, EVM program key and Succinct Network key
are recorded in the protocol's `artifacts/MANIFEST.json`. They are different
encodings of the same guest identity, not interchangeable identifiers.

The full public program key is embedded in both production binaries. Startup
checks its checksum, SDK version, guest hash and both identifiers before creating
network clients. Follow [artifact reproduction](artifacts/README.md) for the
byte-for-byte offline check; normal startup derives no key and requests no proof.
An existing immutable contract cannot adopt a different guest through a solver
update. Finish outstanding swaps with their matching release before upgrading.

The root `chainjump-solver` package contains configuration, state, Ethereum,
Monero, pricing and scheduling. `chainjump-solver-sp1` under `crates/sp1` owns the
SP1 adapter and production binaries. Plain `cargo test --locked` tests only the
core; release validation must include the workspace.

## Prerequisites

Use the pinned Rust/SP1/Foundry toolchains and lockfiles. Supply Ethereum endpoints
with canonical block-hash reads and the required private, revert-including
submission behavior; see [provider requirements](docs/OPERATIONS.md#before-bidding).
Use a synchronized trusted Monero primary and separately hosted recovery relays.
Restricted daemons are supported when they provide the block, seed and transaction
data needed for local PoW hashing. Every endpoint must pass startup qualification.

The authenticated official Monero wallet RPC must be on loopback with account zero
open and synchronized. Remote Ethereum, Monero daemon and prover connections use
validated HTTPS. Configure and verify DNS as described in the fresh-host guide.

## Configuration

Copy [config/example.toml](config/example.toml) to the ignored
`config/solver.toml` and replace its placeholders. The annotated example is the
source of truth for defaults; the public configuration reference explains every
field. Keep deployment addresses, runtime hashes and program identities aligned
with the selected release. A website limit is not evidence of solver liquidity.

Store signer/requester keys and the wallet password in separate regular files
with mode `0600`, within an owner-only state directory. RPC credentials also belong
in private operational configuration. Never commit secrets, wallet metadata,
witnesses, signed transactions or proof-request credentials.

Choose exposure, independently mature Monero output inventory, concurrency,
pricing, gas and proving budgets together. `monero.transfer_priority` controls the
wallet fee tier (`1` lowest, `2` normal); it does not control worker scheduling.
The current rehearsal's small limits and disabled ETH profitability check are test
settings. Configure production economics before enabling a production solver.

The example uses JSON logs on stderr. The systemd setup retains them in the
`chainjump` journal namespace. The agreed deployment uses local logs/status and
automatic restarts; it sends no external notifications. Operators inspect the
signals directly. An active service can still have bidding halted.

## Safe workflow

From the pinned source checkouts, after configuration and funding:

```sh
cargo build --release --locked -p chainjump-solver-sp1 --bins
./target/release/chainjump-solver --config config/solver.toml check-config
./target/release/chainjump-solver --config config/solver.toml init-state
./target/release/chainjump-solver --config config/solver.toml run
```

Run `init-state` exactly once for a new state domain. Never put it in startup or
use it to replace lost recovery state. Service restarts run only `run`. Preserve
the same identities, contract and state while any obligation remains active.

Only one solver process owns the state. Stop the runner before any other solver
command, including status and recovery commands. Prefer journald for inspection
while running. Do not spend from the solver's Ethereum or requester identity, or
mutate its Monero wallet, from another process after handoff.

The runner persists signed transactions, exact payment metadata and proof requests
before external submission. Recovery reuses those records; it does not create
replacement payments or requests just because a response timed out. Persistent
Monero-failure and bond-loss halts require explicit acknowledgement after repair.
See the runbook for each state transition and recovery command.

## Tests

See [validation commands](docs/VALIDATION.md) for core, workspace, Solidity,
artifact and live-check boundaries. Paid proofs and deployment tests are separate
explicit actions; a documentation update does not rerun them.
