# Validation

Release maintainers use these procedures when validating a new build. To install
the verified release on another solver host, follow the [fresh deployment guide](FRESH_DEPLOYMENT.md).
The [current release status](https://github.com/chainjump/chainjump-website/blob/main/docs/RELEASE_STATUS.md)
records the frozen revisions, completed full-suite results and public evidence.

## Local checks

For a quick core-only change:

```sh
cargo test --locked -p chainjump-solver
```

For a release, use clean sibling repositories at the harness's exact source pins:

```sh
cargo fmt --all -- --check
cargo test --release --locked --workspace --all-targets -- --test-threads=1
cargo clippy --release --locked --workspace --all-targets -- -D warnings
cargo build --release --locked -p chainjump-solver-sp1 --bins
forge fmt --check
forge lint
forge test --force
cargo audit
```

The workspace includes the SP1 adapter and both production binaries. The guest/key
check is expensive but offline; do not silently filter it from a claimed full
release run. The wallet/remote-daemon integration test is opt-in and requires an
installed official wallet, authenticated loopback RPC and validated TLS. Record
explicitly when an online check is run or skipped.

Audit findings and their applicability are recorded in
[SECURITY.md](../SECURITY.md#dependency-advisories). A nonzero audit is not a claim
that an exploit has been demonstrated; neither may it be reported as a clean audit.

## Artifact and integration checks

Reproduce the embedded public program key using the procedure in
[artifacts/README.md](../artifacts/README.md), and reproduce the protocol guest as
specified by [protocol deployment](../../chainjump/docs/DEPLOYMENT.md).
The retained current-guest proof is under
`../chainjump/evidence/sp1-6.10.0-network-proof/`.

The [deployment harness](../../chainjump-deployment-test/README.md) owns full
preparation, fork settlement checks, paid isolated/concurrent swaps, expiration
controls, restart boundaries and Monero failover. Its
[fault matrix](../../chainjump-deployment-test/docs/FAULT_MATRIX.md) records the
coverage. The operator must explicitly authorize any paid run.

Tests and proof evidence remain bound to their original source revisions. A new
documentation commit does not invalidate a previous binary attestation, and it
does not attest a changed binary. Preserve the frozen runtime pins and release tag.
