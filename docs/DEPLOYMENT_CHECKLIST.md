# Deployment checklist

This is the reusable release and installation checklist. The
[current release status](https://github.com/chainjump/chainjump-website/blob/main/docs/RELEASE_STATUS.md)
records which checks passed for the deployed release and what remains before public
launch. Do not infer current blockers from historical validation reports.

Independent review is not required before real-fund deployment. Protocol,
cryptographic, solver, economic and operational review is strongly recommended
before large amounts of real funds are risked.

## 1. Freeze and validate the release

- Use clean source checkouts, lockfiles and pinned toolchains. Record the protocol,
  solver, RandomX and harness revisions and hashes of the installed binaries.
- Follow [validation](VALIDATION.md), reproduce the guest and embedded public key,
  and retain the exact ELF, both program identities and evidence. Classify dependency
  findings by their actual applicability as described in [security](../SECURITY.md).
- Verify a fulfilled proof for the exact current guest locally and through the
  Ethereum gateway; exercise production settlement on a fork. An older guest's
  proof does not satisfy this check.
- Run the normal integrated suite on the intended release: isolated and concurrent
  settlements, both expiry controls, crash boundaries and Monero failover after
  payment. Record timings and costs at the tested concurrency. Use the harness's
  [fault matrix](../../chainjump-deployment-test/docs/FAULT_MATRIX.md) rather than a
  second handwritten list of its test cases.

## 2. Bind the immutable deployment

- Follow [protocol deployment](../../chainjump/docs/DEPLOYMENT.md) to choose the bond,
  auction and settlement bounds, simulate, deploy once and verify the runtime and
  every getter. Preserve deployment transaction/block provenance. Changing those
  immutables or the guest requires a new contract.
- Bind the solver to that exact contract/runtime and guest. Keep the website fixture,
  API binding and index start aligned; use a separate index for a new deployment.
- Qualify Ethereum read and submission behavior using the
  [RPC requirements](OPERATIONS.md#before-bidding), including canonical hash selectors,
  confidential simulation/submission and actual revert inclusion. Record provider
  assumptions and operator decisions separately from measured capabilities. The
  current deployment's accepted privacy arrangement is in the shared release status;
  its two Chainstack endpoints do not establish independent infrastructure.
- Qualify the Monero primary and each recovery relay for synchronization, complete
  witness data and TLS. Missing PoW hashes are computed locally; unrestricted RPC
  is not required. Include uncached hashing in timing checks.

## 3. Prepare the operator installation

- Follow [operating assumptions](ASSUMPTIONS.md) and
  [fresh installation](FRESH_DEPLOYMENT.md), including DNS, authenticated loopback
  wallet RPC, protected state/secrets, persistent storage and automatic restarts.
- Give the solver exclusive Ethereum, Monero and requester identities after handoff.
  Keep identities and release unchanged while commitments remain. Initialize new
  state once; never recreate state to recover an existing solver.
- Configure exposure, concurrency, independently mature XMR outputs, pricing,
  profitability checks, ETH fees, PROVE caps and liquidity consistently. Rehearsal
  settings are not production defaults; verify the chosen configuration and funding.
- Exercise restart recovery and encrypted backup restoration. Record whether the
  verified backup is local or off-host; do not claim host-loss recovery from a local
  backup alone. Keep Tor identity material outside solver backups and repositories.
- Inspect local logs/status, balances, deadlines and disk capacity. The agreed
  deployment uses local monitoring, durable bidding halts and systemd restarts;
  external notifications are optional and are not configured. An operator must
  inspect and respond to failures. Review [bidding halts](BIDDING_HALTS.md) and the
  explicit acknowledgement procedure.

## 4. Launch

- Record the final deployment, installed release, production policy and operating
  decisions in the shared release status. Preserve earlier evidence at its original
  revisions; documentation-only changes do not advance runtime release pins.
- Match advertised website limits and quotes to available solver capacity. Update
  the testing notice when changing the public launch policy.
- After configuration, funding and provider checks, enable production bidding and
  then new website intents. Keep creation paused while capacity is unavailable.
  Existing commitments and refunds remain usable while public creation is paused.
