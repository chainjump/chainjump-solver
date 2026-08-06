# Mainnet release gates

This checklist separates implementation readiness from permission to risk real ETH, XMR, or PROVE.
Every item is mandatory. A historical proof, a local mock, or an operator assertion does not close
a gate that calls for independent evidence.

## 1. Freeze reviewed source

- Commit and tag this solver, the pinned `chainjump` revision
  `3f32ebc2cb946c0d6ebef1dc587a6c88ad3769d1`, and the pinned `randomx-sp1` revision.
- Require clean worktrees, the checked-in lockfiles, the reviewed Rust/SP1/Solidity toolchains, and
  reproducible build logs.
- Run every command in `docs/VALIDATION.md` from the frozen revision. Resolve new compiler, lint,
  RustSec, or dependency-provenance findings.
- Obtain independent review of the solver's signing, crash recovery, amount/height/deadline policy,
  Monero parsing, proof binding, and runbook.

## 2. Close the protocol's existing release gates

- Complete the independent reviews required by `../chainjump/SECURITY.md`,
  `../chainjump/SPECIFICATION.md`, and `../chainjump/docs/DEPLOYMENT.md`: guest/Monero cryptography,
  RandomX integration, Solidity accounting and gas derivation, verifier integration, economics,
  privacy disclosures, and operations.
- Reproduce the exact 418,976-byte ELF and confirm SHA-256
  `83454156e181d5d7d220657a25208b1dbba8cdb82d272dbc2921aab5592cc164` and vkey
  `0x00185582261b3ea230df6abf45ea8465a99af45f6b20be2b8a6e93409f56df66`.
- Generate a fresh Groth16 proof for that exact current ELF/vkey, verify it locally with SP1 6.3.1,
  and perform a read-only Ethereum-mainnet gateway call through the pinned gateway/route. The proof
  under the protocol's historical evidence directory is for a different identity and is invalid
  for this gate.
- Record measured current cycle and PGU consumption and set conservative, independently reviewed
  `cycle_limit`, `pgu_limit`, latency, price, and total-cost caps. Do not use the example values as
  measurement evidence.

No network proof was generated as part of this solver implementation because the task explicitly
forbade it. Therefore the fresh-proof/measurement gate is open.

## 3. Deploy and bind the immutable contract

- Follow `../chainjump/docs/DEPLOYMENT.md`; independently review constructor values, deployer,
  nonce, fee settings, predicted address, canonical SP1 gateway, and route.
- After deployment, record the transaction/block, address, every immutable getter, runtime bytes,
  and runtime Keccak-256 from at least two trusted Ethereum providers.
- Configure a distinct primary Ethereum RPC and at least one independent secondary, then prove that
  divergent contract results, block hashes, and receipts fail closed within the allowed tip skew.
- Put that exact address, runtime hash, bond rate, auction duration, and settlement-window bounds in
  solver configuration. `check-config` validates syntax; `preflight` validates live bytecode and
  getters. Set the solver's configured minimum settlement window at or above 7,200 seconds and no
  higher than the deployed maximum, or configuration is rejected.
- Repeat the current proof's read-only gateway and production-settlement calls against the deployed
  environment. Do not publish the private witness.

## 4. Approve operational custody

- Use dedicated, backed-up Ethereum, Monero, and prover identities with least-privilege host
  accounts, owner-only secret/state files, encrypted backups, firewalling, and monitored balances.
  Record their independently derived addresses in `expected_signer_address`,
  `expected_primary_address`, and `expected_requester_address`. Neither signing key may be used
  outside this solver/state domain because automatic nonce/request recovery assumes exclusivity.
- Operate a fully synchronized primary Monero mainnet daemon plus independently operated quorum
  endpoints. Integrity providers must have distinct hostnames. Keep the authenticated official
  wallet RPC on loopback only; require validated TLS for every remote Ethereum, Monero daemon, and
  prover RPC, and authenticate private services.
- Configure separately operated HTTPS Monero rebroadcast nodes that are not trusted quorum members;
  review the privacy disclosure for sending a stalled raw transaction to one selected node.
- Use redundant trusted Ethereum reads, a dedicated nonce domain, alerting for every workflow phase,
  deadline, fee cap, daemon divergence, stuck transaction, and prover request.
- Record the deployment block and rehearse autonomous provider-agreed intent discovery. Verify the
  exact 80% KuCoin / 20% Kraken provider-ratio calculation, complete 60-minute candle enforcement,
  strict 10% component-price and provider-ratio TWAP boundaries, and the configured exact bid-price
  multiplier and fixed XMR subtraction.
- Rehearse a total pricing outage while swaps are in every durable phase. Confirm it blocks only new
  bids and does not delay award resolution, payment, proof recovery, or settlement.
- Rehearse unavailable SP1 quote/program/balance checks before a bid and after a simulated win.
  Confirm pre-bid failure blocks exposure, while post-bid failure sets the durable recovery hold and
  keeps retrying rather than abandoning proof/settlement. Exercise restart re-arming and automatic
  hold clearing.
- Review `maximum_xmr`, `maximum_bond_wei`, the independent derived economic check,
  aggregate worst-case requester funding and its extra one-request-or-larger PROVE cushion,
  fee/proof/EVM reserves, the three-block Monero propagation/inclusion budget, the enforced
  three-block Ethereum and two-hour settlement floors, the configured difficulty multiplier, the
  enforced 99.9% qualification policy, confirmation depths, and all timeouts as explicit loss
  limits.
- Rehearse `tip + 1` acceptance and beyond-next-height rejection, wallet/prover ambiguous
  responses, EVM nonce ambiguity, reorg rejection, deadline loss, backup restoration, and process
  restart without real funds. Every normal restart must resume through the same `run` command,
  without operator-selected phase commands.
- Rehearse both bond-loss evidence paths: a confirmed live winning swap at its exact deadline and a
  confirmed `SwapExpired` event after terminal-state deletion. Verify `status` retains the exact
  evidence, every fresh bid is rejected after restart, no successful operation clears the latch,
  and unrelated already-committed swaps continue toward settlement. After root-cause remediation,
  stop the runner and rehearse `resume-bidding --acknowledge-loss` for the exact swap. Verify it
  refuses while the runner holds the instance lock, preserves the evidence and first acknowledgement
  timestamp, requires every loss to be acknowledged separately, and permits a later loss to halt
  bidding again.

## 5. Go/no-go record

The operator should sign a release record containing all source/artifact hashes, independent audit
reports and accepted findings, current proof/request/gateway evidence, deployed runtime data,
configuration/trust-domain digest, key-custody attestations, tested recovery procedures, and
explicit maximum-loss authorization. This is an evidence gate, not two-person runtime approval; one
operator can run the solver. Any source, ELF, vkey, SDK, compiler, verifier route, contract,
immutable, runtime hash, or material policy change reopens the applicable gates.
