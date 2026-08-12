# Mainnet release gates

This checklist separates implementation readiness from permission to risk real ETH, XMR, or PROVE.
Every item is mandatory. A historical proof, a local mock, or an operator assertion does not close
a gate that calls for independent evidence.

- Review and sign off every operating assumption in [ASSUMPTIONS.md](ASSUMPTIONS.md). If the
  intended deployment differs, change and review the design before adding operational workarounds.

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
- Record measured current cycle and PGU consumption and update the hardcoded release cycle/PGU
  limits plus the configured latency, price, and total-cost caps. Do not use the current constants as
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
- Obtain and record an operator-reviewed guarantee that every configured primary and secondary
  protects both initial and repeated `eth_sendRawTransaction` submissions from the public mempool
  and from pre-inclusion disclosure outside its protected builder/validator delivery path. Do not
  configure a public fallback: the solver sends each persisted transaction to every listed provider,
  and one unprotected endpoint defeats the deployment assumption.
- Put that exact address and runtime hash in solver configuration. Because constructor immutables
  are part of the runtime bytes, this pins the reviewed bond rate, auction duration, and settlement
  bounds without duplicating them as settings. `check-config` validates syntax; `preflight`
  validates live bytecode/getters and requires the solver's configured minimum settlement window to
  fit both the deployment bounds and its derived concurrency/timing reserve.
- Repeat the current proof's read-only gateway and production-settlement calls against the deployed
  environment. Record and approve the solver's witness-disclosure policy. The current solver may
  submit the complete witness as public stdin to the open Succinct prover network. Chainjump verifies
  the resulting proof and public values but does not enforce witness confidentiality; private stdin
  or prover restrictions are optional solver policy, not a protocol guarantee.

## 4. Approve operational custody

- Use dedicated, backed-up Ethereum, Monero, and prover identities with least-privilege host
  accounts, owner-only secret/state files, encrypted backups, firewalling, and monitored balances.
  Independently record and verify the EVM signer, account-zero Monero primary address, and requester
  address; the solver derives or queries them instead of accepting duplicate address settings.
  Neither signing key may be used outside this solver because automatic nonce/request recovery
  assumes exclusivity. Do not create wallet transactions or change account-zero freeze flags while
  the solver is active.
- Operate one fully synchronized trusted Monero mainnet daemon. Keep the authenticated official
  wallet RPC on loopback only; require validated TLS for every remote Ethereum, Monero daemon, and
  prover RPC, and authenticate private services.
- Configure multiple separately hosted HTTPS Monero relay nodes. They are untrusted and supply only
  an admission-time height sanity signal plus stalled-transaction propagation; review the privacy
  disclosure for sending a stalled raw transaction to every relay. Rehearse that relay skew
  halts only new bids while committed swaps continue.
- Use redundant trusted Ethereum reads, a dedicated nonce domain, alerting for every workflow phase,
  deadline, fee cap, daemon divergence, stuck transaction, and prover request.
- Record the deployment block and rehearse autonomous provider-agreed intent discovery. Verify the
  exact 80% KuCoin / 20% Kraken provider-ratio calculation, complete 60-minute candle enforcement,
  strict 10% component-price and provider-ratio TWAP boundaries, the exact 2% cross-provider ratio
  boundary, and the configured exact bid-price multiplier and fixed XMR subtraction.
- Select `maximum_concurrent_swaps` from 1 through 256; the example uses 4. Fund account zero with
  at least that exposure in independently mature outputs, with fee headroom. Confirm completed
  records are removed, state remains below 16 MiB, restart preserves the EVM nonce high-water mark,
  and every pre-existing recovery commitment still receives a worker after the limit is lowered.
- Keep an uncommitted candidate failing pricing, economics, and preflight through auction end, call
  `expire()`, and verify its transient worker exits without another `getSwap` call and immediately
  releases capacity for a later intent.
- Rehearse two 4 XMR candidates against one mature 10 XMR output. Verify the first exact unrelayed
  transaction is journaled and its key image frozen before its bid, then the second transfer fails
  before signing a bid even though aggregate value appears sufficient. Hard-kill before journaling,
  after journaling, between individual freezes, after all freezes, and after bid persistence. Verify
  pre-bid records thaw and disappear, committed records retain the exact payment, and a wallet RPC
  restart causes durable logical freezes to be replayed before new coin selection. Persist a freeze,
  thaw it without a subsequent wallet save, restart the wallet, and verify startup or the mandatory
  preflight reconciliation removes and stores the resulting orphan before unlocked balance is
  checked. Inject wallet `store` failure for an unspent release and verify solver ownership remains
  set and no bid is signed. Inject the same failure after trusted payment inclusion and verify
  `payment_confirmed`, witness construction, proving, and settlement still advance. Confirm the
  cleanup failure neither restarts the supervisor nor interrupts unrelated recovery. Advance another
  swap to `awarded` while cleanup is failing and verify its stored transaction gets wallet priority
  and relays. Confirm the solver never waits for the first transaction's roughly 6 XMR change to
  mature for ten blocks.
  Rehearse a larger payment combining several free outputs and verify all are reserved. Also verify
  multiple proof candidates and different swaps can be polled while only one paid-response ambiguity
  holds the requester nonce gate.
- Rehearse a lost SP1 submit response and multiple matching history entries. Confirm that one SDK
  submission sends one fixed-nonce paid RPC, all matches remain recoverable, the first locally valid
  proof settles, no replacement is created while an existing request can finish in time, and the
  paid request count never exceeds three across restarts. Hard-kill after each durable precommit but
  before the RPC and verify a nonce/history-proven nonrequest does not consume the final slot. Serve
  slow, oversized, truncated, malformed, and wrong-proof-mode fulfilled artifacts; verify the
  ten-second/8 MiB bounds hold and another valid candidate remains usable.
- Rehearse an exact raw bid which was durably signed but rejected by every provider. After the
  auction becomes canonical and terminal, verify the runner rebroadcasts those bytes, accepts a
  finalized revert only to consume the nonce, and processes that lower durable nonce before any
  later transaction. Verify differing provider mempools do not change the locally assigned nonce.
- Set `maximum_artifact_storage_mib` above measured worst-case artifacts for all admitted swaps and
  any pre-existing recovery commitments while retaining substantial filesystem headroom. Interrupt
  each witness/proof write before installation and verify restart removes only its exact owner-only
  `.partial`, never accepts a partial final artifact, and regenerates it. Rehearse exact per-swap cleanup, a crash between the
  terminal save and cleanup, and an over-threshold condition. Confirm unknown files are not deleted,
  recovery continues, and every fresh bid fails closed until usage falls below the cap.
- Rehearse a total pricing outage while swaps are in every durable phase. Confirm it blocks only new
  bids and does not delay award resolution, payment, proof recovery, or settlement.
- Rehearse unavailable SP1 quote/program/balance checks before a bid and after a simulated win.
  Confirm pre-bid failure blocks exposure, while post-bid failure sets the durable recovery hold and
  keeps retrying rather than abandoning proof/settlement. Verify restart re-arms interrupted
  ambiguous-operation phases, does not classify ordinary confirmation/qualifying-PoW/known-proof
  waits as failures, and clears a persisted hold after recovery progress.
- Review `maximum_xmr`, `maximum_bond_wei`, the independent derived economic check,
  aggregate worst-case requester funding and its extra one-request-or-larger PROVE cushion,
  fee/proof/EVM reserves, the three-block Monero propagation/inclusion budget, the enforced
  three-block Ethereum floor, the concurrency-derived settlement reserve and window, the
  configured difficulty multiplier, the enforced 99.9% qualification policy, confirmation depths,
  and all timeouts as explicit loss limits.
- Review `minimum_seconds_before_payment` as an explicit bond-versus-XMR loss decision. Rehearse
  that exactly the configured boundary permits pre-bid reservation/relay, one second less refuses both,
  restart does not bypass it before a relay attempt, an interrupted first relay is treated as
  possibly sent, and a payment already relayed continues through proof and settlement.
- Rehearse `tip + 1` acceptance and beyond-next-height rejection, wallet/prover ambiguous
  responses, EVM nonce ambiguity, reorg rejection, deadline loss, backup restoration, and process
  restart without real funds. Every normal restart must resume through the same `run` command,
  without operator-selected phase commands.
- Configure the service manager to use the same dedicated OS user, configuration, persistent state
  and key paths, wallet account, and artifact filesystem on every start. Use absolute paths or a
  fixed `WorkingDirectory`, order the persistent mount before the service, and verify restart never
  overlaps two solver processes. Hard-kill the machine in each durable active phase and confirm the
  normal `run` command resumes every swap within the remaining protocol deadline.
- Rehearse both bond-loss evidence paths: a confirmed live winning swap at its exact deadline and a
  confirmed `SwapExpired` event after terminal-state deletion. Verify `status` retains the exact
  evidence, every fresh bid is rejected after restart, no successful operation clears the latch,
  and unrelated already-committed swaps continue toward settlement. After root-cause remediation,
  stop the runner and rehearse `resume-bidding --acknowledge-loss` for the exact swap. Verify it
  preserves the evidence and first acknowledgement timestamp, requires every loss to be
  acknowledged separately, and permits a later loss to halt bidding again. The one-process
  deployment rule requires the runner to remain stopped during this command.

## 5. Go/no-go record

The operator should sign a release record containing all source/artifact hashes, independent audit
reports and accepted findings, current proof/request/gateway evidence, deployed runtime data,
configuration hash, independently derived identities, key-custody attestations, tested recovery procedures, and
explicit maximum-loss authorization. This is an evidence gate, not two-person runtime approval; one
operator can run the solver. Any source, ELF, vkey, SDK, compiler, verifier route, contract,
immutable, runtime hash, or material policy change reopens the applicable gates.
