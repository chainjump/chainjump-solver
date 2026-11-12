# Mainnet release gates

This checklist separates implementation readiness from permission to risk real ETH, XMR, or PROVE.
Its technical and operational requirements are mandatory. Independent review is not required
before real-fund deployment; it is strongly recommended before large amounts of real funds are
risked. Independent-review items below are recommendations. A historical proof, a local mock,
or an operator assertion does not replace the evidence required by the technical checks.

- Review and sign off every operating assumption in [ASSUMPTIONS.md](ASSUMPTIONS.md). If the
  intended deployment differs, change and review the design before adding operational workarounds.

## 1. Freeze reviewed source

- Commit and tag this solver, the pinned `chainjump` revision
  `f15a5a5b7409d968e8c10b6382ae7f2ced364870`, and the pinned `randomx-sp1` revision.
- Require clean worktrees, the checked-in lockfiles, the reviewed Rust/SP1/Solidity toolchains, and
  reproducible build logs.
- Reproduce the embedded public program key with the offline `program-key --check`
  command in [artifacts/README.md](../artifacts/README.md). Require byte-for-byte
  agreement; the retained historical-proof test uses its original SP1 6.3.1 key.
  Guest or SP1 setup changes require a newly reviewed artifact and updated pins;
  ordinary solver restarts do not generate keys.
- Run every command in `docs/VALIDATION.md` from the frozen revision. Resolve new compiler, lint,
  RustSec, or dependency-provenance findings.
- Independent review of the solver's signing, crash recovery, amount/height/deadline policy,
  Monero parsing, proof binding, and runbook is strongly recommended before large amounts of
  real funds are risked.

## 2. Close the protocol's existing release gates

- Before large amounts of real funds are risked, independent reviews are strongly recommended
  for the scope described in `../chainjump/SECURITY.md`, `../chainjump/SPECIFICATION.md`, and
  `../chainjump/docs/DEPLOYMENT.md`: guest/Monero cryptography, RandomX integration, Solidity
  accounting and gas derivation, verifier integration, economics, privacy disclosures, and operations.
- Reproduce the exact 265,464-byte ELF with RandomX v0.1.1 and confirm SHA-256
  `32c40b4af7818afbe7d4be7c95b4814ee86b816bf065179c8eb53c12c08f2ec2`, EVM vkey
  `0x006945b62356b350b569ca073dd722f3987c09f7aa0210aceb8bf592458d0796`, and Succinct Network VK
  hash `0x34a2db1155acd42d2d3940e75d722f3943e04fbd280842b35717eb24458d0796`.
- Obtain and verify a fresh Groth16 proof for these exact identities and the 352-byte journal, with
  SP1 6.10.0 local verification, read-only Ethereum-mainnet gateway verification, and successful
  production-settlement fork tests. The retained SP1 6.3.1 evidence under
  `../chainjump/evidence/current-network-proof` and earlier archived proofs
  do not satisfy this gate for the upgraded guest.
- Confirm the measured 6,504,527,758 cycles and 7,877,040,142 PGU fit the hardcoded release limits
  and configured latency, price, and total-cost caps.

The SP1 6.10.0 proof gate passed on 2026-11-12. Request
`0x3788794b0bb312dc85115aa46cb74f5f9a1a65204dab1266081d0b4d9574572f`
passed local SP1 verification and gateway/production-settlement fork checks
through both configured Chainstack endpoints. Retained evidence is under
`../chainjump/evidence/sp1-6.10.0-network-proof/`; recheck it before deployment.
These endpoints share a provider and do not establish independent infrastructure
or transaction privacy. The September proof covers the earlier guest. The protocol
repository's isolated testing-only requester is not part of this production solver.

## 3. Deploy and bind the immutable contract

- Use a new v0.5 deployment and its matching solver release. State and witness data from earlier
  releases are unsupported.
- The deployment must include the recipient-bound output nullifier:
  `usedOutputKey(bytes32)` takes `keccak256(abi.encode(recipientAddress, outputKey))`.
  Its unchanged selector does not distinguish the earlier raw-key behavior. Pin the reviewed
  runtime and the upgraded SP1 6.10.0 guest key for the new contract.

- Follow `../chainjump/docs/DEPLOYMENT.md`; the operator must review constructor values, deployer,
  nonce, fee settings, predicted address, canonical SP1 gateway, and route.
- After deployment, record the transaction/block, address, every immutable getter, runtime bytes,
  and runtime Keccak-256 from at least two trusted Ethereum providers.
- Configure a distinct primary Ethereum RPC and at least one independent secondary. Verify each
  supports EIP-1898 block-hash selectors with `requireCanonical`, and rehearse admission rejection
  for excessive responsive-tip skew or different same-height hashes.
- Configure at least two independent `ethereum.submission_rpc_urls`. Obtain and record an
  operator-reviewed guarantee that every submission endpoint
  protects both initial and repeated `eth_sendRawTransaction` submissions from the public mempool
  and from pre-inclusion disclosure outside its protected builder/validator delivery path. Do not
  configure a public fallback: the solver sends each persisted transaction to every submission
  provider, and one unprotected endpoint defeats the deployment assumption. Read endpoints do not
  receive signed transactions unless explicitly listed for submission too.
  At least one endpoint must be in both lists and keep pre-signing `eth_call` calldata confidential;
  simulations use only that intersection and retain exact-block attestation/fail-closed behavior.
- Separately qualify every private submission endpoint for [revert inclusion](OPERATIONS.md#required-rpc-behavior-revert-inclusion).
  Reject services whose delivery path filters otherwise valid reverting transactions, even if they
  offer MEV protection. Record the provider policy and independently test each endpoint with a
  separate funded test account: an always-reverting call and a successful-simulation/later-revert
  race must yield canonical status-0 receipts, consume their nonces, and permit a subsequent valid
  transaction. Use the intended fee caps and confirmation budget; retain hashes, receipts, and
  timings. An RPC acknowledgement or successful simulation is insufficient. Requalify after route
  or provider-policy changes; revert inclusion does not certify transaction privacy.
- Put that exact address and runtime hash in solver configuration. Because constructor immutables
  are part of the runtime bytes, this pins the reviewed bond rate, auction duration, and settlement
  bounds without duplicating them as settings. `check-config` validates syntax; `preflight`
  validates live bytecode/getters and requires the solver's configured minimum settlement window to
  fit both the deployment bounds and its derived concurrency/timing reserve.
- Repeat the current proof's read-only gateway and production-settlement calls against the deployed
  environment. Record and approve the solver's witness-disclosure policy and every address in
  `[proof].prover_whitelist`. The example submits public stdin while limiting bids to the reviewed
  six-prover active pool. Chainjump verifies the resulting proof and public values but does not enforce
  witness confidentiality or the solver's bidder policy.

## 4. Approve operational custody

- Use dedicated, backed-up Ethereum, Monero, and prover identities with least-privilege host
  accounts, owner-only secret/state files, encrypted backups, firewalling, and monitored balances.
  Independently record and verify the EVM signer, account-zero Monero primary address, and requester
  address; the solver derives or queries them instead of accepting duplicate address settings. The
  EVM signer may also be the deployer only when deployment is canonically confirmed and no sender
  transaction remains pending before the solver signs its first durable EVM transaction. Record that
  first signature as the nonce-domain handoff. From handoff until the state domain is permanently
  drained and retired, neither signing key may be used outside this solver—even while the process is
  stopped—because automatic nonce/request recovery assumes exclusivity. Inbound funding is allowed.
  Do not create wallet transactions or change account-zero freeze flags while the solver is active.
- Operate one fully synchronized trusted Monero mainnet daemon. Keep the authenticated official
  wallet RPC on loopback only; require validated TLS for every remote Ethereum, Monero daemon, and
  prover RPC, and authenticate private services.
- Require successful automatic [witness-data qualification](OPERATIONS.md#required-monero-rpc-behavior-pow-hashes)
  of the primary and every relay before bidding. All must supply complete miner transactions,
  split/pruned payment data, and consistent mainnet block/seed headers. Missing PoW hashes are
  computed locally; include uncached hashing time in deadline rehearsals.
- Configure multiple separately hosted HTTPS Monero relays, approved as honest recovery data
  sources. Review the privacy disclosure for transaction propagation and recovery reads. Rehearse
  primary failure after payment: the halt must survive solver restart while a qualified relay
  completes the witness; a wallet restart must reapply the selected daemon. Restricted RPCs
  must qualify through local hashing, and an incapable relay must be skipped during recovery.
- Review the complete [persistent bidding-halt list](BIDDING_HALTS.md), test explicit acknowledgement,
  and arrange notifications from the documented log events. Systemd restart alone is not alerting.
- Use redundant honest Ethereum providers, a dedicated nonce domain, alerting for every workflow phase,
  deadline, fee cap, daemon divergence, stuck transaction, and prover request. Rehearse one provider
  passing the freshness probe and then failing an `eth_call`, log, or receipt request: committed work
  must discard the partial operation and restart through the next healthy provider. Also have the
  preferred provider return a positive receipt but fail its subsequent numbered-block lookup; the
  same poll must canonicalize through the next provider. Verify an unsupported EIP-1898 endpoint,
  host-time-stale/future head, and zero healthy providers stop reads. Also let the selected provider
  remain responsive at a fixed tip while another advances; every block and receipt poll must select
  the advancing provider without waiting for the action timeout.
- Configure `[logging]` at `debug`/JSON for the preliminary deployment. Verify process start/failure,
  panic backtrace, provider-selection, durable-state, ambiguity-marker, transaction, payment,
  proof-attempt, deadline, and terminal events reach the monitored collector. Confirm the direct
  file, if enabled, is created owner-only and rejects public/symlinked targets. Treat logs as
  sensitive operational evidence, monitor retention and disk headroom, rehearse journal export and
  encrypted incident preservation. Journald rotates service logs without restarting the solver;
  an optional direct log file must be reopened by restarting a drained process after rotation.
  Confirm logs are never used as recovery state and that configured secrets, raw/signed
  transactions, key images, witness/proof contents, signed proof requests, artifact URLs, RPC
  request bodies, successful RPC response bodies, and configured RPC URLs are absent from
  solver-authored fields. Decide whether the diagnostic benefit of the default
  `redact_urls = false` outweighs preserving echoed URL credentials in the protected logs; exercise
  both modes in failure fixtures. Separately confirm that JSON-RPC error messages/data and complete
  accepted HTTP/malformed-response bodies are present in failure fixtures, including content beyond
  16 KiB; treat those server-controlled fields as capable of echoing sensitive request material.
- Record the deployment block and rehearse autonomous stable-range intent discovery. Verify the
  exact 80% KuCoin / 20% Kraken provider-ratio calculation, complete 60-minute candle enforcement,
  strict 10% component-price and provider-ratio TWAP boundaries, the exact 2% cross-provider ratio
  boundary, and the configured exact bid-price multiplier and fixed XMR subtraction.
- Rehearse an intent observed in the current tip block, replace that block with a different intent
  at the same contract counter, and verify the solver never signs against the replacement. Confirm
  one exact-block operation waits for height `N + 1`, checks the original hash at `N` and the complete live
  preparation snapshot, and persistently releases the speculative Monero reservation on mismatch.
  Confirm the stopped-service `bid` command rejects a fresh swap without discovery metadata.
- Select `maximum_concurrent_swaps` from 1 through 16; the example uses 4. Fund account zero with
  at least that exposure in independently mature outputs, with fee headroom. Confirm completed
  records are removed, state remains below 16 MiB, restart preserves the EVM nonce high-water mark,
  and every pre-existing recovery commitment still receives a worker after the limit is lowered.
  Treat 16 as a containment ceiling for serialized SP1 polling, not a throughput recommendation.
  At the selected cap, include up to three ten-second candidate calls per swap in deadline rehearsal;
  the maximum accepted setting permits a 480-second serialized polling round.
- Review `monero.output_target_count`; the example uses 100 and startup accepts only 1 through 120.
  Confirm 121 is rejected. In an unfunded or regtest fixture, start below target and verify
  successive maintenance transactions each consume only the largest unlocked, unfrozen output and
  create exactly 16 near-uniform self-owned outputs. Confirm counts progress by 15 and, absent other
  inventory changes, may stop up to 14 above target; locked confirmed outputs count immediately.
  Hard-kill before journaling, after journaling, after source freeze/store, before relay, and after
  an ambiguous relay response. Verify restart relays or repropagates only the exact stored bytes,
  retains at most one unresolved split, rejects source/payment overlap, and clears the record after
  inclusion plus one canonical successor without waiting ten blocks. Throughout the lock, admit a
  payment using another output and verify maintenance failure or insufficient source size does not
  halt fresh bids. Confirm the target neither changes `maximum_xmr` nor claims an underfunded wallet
  can fill every concurrent slot.
- Fill discovery with invalid recipients and unfillable amounts before a valid intent. Verify
  running IDs are excluded before the candidate limit, rejected workers release their slots,
  already-due retries rotate behind other candidates, and the valid intent is considered before
  auction end. Verify temporary price/RPC/liquidity failures remain retryable, immutable rejections
  are scoped to the creation hash, cache eviction/restart permit revalidation of still-open auctions,
  and no durable reservation or signed commitment loses its recovery worker.
- Populate the scan tail with expired intents across 60 creation blocks and one live intent while
  four worker slots are free. Verify discovery fetches no expired creation headers, including at
  the exact expiry boundary, after rejection-cache pruning, and when historical headers are
  unavailable. Live candidates must still pass canonical-hash and auction-timestamp consistency
  checks before workers start.
- Include small intents before larger ones in the same block. Verify descending ETH value is
  applied before the candidate limit without per-intent ranking RPCs, and a faster small preflight
  cannot reserve funds first. Exercise failed/cancelled head and middle candidates, large due
  retries, equal-value ties, and replacement creation blocks. Verify admission priority is released
  before the canonical bid receipt wait and never delays committed recovery or adds a confirmation.
- Reject an undersized candidate at the fixed XMR subtraction or enabled ETH cost/profit boundary.
  Verify it releases its worker and priority ticket, is not readmitted after the retry cooldown
  or a price improvement, and consumes no wallet/prover work. Keep oversize, outbid, oracle, and
  liquidity failures retryable; a changed creation snapshot must not poison another observation.
- Keep an uncommitted candidate failing retryable pricing/RPC/preflight checks through auction end.
  Verify each failed attempt releases its worker, discovery stops readmitting the expired intent,
  and a worker observing auction close exits without another `getSwap` call, including after the
  user's `expire()` has deleted the live record.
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
  `payment_confirmed`, witness construction, proving, and settlement still advance. Restart with
  the wallet unavailable or rescanning after `payment_confirmed`; verify the durable height is
  returned before daemon/wallet readiness calls and witness construction continues. Confirm the
  cleanup failure neither restarts the supervisor nor interrupts unrelated recovery. Advance another
  swap to `awarded` while cleanup is failing and verify its stored transaction gets wallet priority
  and relays. Confirm the solver never waits for the first transaction's roughly 6 XMR change to
  mature for ten blocks.
  Rehearse a larger payment combining several free outputs and verify all are reserved. Also verify
  multiple proof candidates and different swaps can be polled while only one paid-response ambiguity
  holds the requester nonce gate.
- Rehearse an interrupted first Monero relay which reaches `expired` without a confirmed payment
  height. Verify the autonomous runner and every restart retain the exact transaction, freezes, and
  fresh-bid halt. With the runner stopped, run `recover-terminal-payment` without abandonment:
  trusted inclusion must record its exact height and clear only the spent-input reservation, while a
  trusted mempool entry, any relay sighting, unanimous absence, relay outage, or excessive relay-tip
  skew must retain it. A relay still below the recorded relay marker must also fail closed. Verify
  `--abandon` alone and the risk acknowledgement alone are rejected, a wrong txid is rejected, and
  a pooled/included key image prevents thaw. In a no-funds fixture, use
  the exact txid plus `--acknowledge-delayed-rebroadcast-risk`; confirm the command repeats its
  trusted lookup, stores wallet thaw before state release, survives interruption between those
  writes by reapplying the logical freeze, and reports any independent bond-loss halt. Record formal
  acceptance that an unqueried peer may still rebroadcast the signed transaction after abandonment.
- Rehearse a lost SP1 submit response and multiple matching history entries. Confirm exact signed
  fixed-nonce bytes are durable before invocation, ambiguity replays only those same bytes, all
  matches remain recoverable, the first locally valid proof settles, no replacement is created while
  an existing request can finish in time, and the paid request count never exceeds three across
  restarts. Hard-kill before and after the durable invocation marker. Verify a prepared request
  resumes, while every invoked request remains an eligible counted tombstone even when history is
  empty and the nonce is unchanged. Serve missing-URI, slow, transport-failed, oversized, truncated,
  malformed, and wrong-proof-mode fulfilled artifacts. Verify independent ten-second download/decode
  and 8 MiB bounds and one durable 2/4/8/30-second retry policy for transport, size, decoding,
  public-values, and cryptographic failures. Verify unusable cached and fresh downloads are discarded,
  replacement is permitted after quick exhaustion, and earlier candidates remain eligible for slow
  retries only until the immutable settlement deadline. Restart during those retries and confirm
  the budget is preserved and no invalid proof advances settlement. Include accepted leading-zero and
  trailing-bincode representations, rejected 79-byte or nonnumeric public inputs, wrong SP1 versions, wrong
  encoded-proof lengths, oversized raw development proofs, 4 KiB
  URI boundaries, non-32-byte domains, and 8 KiB signed-request boundaries. Verify the process exits
  at startup with `SP1_CIRCUIT_MODE=dev`.
- Queue a new paid request behind the maximum serialized SP1 status/history load and hard-kill while
  it waits. Verify the attempt remains `prepared`, its signed deadline begins only after client
  acquisition, and no paid slot is consumed before invocation. Then make candidate A valid while
  replacement B is ambiguous: A must advance to settlement immediately, B must continue blocking
  requester-nonce reuse and fresh bids without stopping existing swaps, and terminal cleanup must
  retain B until discovery, nonce advancement, or its signed deadline—without replaying B after
  settlement.
- Have the assigned prover submit a permissionless settlement before local proof download, before
  local signing, and after a different local settlement has been signed. Verify only a confirmed,
  exactly refetched event with this solver as final winner is accepted; disappeared or reorged events
  must remain nonterminal. Exercise both matching and alternate proof txids. After an alternate txid,
  restart with the prepared payment unrelayed and may-have-relayed: confirm the two txids remain
  distinct, the former is thawed, the latter is propagated and independently confirmed, and neither
  payment-cleanup path blocks fresh exposure. Confirm no external transaction bytes enter local nonce
  state, any signed local settlement consumes its nonce before cleanup, and an ambiguous proof
  tombstone survives.
- Rehearse an exact raw bid which was durably signed but rejected by every provider. After the
  auction becomes canonical and terminal, verify the runner rebroadcasts those bytes, accepts a
  finalized revert only to consume the nonce, and processes that lower durable nonce before any
  later transaction. Verify differing provider mempools do not change the locally assigned nonce.
- Rehearse a crash after inclusion but before receipt persistence. Make every private writer reject
  replay and return null or an error for its transaction lookup while a healthy read provider serves
  the canonical receipt. Bids, settlements, and terminal nonce cleanup must recover that receipt
  without a writer acknowledgement and release the consumed nonce's signer priority. Check both
  successful and reverted execution, preserve the settlement `usedTxid` check, and ensure missing,
  wrong-hash, shallow, or reorged receipts do not advance state or fabricate a bid acknowledgement.
  Without acknowledgement or a canonical receipt, recovery must return for the normal worker
  retry, not wait out the receipt timeout before retrying delivery.
- Set `maximum_artifact_storage_mib` above measured worst-case artifacts for all admitted swaps and
  any pre-existing recovery commitments while retaining substantial filesystem headroom. Interrupt
  each witness/proof write before installation and verify restart removes only its exact owner-only
  `.partial`, never accepts a partial final artifact, and regenerates it. For each paid-attempt slot,
  hard-kill after the bounded response is installed and after each final proof file is installed but
  before `ProofReady`; make the remote URI unavailable and confirm restart re-verifies the local
  request-specific response. Rehearse exact per-swap cleanup, a crash between the terminal
  save and cleanup and after artifact unlink but before the artifact-directory sync. Verify the
  empty artifact directory remains and is reused by subsequent swaps. Inject unlink and directory-sync
  failures and verify the terminal record remains scheduled until a retry durably completes cleanup.
  Also rehearse an over-threshold condition. Confirm unknown files are not deleted, recovery
  continues, and every fresh bid fails closed until usage falls below the cap.
- Rehearse a total pricing outage while swaps are in every durable phase. Confirm it blocks only new
  bids and does not delay award resolution, payment, proof recovery, or settlement.
- Rehearse unavailable SP1 quote/program/balance checks before a bid and after a simulated win.
  Confirm pre-bid failure blocks exposure, while post-bid failure sets the durable recovery hold and
  keeps retrying rather than abandoning proof/settlement. Verify restart re-arms interrupted
  ambiguous-operation phases, does not classify ordinary confirmation/qualifying-PoW/known-proof
  waits as failures, and clears a persisted hold after recovery progress.
- Review `maximum_xmr`, `maximum_bond_eth`, the independent derived economic check,
  aggregate worst-case requester funding and its extra one-request-or-larger PROVE cushion,
  fee/proof/EVM reserves, the three-block Monero propagation/inclusion budget, the enforced
  two-block Ethereum confirmation minimum selected by the example, the concurrency-derived
  settlement reserve and window, the configured difficulty multiplier, the enforced 99.9%
  qualification policy, confirmation depths, and all timeouts as explicit loss limits.
- Review `minimum_seconds_before_payment` as an explicit bond-versus-XMR loss decision. Rehearse
  that exactly the configured boundary permits pre-bid reservation/relay, one second less refuses both,
  restart does not bypass it before a relay attempt, an interrupted first relay is treated as
  possibly sent, and a payment already relayed continues through proof and settlement.
- Rehearse `tip + 1` acceptance and beyond-next-height rejection, wallet/prover ambiguous
  responses, EVM nonce ambiguity, reorg rejection, deadline loss, backup restoration, and process
  restart without real funds. Every normal restart must resume through the same `run` command,
  without operator-selected phase commands.
- Configure the service manager to use the same OS account (including root), configuration, persistent state
  and key paths, wallet account, and artifact filesystem on every start. Use absolute paths or a
  fixed `WorkingDirectory`, order the persistent mount before the service, and verify restart never
  overlaps two solver processes. Hard-kill the machine in each durable active phase and confirm the
  normal `run` command resumes every swap within the remaining protocol deadline.
- For a new deployment, run `init-state` once before starting the service. Verify it writes an
  owner-only checkpoint offline and refuses any existing state. The service command must use only
  `run`. Remove a checkpoint in an unfunded fixture and verify startup fails before network clients
  or wallet reconciliation; restore it and verify normal recovery. Never initialize empty state
  to recover an existing deployment.
- Verify the derived sibling `<state filename>.artifacts` namespace is a real directory, not a
  symlink, and contains no configuration, state, signer/requester key, wallet-password, reviewed-ELF,
  log, or unrelated export path. Confirm manual artifact commands expose no caller-selected output
  and that startup rejects recorded artifact paths outside their derived per-swap names. Do not
  externally move or link files in the solver-managed directory.
- Verify the state filesystem supports directory fsync and alert on
  `state_persist_durability_uncertain`. Rehearse a pre-rename write failure and confirm the prior
  snapshot remains usable. Rehearse exhausted post-rename directory-sync failures and confirm the
  replaced snapshot remains both in memory and at the state path, all further state access fails,
  and the runner stops without writing a stale snapshot. Confirm restart remains blocked while the
  directory cannot be synced and loads the replaced snapshot after storage recovers. Separately
  initialize with multiple missing state-directory components and verify `init-state` creates them one at a
  time, synchronizes each containing directory before descending, and refuses to initialize state
  if any containing-directory sync exhausts its retries. Kill immediately after one `mkdir`, then
  repeat initialization without a machine reboot and verify it synchronizes that first existing component's
  containing directory before trusting it or creating the next component.
- Rehearse both bond-loss evidence paths: a confirmed live winning swap at its exact deadline and a
  confirmed `SwapExpired` event after terminal-state deletion. Verify `status` retains the exact
  evidence, every fresh bid is rejected after restart, no successful operation clears the latch,
  and unrelated already-committed swaps continue toward settlement. After root-cause remediation,
  stop the runner and rehearse `resume-bidding --acknowledge-loss` for the exact swap. Verify it
  preserves the evidence and first acknowledgement timestamp, requires every loss to be
  acknowledged separately, and permits a later loss to halt bidding again. The one-process
  deployment rule requires the runner to remain stopped during this command.

## 5. Go/no-go record

The operator should sign a release record containing all source/artifact hashes, any available
independent audit reports and accepted findings, current proof/request/gateway evidence,
deployed runtime data, configuration hash, independently derived identities, key-custody
attestations, tested recovery procedures, and
explicit maximum-loss authorization. This is an evidence gate, not two-person runtime approval; one
operator can run the solver. Any source, ELF, vkey, SDK, compiler, verifier route, contract,
immutable, runtime hash, or material policy change reopens the applicable gates.
