# Operations and recovery runbook

`chainjump-prover --config <path> account` is a read-only SP1 requester and
request-cost check. It validates the reviewed guest, requester, live auction
parameters, and configured price/cost limits without requiring an Ethereum
deployment, Ethereum signing key, wallet credentials, or mutable swap state.
It does not register a program or submit a proof request. The complete config
must still pass structural validation. Proof submission/resumption and the
solver retain their deployment attestations.

## Before bidding

For a new solver, take the build revisions and shared Ethereum contract binding
from the [fresh deployment guide](FRESH_DEPLOYMENT.md).

1. Confirm that every adopted assumption in [ASSUMPTIONS.md](ASSUMPTIONS.md) is true for this
   deployment. Do not compensate for a violated assumption with an undocumented second process or
   manual phase call.
2. Verify the sibling protocol revision and clean worktree.
3. Reproduce or checksum the reviewed guest artifact.
4. Record whether the primary and secondary Ethereum endpoints are independently operated.
   The current accepted arrangement is documented in the shared
   [release status](https://github.com/chainjump/chainjump-website/blob/main/docs/RELEASE_STATUS.md).
   The solver assumes providers are honest but allows either to lag or fail. Each read operation selects one
   fresh, time-valid, chain/runtime-attested EIP-1898 provider. Any fallback must reproduce the
   originally selected canonical block and restart at that exact hash; inability to serve it and EVM
   reverts fail closed.
   Before new exposure, responsive endpoints also pass the configured skew and same-height-hash
   circuit breaker. That admission gate never strands an existing commitment.
   Every non-loopback RPC URL must use HTTPS. Repeated Ethereum URLs/hosts are accepted for
   testing the existing provider lists with one service, but do not test independent-provider
   outage recovery. Independently operated services reduce shared-provider outage risk.
   Separately configure at least two `ethereum.submission_rpc_urls` and confirm the accepted
   provider arrangement covers private, MEV-protected
   `eth_sendRawTransaction` submission, including exact-byte retries, with no public-mempool fallback
   or pre-inclusion disclosure outside its protected builder/validator path. A single public endpoint
   in the submission list invalidates this property. Read endpoints are never submission fallbacks;
   an endpoint used for both roles must be explicitly listed in both sets.
   At least one endpoint must serve both roles and keep pre-signing `eth_call` calldata private.
   Transaction simulation uses only that intersection, retaining the exact-block safety rules.
   Separately verify every submission path includes otherwise valid reverting transactions;
   revert-filtering services are unsupported. Complete the [revert-inclusion qualification](#required-rpc-behavior-revert-inclusion)
   before bidding. Neither HTTPS, a private/MEV label, nor a successful simulation establishes it.
5. Confirm the primary and every approved Monero recovery relay pass the automatic
   [witness-data suitability checks](#required-monero-rpc-behavior-pow-hashes). Each must be honest,
   independently hosted, mainnet, synchronized, and within the configured tip skew. Primary failure
   creates a [persistent bidding halt](BIDDING_HALTS.md); relay failure temporarily rejects new
   bids. Already committed swaps continue through qualified recovery providers.
   Follow the [host DNS setup](FRESH_DEPLOYMENT.md#configure-and-check-dns) and check
   resolution for every configured Ethereum and Monero RPC hostname.
6. Confirm authenticated `monero-wallet-rpc` is loopback-only, has account zero open, and is fully
   refreshed. Independently derive and check the configured Ethereum signer and SP1 requester, and
   the wallet-reported account-zero primary address.
7. Confirm wallet unlocked balance, bidder ETH balance, prover balance, fee caps, and deadlines.
8. Verify the `[logging]` destination is owner-only, its filesystem and service journal have
   monitored retention/capacity, and the operator inspects `error`/`warn` events and immutable
   deadlines. The agreed deployment uses local monitoring; external notifications are optional.
   Keep the early-deployment `debug` level unless an approved incident policy says otherwise.
9. Verify the sibling `<state filename>.artifacts` path is either absent or a real directory, never
   a symlink. Keep configuration, state, signer/requester keys, wallet password, reviewed ELF, logs,
   and unrelated exports outside it. Artifact-producing diagnostic commands accept only a swap ID
   and use the same deterministic destinations as `run`.
10. For a new deployment only, run `chainjump-solver --config <path> init-state` once. This
    creates and syncs the initial checkpoint without network access and refuses any existing
    state path. Never use it to recover a lost checkpoint. Service restarts must use the existing
    state and must not invoke initialization.
11. Start the solver through its systemd unit or use `run` for a foreground installation.
   The runner executes the mandatory preflight immediately before signing the bid. Use the
   `preflight` command separately only with the runner stopped. It makes no transactions but can
   persist a detected primary-Monero failure in the existing state file.

## Wallet funding and withdrawals

### Withdraw earned ETH

Settlement pays the solver's Ethereum signer directly. On the solver host, run
these steps from the service's working directory with its usual user and
configuration. The paths below match the fresh deployment guide.

1. Let outstanding swaps, recovery and any Monero output split finish. Stop the
   solver and check its saved state again before spending. Use the actual
   `storage.state_file` for your installation.

   ```sh
   sudo systemctl stop chainjump-solver.service
   jq -e '(.swaps == {}) and has("output_rebalance") and (.output_rebalance == null)' state/solver-state.json
   jq '.next_evm_nonce' state/solver-state.json
   ```

   The first check must print `true`. If work remains, restart the service to
   finish it and repeat this step. Keep the runner stopped through reconciliation.
   Check that `./target/release/chainjump-solver --help` lists `record-withdrawal`.
   The pinned November rehearsal build predates this command. For that installation,
   update the solver checkout to a revision with the command and rebuild with
   `cargo build --release --locked -p chainjump-solver-sp1 --bins` before sending ETH.
2. Set `withdrawal_address` under `[ethereum]` in `config/solver.toml` to an
   Ethereum mainnet treasury address you control. Verify the address in your
   receiving wallet and run `./target/release/chainjump-solver --config config/solver.toml check-config`.
3. Use your Ethereum wallet tool to send **one plain native ETH transfer** from
   the solver signer to that address through your approved mainnet submission
   endpoint. Use a standard ETH transfer (legacy, access-list or EIP-1559)
   with a positive amount and empty data.
   Leave enough ETH for bid bonds, bid and settlement gas, and the withdrawal fee.
   The wallet's transaction nonce should match the saved next nonce. A fresh
   checkpoint shows `null` and uses the signer's confirmed account nonce as its
   starting point. Save the transaction hash.
4. Once the transfer reaches `ethereum.confirmations`, set `TX_HASH` to its full
   `0x`-prefixed hash and run the reconciliation command.

   ```sh
   ./target/release/chainjump-solver --config config/solver.toml record-withdrawal "$TX_HASH"
   ```

   The command checks the canonical receipt, sender, treasury, value, data, and
   nonce. It updates the saved next nonce only when this transaction accounts for
   exactly one outgoing transfer. Repeating the hash before the signer's next
   spend leaves the checkpoint untouched. For a missing or shallow receipt, wait
   and retry that hash. For a nonce or address mismatch, keep the service stopped
   and check the transaction and configuration. A confirmed reverted transfer
   also consumes its nonce. In that case the command reconciles the checkpoint
   and reports an error explaining that no ETH moved.
5. After reconciling the nonce, restart the service with its existing checkpoint.

   ```sh
   sudo systemctl start chainjump-solver.service
   ```

### Top up XMR

You can deposit native XMR while the solver runs. On the solver host, query its
authenticated wallet RPC for account zero's primary address and verify it against
the address recorded at setup. These examples use the deployment guide's URL and
username. Each command prompts for the RPC password.

```sh
curl --fail --silent --show-error --digest --user chainjump -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":"0","method":"get_address","params":{"account_index":0,"address_index":[0]}}' \
  http://127.0.0.1:18083/json_rpc | jq -er '.result.address // empty'
```

Send XMR from your wallet or exchange to that address. Check the credited and
unlocked balances with `get_balance`. The amounts are in atomic units (1 XMR = 10¹² atomic units).

```sh
curl --fail --silent --show-error --digest --user chainjump -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":"0","method":"get_balance","params":{"account_index":0}}' \
  http://127.0.0.1:18083/json_rpc | jq -e '.result // empty | {balance, unlocked_balance, blocks_to_unlock}'
```

Ordinary incoming outputs become spendable after ten confirmations, about twenty
minutes at the target interval. Allow for the bid amount and `monero.fee_reserve_xmr`.
The runner manages subsequent output splitting.

## Required Monero RPC behavior: PoW hashes

The primary at `monero.daemon_url` and every `monero.rebroadcast_daemon_urls` endpoint must
supply canonical block data and RandomX seed headers. The solver requests `fill_pow_hash=true`;
when `result.block_header.pow_hash` is absent or empty, it computes the hash locally with
`randomx_sp1::hash`. Restricted RPCs can therefore qualify. A nonempty RPC-supplied hash must
still contain exactly 64 unprefixed hexadecimal characters; malformed values are rejected.
Wallet RPC remains a separate authenticated loopback service.

Local hashing validates the block ID and seed header, then runs through `spawn_blocking`.
One shared lock serializes computations across swaps and providers, including when a waiter
is cancelled, limiting RandomX working memory to one approximately 256 MiB cache at a time.
A process-local FIFO retains 512 results keyed by block hash and seed hash; retries and
overlapping swaps reuse them, while changed block or seed hashes require new computation.
Each miss initializes RandomX anew; working-memory reuse is not implemented. Ordinary
block reads without requested PoW do not trigger hashing. Allow roughly three seconds per
uncached block on the measured host, with actual timing dependent on hardware and load.

HTTPS wallet daemon selection first verifies a fresh TLS connection's chain and hostname using
`monero.wallet_daemon_ca_file`, then supplies the verified server certificate's SHA-256 fingerprint
to wallet RPC. The CA file defaults to `/etc/ssl/certs/ca-certificates.crt` and must be readable by
the solver. Each selection obtains a fresh fingerprint, including after certificate renewal.
Certificate verification remains enabled. Passing a root CA bundle directly to `set_daemon`
selects Monero's non-chain verification mode and can reject otherwise valid HTTPS providers.

On startup the solver generates an RSA-4096 client key and certificate for each qualified HTTPS
daemon. It stores the pairs in an owner-only directory beside the state file (for example,
`solver.json.wallet-tls/`) and reuses them across wallet and solver restarts. If the wallet
cannot read the files, it can still generate its own client credentials with the same server pin.

Startup runs full automatic qualification once on all configured providers.
Fresh-bid preflight reads the recorded qualification results and performs its existing fresh
synchronization and height checks. Bid, payment and recovery paths never launch full suitability
probes, and there is no periodic capability timer. Startup results are published together after
height comparison. An endpoint that fails startup qualification stays ineligible until a new
process performs startup checks. A failed ordinary primary RPC triggers failover immediately.
Ordinary reads try qualified fallbacks immediately. Witnesses stay on one endpoint per attempt;
failed witnesses and sends return to the existing recovery loop without a separate RPC cooldown.
An observed provider failure notifies concurrent requests using that endpoint, allowing queued
reads to follow rollover without accumulating another 30-second HTTP timeout for each swap.
Normal queueing behind successful requests does not cause a primary-failure halt.
If payment submission fails and the exact transaction cannot be observed, its selected endpoint is
retired even when reads work. The primary's failure halt is persisted, and the existing workflow
retries the same stored metadata through the wallet using a qualified relay, after fresh deadline
checks. An already-visible exact transaction resolves the attempt without another send.
Explicit operator acknowledgement
only updates durable state; the next startup must qualify all endpoints before new bids resume. After primary
failure, recovery uses qualified relays only, even if the primary returns or the solver restarts.
If every eligible relay is unavailable, existing swaps wait for relay recovery or operator intervention.

Standalone Monero diagnostic commands perform their initial qualification during client startup.
Payment polling and wallet-output maintenance keep their existing interval
(`monero.payment_poll_seconds`). Each full probe has a 30-second total timeout, including local
hashing and cache queueing. The probe checks synchronized non-bootstrap mainnet status,
tip/block/header consistency, a valid RPC-supplied or locally computed 32-byte PoW hash
meeting the reported difficulty, reconstructed block IDs, the RandomX seed header, complete miner
transaction bytes and their ID, and split/pruned normal-transaction data and its ID. It searches at
most ten earlier blocks if the tip has no normal transaction. Every configured provider must pass,
and their heights must agree within `maximum_tip_skew_blocks`, before new bids are allowed.

This is capability and data-consistency qualification, not Monero consensus verification or a
quorum. RPC-supplied PoW hashes are not locally recomputed. Approved recovery relays are trusted for data under the same
honest-provider assumption as the primary. Actual witnesses retain their transaction, block-link
and proof-predicate validation. A successful probe establishes current capability, not future
availability. Keep unrestricted RPCs private or access-controlled when operating your own.

A primary RPC error or failed qualification is durably latched before recovery selects a qualified
relay. Relays can finish existing commitments only; a recovered primary does not automatically
enable bids. Wallet daemon selection follows the qualified provider and is reapplied after wallet
restarts. See [BIDDING_HALTS.md](BIDDING_HALTS.md) for the complete persistent-halt list, status/log
signals, acknowledgement and the distinction from transient recovery holds.

## Logging and incident evidence

Both `chainjump-solver` and `chainjump-prover` initialize the same configured structured logger
before opening state or connecting clients. `check-config` is the exception: it remains a
side-effect-free local validation command and does not create a log file. The recommended JSON/debug
mode emits UTC timestamp, severity, target, source file/line, thread identity, event name, message,
and typed fields. Important correlation keys include `swap_id`, `phase`, `action`, transaction and
request IDs, provider index/host, block number/hash, requester or EVM nonce, deadline, attempt
number, retry time, and `elapsed_ms`. Process start/completion/failure and panics bound the timeline;
a panic event includes a forced backtrace.

Debug intentionally captures public financial and operational metadata needed to reconstruct a
funds incident: exact bid/payment/bond/gas/proof amounts, balances and reserves, quote formula
intermediates, canonical anchors, provider selection, every durable state transition, ambiguity
marker, serialized gate wait, RPC method/status/body-size timing, rebroadcast result, and proof
candidate decision. Ethereum and Monero failures preserve the JSON-RPC error message and optional
error data. An HTTP failure or unexpected JSON response preserves the complete body accepted under
the 32 MiB RPC response limit. Invalid UTF-8 is represented as complete hexadecimal bytes rather
than being lossily decoded. `logging.redact_urls` is disabled by default, preserving complete
HTTP(S) locators, including any endpoint-identifying path/query and any credentials or signed tokens
inside it. Enable it to replace complete locators with `[redacted URL]`; its one-pass renderer remains
linear even for dense URL-like failure text. The solver does
not deliberately emit private keys, passwords, authentication headers, recipient addresses,
Monero key images or transaction secrets, raw/signed transactions, witness/proof or signed-request
contents, resource URLs, RPC request bodies, successful response bodies, or configured RPC URLs in
solver-authored fields. A provider or proxy controls its failure text and may echo request material
or complete URLs, however. Treat logs as
potentially containing sensitive transaction diagnostics as well as txids, public identities,
balances, amounts, provider hosts, local paths, and timing. Restrict both direct-file and
service-journal access to the solver operator and include them in the host's encrypted incident-data
policy.

Fresh installations use the [systemd deployment guide](FRESH_DEPLOYMENT.md): JSON/debug output goes
to stderr, `logging.file` is omitted, and both service units use `LogNamespace=chainjump`. The
[namespace policy](systemd/journald@chainjump.conf) keeps persistent, compressed journals with an
initial 5 GiB budget, 128 MiB rotation files, a 10 GiB free-space reserve and a one-second sync
interval. Adjust the budget for the host; active files make it approximate rather than an exact
quota. The namespace policy disables rate limiting and age-based expiry for early diagnostics;
older archived files still expire under space pressure. A noisy failure can therefore replace old
history quickly. Monitor namespace usage and free space, and export relevant windows promptly.
These limits exclude exports, state/artifacts, native Monero file logs and the default host journal.

Use the namespace explicitly when reading process output:

```sh
sudo journalctl --namespace=chainjump -u chainjump-solver.service --follow --output=cat
sudo journalctl --namespace=chainjump -u chainjump-wallet-rpc.service -b --no-pager
sudo journalctl --namespace=chainjump --disk-usage
```

Persistent journal files live under `/var/log/journal/<machine-id>.chainjump/`. Previously stored
entries remain readable across solver restarts and reboots, within the retention budget. A sudden
power loss can lose the unsynced tail; a one-second sync interval is not a zero-loss guarantee.
Maintain a separate copy of important incidents if evidence must survive disk failure. The solver's
state and artifacts remain the authority for workflow recovery.

For an incident, do not stop a committed swap merely to collect logs. Replace the path and UTC
window below, creating the export on storage with enough room outside the managed artifact
directory. The new directory and files are private to the invoking account. This exports both
services' retained process output, with metadata, while recovery continues:

```sh
umask 077
incident_dir=$(mktemp -d /path/to/private/chainjump-incident.XXXXXX)
sudo journalctl --namespace=chainjump --sync
sudo journalctl --namespace=chainjump --no-pager --output=export \
  --since '2026-09-25 12:00:00 UTC' --until '2026-09-25 14:00:00 UTC' \
  > "$incident_dir/chainjump.export"
sudo journalctl --namespace=chainjump --no-pager --output=json --all \
  --since '2026-09-25 12:00:00 UTC' --until '2026-09-25 14:00:00 UTC' \
  > "$incident_dir/chainjump.jsonl"
```

Check each command's exit status; do not treat a partial export as complete. The `.export` file uses
Journal Export Format for archival/import, while `.jsonl` contains journal records whose `MESSAGE`
field holds solver JSON or a message fragment. `--all` prevents JSON export from replacing fields
larger than 4,096 bytes with `null`. Native journal copies can be read offline with
`journalctl --directory=/path/to/copied-journal-directory`; adding `--verify` checks their
internal consistency, not whether every application event was captured. See the upstream
[journalctl reference](https://www.freedesktop.org/software/systemd/man/252/journalctl.html).

The policy keeps `LineMax=48K`: a large RPC error event can span several journal records. Preserve
`_STREAM_ID`, `_LINE_BREAK`, cursors and timestamps in exports. For an event split at `line-max`,
join consecutive `MESSAGE` fragments from that stream in journal order without inserting newlines
before parsing the solver JSON. Do not assume each record is a complete solver event, or use
`--output=cat` as the archival format. A retention or crash boundary may leave an incomplete event;
keep it as evidence instead of silently discarding a parse failure. The journal does not promote
JSON fields such as `level` and `swap_id` to native indexed fields, so retain all priorities for an
incident and filter the reconstructed solver events afterward. See the
[journal field reference](https://www.freedesktop.org/software/systemd/man/252/systemd.journal-fields.html).

Also preserve relevant service-manager and kernel entries from the default host journal for the
same UTC window: those are outside `chainjump`. Record binary/config hashes, service restart
history, host clock status and affected `swap_id` values, then preserve the owner-only state file
and managed artifacts separately. Directly invoked stopped-service diagnostics do not inherit the
systemd unit's capture; preserve their stderr separately when collecting evidence. Never edit
state based only on a log line, and redact evidence before sharing it outside the reviewed response
team.

If explicitly enabled, direct file output is synchronous, append-mode, and owner-only. Startup
rejects a missing or symlinked parent, a symlink/non-regular target, or an existing file accessible
by group/others. The
logger does not `fsync` each event and logs are not durable workflow state; a kernel or storage
failure can still lose the tail. It does not rotate, truncate, compress, or delete. A renamed file
continues receiving writes through the old open descriptor, so rotation requires a process restart.
The journal's budget does not apply to this file. Monitor capacity and rotate only after
all swaps are terminal and the solver is intentionally stopped; never overlap replacement
processes. Do not use copy-truncate rotation because it can lose or reorder the exact incident tail.

If an incident also has a direct file, preserve a read-only snapshot while recovery continues.
A copied log may end mid-event while the source is active, so copy it again after the swap reaches
a terminal phase.

## State phases

Normal progression is:

```text
[transient discovery/pricing/preflight] -> payment_preparing -> payment_prepared
  -> bid_broadcast -> bid_confirmed -> awarded -> payment_relayed -> payment_confirmed
  -> witness_built -> proof_submitting -> proof_requested -> proof_ready
  -> settlement_broadcast -> settled
```

`payment_preparing` contains the complete unrelayed transaction and a logical reservation for its
key images; every wallet freeze may not yet have been verified. `payment_prepared` means all freezes
were verified, but no EVM bid has been signed. A restart discards either uncommitted phase safely and
reconsiders the intent. Proof state retains the stdin URI, every fixed-nonce submission attempt, and
every matching request ID so the runner can reconcile a paid request whose response was lost.

The runner admits up to `policy.maximum_concurrent_swaps`; the example selects four. Existing
commitments all receive workers if the operator later lowers the limit. Committed swaps are selected
before transient auction candidates, then by earliest settlement deadline.

Discovery supplies each transient worker with the canonical creation block and derived auction-end
timestamp. It skips events whose emitted auction-end timestamp is at or before the selected chain
clock before fetching creation headers; expired history cannot trigger those reads after rejection
cache pruning. Live candidates still require a canonical creation-block hash and an event timestamp
matching the creation timestamp plus the deployed auction duration. Every retry selects one exact
canonical block, checks its timestamp before issuing
`getSwap`, and reads live state at that same block only when the auction remains open. A candidate
which never persisted a bid therefore exits and releases its worker slot at auction end even when the
user has already called `expire()` and deleted the live contract record.

Each admitted swap has an asynchronous worker. Shared-resource ordering prevents overlap in wallet
coin selection/freeze/relay, an ambiguous paid proof submission, or EVM nonce use; block, qualifying
PoW, and sleeps between known-proof polls remain concurrent. `awarded` payment relays are
earliest-deadline first
and outrank uncommitted reservation cleanup, wallet reconciliation, and fresh payment construction.
Timing admission reserves one common Monero/proof path plus one serialized EVM confirmation budget
per configured slot. The example's four-swap derived reserve is 3,420 seconds inside its
independently selected 7,200-second minimum window.

`policy.maximum_concurrent_swaps` is hard-capped at 16 because active SP1 status and
fulfilled-artifact download calls still share one client lock. Bounded decoding, proof generation,
and poll sleeps do not hold it. A candidate can hold it for ten seconds and a swap can retain three
candidates, producing a 480-second worst-case serialized polling round at the cap. The timing
formula does not add that bound once per swap. Treat 16 as containment of a known queueing limit,
leave the bound inside the deployment timing margin, and do not raise it without parallel SP1 read
clients plus a revised timing calculation.

Do not size the limit from aggregate unlocked balance. Before every bid, the wallet constructs the
exact unrelayed payment under a process-wide gate; the solver independently parses its input key
images, journals them, freezes them, and verifies the freezes. Every existing logical freeze is
replayed before later coin selection. Thus a single mature 10 XMR output may numerically cover two
4 XMR amounts, but the first candidate freezes it and the second transfer fails before its bid is
signed. The solver never counts its roughly 6 XMR change, which would be unavailable until inclusion
plus ten Monero blocks (roughly 20 target minutes). Fund account zero with enough independent mature
outputs for the configured exposure. Large payments may combine multiple free outputs; the solver
does not impose a per-output payment cap or partition funds into wallet accounts.
The `get_balance(strict = false)` preflight read still excludes height-zero pool spends, but the
solver does not rely on that aggregate value to distinguish independently spendable outputs.

`monero.output_target_count` controls automatic fragmentation, not exposure or bid sizing. The
example target is 100, and startup rejects values outside 1 through 120. The ceiling reserves
headroom below the approximate 140-input Monero transaction limit for the fixed 16-output split.
While confirmed unspent inventory is below the target, the runner periodically prepares one exact
`sweep_single` from the largest unlocked, unfrozen output to the wallet primary address with 16
outputs. It independently binds the one source, 16-output count, txid, fee, raw
bytes, and relay metadata, journals the exact transaction, freezes the source, and marks relay
authorization durably before invoking the wallet. Only one such transaction can be unresolved.
A successful split adds 15 outputs; algorithmic overshoot through target + 14 is normal when no
other inventory change intervenes. At the maximum target, maintenance alone therefore stops no
higher than 134.

All confirmed unspent outputs count, including the 16 locked replacements. The solver retains the
transaction only through inclusion plus one canonical successor and does not wait ten blocks to
run payments or to consider another mature source on a later poll. Payment preparation and awarded
relay take wallet priority, and every output other than the one split source remains available to
bids. A missing or too-small mature source, excess fee, wallet/daemon failure, or an unresolved
prior split causes a retry without entering recovery-only mode. The target cannot make an
underfunded wallet fill a bid and has no relationship to `policy.maximum_xmr`.

The durable reservation set, including an unresolved rebalance source, is authoritative over the
dedicated wallet's account-zero freeze flags. Startup first launches all committed recovery workers,
then performs a best-effort
reconciliation. Every fresh bid repeats reconciliation before its balance-gated preflight and again
immediately before coin selection. Each pass re-freezes missing active reservations, thaws frozen,
unspent outputs absent from that set, and calls wallet `store` if it changed anything. Startup
failure therefore cannot delay unrelated proof or settlement recovery, while fresh bidding fails
closed. Before deleting or clearing an unspent reservation, the solver thaws and verifies its inputs
and requires `store` to succeed. On failure it best-effort re-freezes the inputs and retains solver
ownership for retry. Upstream wallet storage uses its own cache-file guarantees; if the wallet cache
becomes unreadable, repair or restore the wallet before new bidding can resume.

All network clients are process-owned and created once at runner startup (the SP1 client set is
created once on first use). The public SP1 program key is embedded in the release binary,
loaded and validated before runner readiness, and logged as `sp1_program_key_loaded`.
No runtime key derivation or cache is needed, including after a crash restart.
Live program registration, quote, and funding checks remain unchanged.
Calls through the same client are serialized. A polling worker releases
that client before sleeping, so a swap waiting for a later Ethereum or Monero block, qualifying PoW,
or a proof result does not retain a client lock. Separate Ethereum providers and Monero relay
endpoints have separate locks.

Ethereum uses one read strategy for every phase. Before each logical operation it probes all
configured endpoints concurrently, rejects endpoints which fail, are on the wrong chain/runtime,
lack EIP-1898, have a host-time-stale/future head, and orders the remainder by block freshness. It
then runs the entire operation through one provider. Applicable state methods use the selected
head's `{blockHash, requireCanonical: true}` selector. A transport, HTTP, malformed-response, or
recognized endpoint-capacity failure discards partial results. Before a fallback can restart the
complete operation, it must return the originally selected block at its canonical height with the
same number, hash, timestamp, and base fee. All applicable state calls then retain the original
EIP-1898 hash; a lagging provider does not move the operation backward, and failure by every
fallback to serve that block fails closed. An `eth_call` execution revert is instead completed EVM
state. The solver decodes reviewed contract errors (including `SwapNotFound`), standard Solidity
reverts/panics, and provider-reported execution reverts, preserves the full RPC payload, and returns
the error without failover. A structured but ambiguous `eth_call` error uses the same pinned retry
path as other retryable provider failures. A completed response which disproves a durable anchor or
expected live state likewise fails closed. No workflow code holds a provider cohort and no
successful responses are voted across endpoints.

Transient new exposure adds one admission circuit breaker: responsive providers may not exceed
`ethereum.maximum_provider_block_skew` or report different hashes at the same height. An
unresponsive provider is unavailable, not a dissenting vote. Post-bid work does not use this gate.
Block-height and receipt waits probe all endpoints on every iteration, so a previously selected
provider which stalls is replaced as soon as another advances. Receipts are special because the RPC
has no EIP-1898 selector: null is non-authoritative, other healthy endpoints are tried, and a positive
receipt must match the exact transaction and a canonical block at configured depth. A timeout,
transport error, malformed result, or wrong numbered-block response while decoding or canonicalizing
that positive receipt is provider-scoped, and the poll immediately tries the next candidate. A
parsed transaction mismatch, insufficient depth, or canonical-hash mismatch remains fail-closed and
cannot be hidden by an older provider. Log scans use one provider and require their fixed end-block
hash to remain unchanged around the request. An anchor confirmation poll checks required depth and
anchor identity in one provider operation; the final live-state recheck before irreversible work
requires the same depth again. Configuration requires at least two confirmations, so no receipt or
post-auction, deadline, or terminal anchor is accepted while its block is still the replaceable
current tip under the supported reorganization model.

Read selection never changes transaction identity or propagation. Bid and settlement bytes are
signed and persisted before their first send, and every initial or recovery broadcast offers those
same bytes to every configured provider. At least one acceptance or exact-hash retrieval is enough.

Once a bid is signed, estimated processing/proof durations no longer gate progress. The dedicated
`policy.minimum_seconds_before_payment` cutoff gates pre-bid payment reservation and the first relay
attempt; with the example value, exactly 600 seconds remaining is accepted and 599 is rejected.
Below the cutoff the solver preserves the record, stops all new bidding through its recovery hold,
and refuses to risk XMR even though the bond may be lost. Before the first relay RPC, it durably
records that relay may have started. That ambiguous marker bypasses the cutoff after a crash because
XMR may already have been broadcast; recovery resends/reconciles only the exact stored transaction
until the actual deadline. Once XMR is durably relayed, payment confirmation, proof
submission/recovery, and settlement signing likewise continue until the freshest healthy exact-block
snapshot reaches the immutable intent `deadlineTimestamp`. Dependency, identity, proof-validity, and
canonical-chain checks still fail closed and retry.

A pending bid retains its exact frozen Monero inputs and its aggregate ETH/PROVE admission
reservation. Once the canonical award check establishes that it lost, the unspent inputs are durably
thawed before the swap becomes `expired`. Once inclusion is verified, the inputs are already spent,
so the solver immediately records `payment_confirmed` and does not make witness/proof/settlement
depend on thaw, wallet `store`, or later wallet synchronization. On restart, `confirm_payment`
returns the durable inclusion height before any daemon or wallet RPC; witness construction then
reads only the trusted daemon data it actually needs. A stale frozen bit on that spent input cannot
reduce usable capacity. A possibly relayed but unconfirmed terminal transaction stays frozen and
preserved in state; new bids halt rather than risk reusing it. The runner does not infer nonrelay
from later absence and never thaws those inputs automatically.

## Operating modes

See [BIDDING_HALTS.md](BIDDING_HALTS.md) for the authoritative list of deliberate persistent halts,
operator acknowledgement and monitoring. A systemd restart does not clear either latch.

- Normal: no recovery hold exists. Healthy discovered intents may be priced and bid while committed
  workers advance. Output maintenance may be pending, pooled, confirmed-but-locked, or retrying;
  none of those states disables bid admission.
- Recovery-only: any committed worker error sets `recoveryRequired: true` in durable status. All
  new bids stop, but every committed worker continues retrying. A restart conservatively re-arms
  only phases which may have been interrupted inside an ambiguous prover-submission or EVM
  operation. Uncommitted payment reservations are discarded; ordinary auction, confirmation,
  qualifying-PoW, and known-proof waits resume without creating a recovery hold. A cleanup RPC,
  thaw, verification, or wallet-store failure remains in its owning worker rather than stopping the
  supervisor, and the cleanup yields wallet priority to any `awarded` payment. A persisted error hold
  clears automatically when that swap makes progress.
- Bond-loss halt: a canonically confirmed deadline with this signer still winning, or a
  confirmed `SwapExpired` event whose final accepted bid belongs to this signer, records durable
  `bondLosses` evidence. All new bids remain disabled across restarts and successful work; existing
  commitments continue. Nothing clears the halt automatically. Preserve the state file and
  investigate the recorded swap, block, transaction (when present), and dependencies. Only after a
  fix, stop the runner and explicitly acknowledge each exact loss with `resume-bidding`. Status
  reports the active latch as `newBiddingHaltedForBondLoss`.
- Primary Monero failure halt: new bids remain disabled across restarts until explicit
  `resume-bidding --acknowledge-monero-rpc-failure` records acknowledgement. The next startup
  must qualify every configured endpoint before bidding resumes. Qualified relays finish existing work; status reports
  `newBiddingHaltedForMoneroRpcFailure` and `moneroRpcFailure`.
- Fatal: state decoding, permissions, trust-domain, signed-transaction, or nonce invariants cannot
  be established; a post-replacement directory sync exhausts its retries and poisons the shared
  state store; or a worker panics. The process exits and systemd may restart it. Inspect the
  local error and restart-loop events; the supplied units send no notifications. Do not
  edit state to make it start; preserve the replaced snapshot, inspect the storage error, and
  correct the durability or trust boundary.

The state file uses one strict schema. Completed records are removed only after any signed EVM nonce
has a canonical receipt, every Monero reservation is released, every ambiguous prover invocation is
resolved or expired, and deletion of every known artifact is directory-durable; bond-loss evidence
remains durable. The next EVM nonce is stored separately from swap history. Saves and opens enforce
a 16 MiB limit; a failed save leaves the preceding valid file and shared in-memory snapshot unchanged
only when failure occurs before atomic replacement.
The parent directory is opened before rename and its post-rename sync is attempted three times. If
all attempts fail, the state path and process snapshot both retain the new state, every subsequent
state session is rejected, and the runner stops. Before trusting the first existing component found
in the state-directory traversal, startup synchronizes its containing directory. This repairs a
prior process death or exhausted sync after `mkdir` but before the parent entry became durable.
Startup then creates one missing component at a time and synchronizes its containing directory
before descending into it, followed by a sync of the final directory before loading state. A
supervisor restart therefore proceeds only once every required namespace and directory durability
operation succeeds. Alert on `state_persist_durability_uncertain` and preserve both the log and state
file for investigation.

The autonomous runner writes sensitive files below `<state-file>.artifacts/`. Before decoding a
fulfilled response, it atomically saves the bounded bytes at a path containing both the swap ID and
request ID. Restart prefers this recovery copy, repeats shape/public-values/vkey/Groth16/route
verification, and regenerates the final files. On terminal completion it removes only that
swap's derived witness, SDK proof, EVM proof, known request-specific recovery paths, and their exact
partials. After unlinking, it syncs the artifact directory and leaves it in place, even when empty.
The terminal record is forgotten only after deletion is durable; otherwise it remains scheduled
recovery work and startup defers the failed cleanup to a retrying worker. A retry still syncs the
directory when an earlier attempt already removed the files.
Each artifact is first written owner-only to its exact `.partial` path, synced, and then atomically
replaces the final path. A retry removes only that exact stale partial file. State loading requires
recorded artifact paths to match the paths derived from the state filename and swap ID. Every writer
and cleanup operation uses that same layout. The solver exclusively manages this directory; do not
move or link its files externally. Configuration loading reserves the managed directory against all
configured operational files and the loaded configuration itself. It does not scan unknown filesystem
entries to infer orphan ownership, evict oldest files, or delete unknown files. Before fresh exposure it sums regular files in this
directory. At or above `storage.maximum_artifact_storage_mib`, new bidding stops while committed
recovery continues.

The default example is 1,024 MiB. Set it above the measured worst-case combined artifacts for every
simultaneously active swap, including up to three bounded proof-response recovery copies per swap,
and leave additional filesystem headroom. Keep diagnostic output outside
the runner directory; unknown files placed there count toward admission but are never deleted.

For automatic restart, the service must run the same `run` command with the same configuration,
state file, keys, artifact directory, wallet account, and OS user. Prefer absolute paths. If any
configured path is relative, set a fixed systemd `WorkingDirectory`. Put the persistent filesystem
mount ahead of the service and do not allow an old and replacement solver process to overlap. A
short host restart then resumes every durable active swap automatically; elapsed chain time still
counts against each immutable settlement deadline.

Normal state opens reject a missing checkpoint before creating directories. `run` opens and
validates state before initializing network clients, so a missing checkpoint cannot reach
wallet reservation reconciliation. `init-state` is a separate offline setup command; it uses
a no-overwrite publication of a fully synced snapshot, then syncs the containing directory.
If initial directory synchronization fails, preserve the created checkpoint and repair storage;
do not remove it merely to repeat initialization.

Pricing, exchange, preflight, and pre-bid prover-readiness failures are candidate-admission
failures, not fatal process failures. They stop exposure without delaying a won swap. Conversely,
post-bid provider, wallet, prover, and broadcast errors must be repaired while the runner keeps
retrying; terminating at those phases can lose the bond, payment, or proving credit.

## Award finality and reorganizations

Fresh-bid discovery tolerates a reorganization of the currently observed tip only. The worker may
price, preflight, and reserve an exact unrelayed Monero transaction from an intent in block `N`, but
it does not sign the bid until a fresh exact-block operation shows that `N + 1` exists, block `N`
still has the originally observed hash, and the complete live intent still equals the preparation snapshot.
Failure releases the uncommitted Monero reservation. This relies on the explicit deployment
assumption that a block is immutable after one canonical successor; reorganizations replacing two
or more blocks are unsupported. The stopped-service `bid` command can only resume an already signed
bid and cannot create a fresh bid without discovery metadata.

The award step records the number and hash of the canonical block first observed at or after the
auction-end timestamp, waits until that exact block has the configured confirmation depth, and then
checks the live winner and bid-time snapshot. Re-running it revalidates that anchor. The relay path
does the same check immediately before sending the prepared Monero transaction. The enforced
two-block minimum observes at least one successor before either check may authorize relay.

If the anchor hash is no longer canonical, stop. Do not edit the state file or relay wallet metadata.
Reconcile the old and new chains operationally before changing providers. Durable block-hash anchors
still reject a provider whose view no longer contains the recorded canonical block. Changing the
configured confirmation count during an active swap is also
rejected because it would change the recorded finality policy.

## Fail-closed boundaries

Only a boundary with no durable bid commitment can stop indefinitely without risking solver funds.
Pricing health is therefore deliberately absent after a bid becomes durable.

| Boundary | Safe to stop without capital loss? | Required behavior |
| --- | --- | --- |
| Transient intent discovery, pricing, and preflight | Yes | Refuse to sign a bid; retry while continuing all committed swaps. |
| `payment_preparing` and `payment_prepared` | Yes | No bid exists. Thaw every recorded input, remove the uncommitted record, and rerun pricing/preflight before considering the intent again. Cleanup errors retry in this worker and yield wallet priority to awarded relays. |
| `bid_broadcast` and `bid_confirmed` | No | Rebroadcast the exact raw bid and resolve the canonical auction result; it may already have consumed nonce/gas or won. |
| `awarded` | No | Revalidate the award and relay only the pre-bid reserved transaction while at least `minimum_seconds_before_payment` remains. Below it, preserve the record but do not start sending XMR; accept the possible bond loss and keep all new bidding halted. A durable relay-attempt marker means XMR may already be sent and therefore recovers against only the actual deadline. |
| `payment_relayed` through `witness_built` | No | Confirm the payment and build the witness; XMR has already left or is irrevocably committed. |
| `proof_submitting`, `proof_requested`, and `proof_ready` | No | Recover/finish the paid proof and proceed to settlement; stopping can lose both XMR and bond. |
| `settlement_broadcast` | No | Rebroadcast and confirm the exact signed settlement until terminal state. |
| `settled` or `expired` | Usually | No further contract action is possible. The terminal record remains automated recovery work until nonce/prover/reservation handling and crash-durable artifact cleanup finish. A possibly relayed payment remains reserved because absence cannot prove it will never be rebroadcast; exceptional release is a stopped-service operator decision described below. An unacknowledged `expired` winning swap retains the separate global bond-loss halt. |

`settled` has two durable origins. For a local origin, the stored raw transaction and its consumed
solver nonce remain authoritative. For an external origin, the runner first confirms and refetches
the exact canonical `SwapSettled` event and confirms that this solver was the final winner. It stores
the external transaction hash, block number, block hash, and proof-bearing txid without overwriting
the solver's prepared Monero txid or copying external bytes into local nonce fields. A matching event
txid proves the prepared payment was included and releases its spent-input reservation. If the txids
differ, settlement is still terminal: an unrelayed prepared payment is thawed, while a durable
may-have-relayed payment remains reserved and is independently propagated and confirmed by its exact
local txid. That terminal reservation has a cleanup worker but does not consume a fresh-exposure slot
or activate the global recovery hold. A previously signed local settlement is broadcast and confirmed
to consume its nonce before the external terminal transition. An unresolved proof-request tombstone
continues recovery after either origin.

Integrity failures after a commitment still fail closed against unsafe new actions—for example, the
solver will not relay under a divergent award or submit an invalid proof. Those are not safe pause
points: alert and repair the dependency while the runner keeps retrying within the deadline. The
pre-payment time cutoff is the deliberate exception: after it is crossed, retrying must never
initiate XMR relay. It does not apply once a relay call may already have started or to an
already-relayed payment.

## Interrupted pre-bid payment reservation

Do not delete or edit state. The running solver retries this phase itself. After a process or host
restart, resume the entire workflow with the same normal command:

```bash
chainjump-solver --config config/solver.toml run
```

If the process dies before the wallet response is journaled, no bid or logical freeze exists. The
`do_not_relay` transaction was never broadcast and can be forgotten. If the response is journaled,
state contains its txid, metadata, raw bytes, `OutProofV2`, and exact independently parsed key
images before the first wallet freeze. `payment_preparing` may therefore mean only some freezes
completed; `payment_prepared` means all were verified.

On restart, because neither phase has a signed EVM bid, the runner acquires the wallet gate, thaws
and verifies every recorded key image, removes the record, and returns the intent to fresh pricing
and preflight. A crash after wallet thaw but before state deletion is safe: state still claims the
reservation, so those key images are frozen again before any other coin selection or are thawed by
the repeated cleanup. If thaw, verification, or wallet `store` fails, this worker retries without
terminating other swap workers. Any committed `awarded` relay takes the wallet turn first. A new
transaction may choose different inputs, decoys, fee, or txid.

Once `bid_broadcast` is durable, recovery never replaces the payment bound to that bid. Relay uses
only the stored metadata/bytes. Confirmation uses the stored `OutProofV2`, so a restart or
wallet-file rollback does not depend on outgoing wallet history or an unflushed transaction-key
cache.

## Stalled payment propagation

Here the trusted daemon means the selected qualified primary or recovery relay. Selection of a
recovery relay requires the persistent primary-failure bidding halt described above.

The relay step records the trusted Monero tip before its first wallet relay attempt. Every
confirmation poll observes the exact txid through that trusted daemon before invoking wallet proof
verification. A well-formed missing observation skips the wallet call and remains eligible for
recovery. At the first poll where the transaction is still not included and the trusted tip is at
least two blocks beyond that recorded tip, the solver:

1. checks the trusted daemon once more for the exact transaction;
2. if it is absent, checks the freshest healthy EVM timestamp and sends the stored `tx_blob`
   directly to that trusted daemon with the official `send_raw_transaction` endpoint;
3. sends the same bytes to every URL in `monero.rebroadcast_daemon_urls`, checking the freshest
   healthy EVM timestamp immediately before each individual relay call; and
4. requires at least one clear remote acceptance before recording the first accepting URL and
   trusted tip.

The confirmation loop also checks the immutable settlement deadline before entering this recovery
path. Reaching the deadline fails closed without propagating the stalled transaction to the trusted
daemon or any additional remote daemon.

It never constructs, signs, fee-bumps, or sends a different transaction. One configured remote's
clear acceptance durably completes propagation without establishing inclusion. The attempt is then
not repeated; a crash or lost response before that record may resend the
same immutable bytes safely.
These nodes also serve as qualified recovery data sources after primary failure, with all new bids
persistently halted. A selected recovery daemon supplies chain data and wallet connectivity for
existing commitments only. The manual terminal-payment command retains its original-primary and
all-relay checks; a relay sighting vetoes thaw and absence alone cannot authorize it.

## Minimum payment height

Preflight accepts `minPaymentHeight` only when it is no greater than `trusted_tip + 1` and no more
stale than the configured lag bound. A payment can be included at exactly `tip + 1`, so this boundary
does not require waiting. Pre-bid reservation and relay repeat the check. There is no wait or retry path for
anything higher: reject the intent before bidding. If this check fails after an award, stop and
reconcile daemon state or a possible Monero reorganization; do not relay wallet metadata manually.

## Interrupted proof submission

No operator command is required. The runner registers the reviewed program and uploads the exact
stdin before the paid boundary. It acquires the shared one-shot client before selecting the local
start and deadline, signs while retaining that client, durably appends the exact request and then its
invocation marker, and immediately sends those bytes without releasing the client. Expiry while
queued therefore leaves a prepared, provably unsent attempt. The SP1 SDK 6.10.0 high-level request
method is not used because it retries for 120 seconds and fetches a fresh nonce inside each retry.

The witness is uploaded as public stdin to Succinct, while each new signed request restricts bidding
to `[proof].prover_whitelist`. The example list is the reviewed six-prover active pool and is an explicit
operator trust boundary. This is not a confidentiality property that the Chainjump protocol can
enforce; the whitelist controls auction eligibility, not access to a public artifact. Already-signed
requests retain and recover their exact original whitelist.

After a lost response, recovery filters requester history by the exact stdin URI, Succinct Network
program hash (distinct from the BN254-compressed EVM vkey), Groth16 mode, creation window, the
current release's fixed cycle/PGU pair, auction period, and the transaction's requester nonce.
Requests signed with earlier limits or an empty prover whitelist are unsupported. Recovery records
every match rather than rejecting duplicates. Every fulfilled candidate is downloaded and checked
for exact public values, Groth16 route, and local proof validity. A failed download or validation
uses the same bounded retry policy; other candidates continue.
`chainjump-prover adopt-request` remains a last-resort diagnostic override, not normal recovery.
The solver does not use the SDK's unbounded artifact download. Status RPC plus streamed artifact body
have one ten-second timeout and retain the shared client lock; bounded bincode decoding has a separate
ten-second timeout outside that lock. The body and decoder are both capped at 8 MiB. Missing URI,
transport/stream failure, timeout, decoder-task failure, malformed proof, public-values mismatch,
and cryptographic verification failure all increment the same retry counter. Unusable saved or
freshly downloaded files are discarded before a fresh download is retried. Declared or streamed
size violations use that policy too, with the body discarded at the 8 MiB boundary. Before local
verification, the solver requires the pinned SP1 version, numerically parses and normalizes five
decimal public inputs of at most 78 encoded bytes each, and requires exactly 704 hexadecimal
encoded-proof characters, then strips the unused raw
development proof. It accepts a bounded trailing bincode suffix and alternate numeric spellings such
as leading zeros, matching the pinned SDK. Durable retry delays are 2, 4, and 8 seconds, then 30 seconds
until the immutable settlement deadline. After the
quick budget, another paid attempt may proceed while the old candidate remains eligible for slow
recovery. Production startup rejects `SP1_CIRCUIT_MODE=dev`.

Every attempt first persists exact signed protobuf bytes in `prepared` state. Immediately before an
RPC invocation it becomes `ambiguous`; recovery may retransmit only those same bytes after 30 seconds
if history is empty and the nonce has not advanced. An unchanged nonce never proves that an earlier
handler cannot commit. An ambiguous attempt remains retained, history-matchable, and counted against
the three-attempt cap. No replacement for that swap is allowed before its original request deadline.
An advanced nonce releases the requester gate for other work but does not reclassify or delete the
ambiguous attempt. Only a request which remained `prepared` and was therefore provably never invoked
can become `definitely_not_sent` and be replaced without consuming the paid quota. Old requests are
not canceled; a late valid proof can still win the local race. Only one unresolved invocation exists
in the requester domain, while known request IDs are polled concurrently. Different swaps are polled
only when recovering pre-existing commitments.

Known candidates are polled before recovery waits or replays an ambiguous replacement. If an older
candidate verifies, settlement proceeds immediately without clearing the replacement's requester
tombstone. A prepared replacement is retired as definitely unsent. An invoked replacement remains
durable and blocks reuse of the dedicated requester until history identifies it, the requester nonce
advances, or its signed deadline expires. Fresh bidding pauses during that ambiguity while existing
commitments continue. Terminal cleanup retains the swap record until resolution and never replays an
obsolete replacement after settlement.

The stdin and proof artifact URI limit is 4 KiB, the request domain is exactly 32 bytes, and a signed
request is at most 8 KiB before hex encoding. State validation repeats the URI, domain, fixed-width
field, and signed-request bounds on every load and save.

Three configured request-timeout windows plus at least 60 seconds for local work must fit inside
`proof_latency_seconds`; the example reserves 1,860 seconds total for three possible 600-second
windows and local verification. The auction timeout must fit within one request timeout. Re-measure
current cycle and PGU requirements before funding the requester.

The same requester/program/quote path is checked live immediately before every new autonomous bid.
The slow read never holds the state mutex. A process-local Ethereum async gate then refreshes
the balance and revalidates aggregate admission, requiring it to cover three configured maximum
request costs for the new bid and every existing swap which can still need a proof, plus
`proof.requester_balance_cushion_prove`. The cushion must be at
least one additional `proof.maximum_total_cost_prove` request. The price cap is configured as an
exact nominal decimal in `proof.maximum_price_per_billion_pgu_prove`; internal SP1 base units are
not operator inputs. The RPC's `max_price_per_pgu` is a suggested default maximum, not a
mandatory minimum: the explicit operator cap may be lower and is never automatically raised.
That situation emits a warning because the auction may find no taker. Nonzero tick alignment,
the separate market-price check, the quoted base fee, the hard total-cost limit, and aggregate
requester reservations remain enforced. No
cached readiness result can authorize exposure. The irreversible request signs the exact base fee
and per-PGU cap which passed the total-cost check instead of allowing the SDK to refresh either
value. These are
logical reservations derived from durable phases; SP1 does not lock funds for requests which have
not yet been submitted. The guarantee therefore assumes the requester key and balance have no
external user. A submitted request is conservatively counted until its locally verified proof is
durable, even if its cost has already left the live balance. This may block harmless new bids, but it
cannot underreserve them. This reduces—but cannot eliminate—the risk that prover availability or
market pricing changes after an auction commitment. After a bid, prover failure is retried and never
used as a reason to abandon settlement.

## EVM ambiguity

The raw transaction and its Keccak hash are already in state. Every retry offers those identical
bytes only to the configured `ethereum.submission_rpc_urls`. At least one acceptance or exact-hash
lookup is required to record a writer acknowledgement, but not to check canonical receipts. A
transaction may already be mined while every private writer rejects replay (for example, `nonce
too low`) and returns no transaction or fails its lookup. Bid recovery, settlement recovery, and
terminal nonce cleanup log the broadcast failure and still check the configured read providers.
An unacknowledged broadcast gets one receipt-read pass; if no valid receipt is found, recovery
returns for the normal worker retry instead of waiting out the receipt timeout before retrying
delivery. Acknowledged submissions keep the normal receipt polling behavior.
Only a receipt matching the durable hash at the configured depth and canonical block consumes the
nonce; errors or account-nonce observations alone do not. Reverted receipts consume the nonce but
do not turn failed calls into successful bids or settlements. Failed bid broadcasts never create
an acknowledgement or clear an earlier one. The running solver retries automatically, and
restarting `run` does the same. A receipt timeout does not authorize replacing the signed payload,
reusing its nonce, public rebroadcast, or deleting the durable transaction.

If an auction becomes canonically terminal while its durable bid is still only `bid_broadcast`, the
runner does not discard that transaction or release its nonce. It rebroadcasts the exact bytes and
waits for a canonical receipt. The call may revert because the auction is closed; that receipt is
accepted only as proof that the nonce was consumed, after which the swap may become terminal.

The Ethereum signer is a dedicated nonce domain. State validates every raw envelope's recovered
signer, chain, contract, calldata, hash, and contiguous nonce sequence. The first transaction in a
new state domain uses the confirmed account nonce at the exact block used for call simulation.
After that, the durable local high-water mark assigns each nonce; provider mempools may legitimately
differ and are not polled for agreement. For a manual treasury transfer, follow
[the stopped-solver withdrawal procedure](#withdraw-earned-eth). It verifies one
confirmed transaction before advancing the checkpoint. Investigate any other
external use with the runner stopped.

### Required RPC behavior: revert inclusion

Every configured private submission path must admit and deliver otherwise valid, sufficiently
funded transactions even when their EVM execution reverts. "Revert protection" which rejects,
filters, or drops such transactions is incompatible with the current solver. This requirement is
separate from MEV protection: the required combination is **private delivery without revert
filtering**, with canonical inclusion inside `ethereum.receipt_timeout_seconds` at the configured
fee caps and confirmation depth. It does not require acceptance of malformed, underfunded, or
otherwise invalid transactions.

A losing bid explains the failure mode:

1. A pre-signing `eth_call` succeeds and the solver durably signs a bid at nonce `n`. Before its
   inclusion, another solver's higher bid lands first, making the original call revert with `BidTooLow`.
2. A revert-filtering relay may never include the original transaction. An RPC acknowledgement,
   pending-hash lookup, or rejected simulation is not a receipt and does not consume nonce `n`.
3. Recovery rebroadcasts those exact bytes and waits for their canonical receipt, even after the
   auction becomes terminal. The solver has no same-nonce cancellation, fee bump, or alternative
   payload. Restarting or increasing the receipt timeout cannot make a permanently filtered
   transaction consume its nonce.
4. Lower pending nonces have recovery priority, and later nonces cannot execute on-chain before
   nonce `n` is consumed, even if later bids were already acknowledged and pipelined. This can
   prevent other swaps' settlements from landing before their deadlines after XMR has already
   been paid, putting both those payments and their bonds at risk.

An included reverted transaction instead produces a status-0 receipt, pays gas, and consumes the
nonce. After the configured canonical confirmation checks, recovery records that nonce as consumed
and can continue; it does not treat the failed call as a successful bid or settlement. Fresh-bid
simulation reverts still fail closed. The endpoint requirement covers inclusion of already-signed
transactions, not removal of those pre-signing checks. Simulations cannot rule out later state
changes or enforce the provider's submission policy.

Before approving an endpoint, record its revert-inclusion policy and qualify its actual private
delivery route independently. Use a separate, minimally funded test account, **never the active
solver EOA**, with approved gas limits and the intended fee caps/confirmation budget. Submit an
always-reverting probe and a deterministic probe which succeeds at the checked head but reverts
in a later inclusion block. Avoid relying on gas estimation for an intentionally reverting probe.
Verify actual EVM reverts rather than out-of-gas failures, canonical status-0 receipts, nonce
advancement, and a subsequent valid transaction. Send each probe's signed bytes only through its
designated submission endpoint; fanout or public rebroadcast would invalidate qualification of
that individual route. Retain endpoint identity without credentials, hashes, receipts, fee settings,
and submission/inclusion timings; return unused test funds once all nonces are reconciled.

Qualify privacy independently, including confidential simulations and initial/repeated raw
submission with no public fallback. A revert-inclusion test does not prove MEV protection or a
permanent inclusion guarantee. Recheck after changing providers, delivery routes, or filtering
settings. An endpoint which filters reverts is unsupported until its private delivery behavior is
changed or the solver gains a separately designed, durable same-nonce replacement protocol. Do not
erase a stuck record or manually consume the dedicated solver nonce to bypass this requirement.

## Deadline loss

At `block.timestamp >= deadlineTimestamp`, settlement is invalid. Do not spend proving credits for
a proof that cannot be included. The contract's permissionless `expire` path transfers the
principal and bond to the user; the solver has no recovery claim.

The runner treats the bond as lost as soon as an exact deadline block from the freshest healthy
provider reaches the configured confirmation depth while the configured signer remains the live
winner. It also reconstructs deleted swap state from fresh `SwapExpired` and `BestBidChanged` logs,
waits for the terminal block's confirmation depth, and compares the final bidder with the configured
signer. Either form of evidence is written atomically with the swap's terminal state. The resulting
bid halt is separate from `recoveryRequired`, is reported by `status`, survives restart, and cannot
be cleared by later successful recovery.

## Terminal payment relay ambiguity

If the first wallet relay RPC was interrupted after its durable may-have-relayed marker, the exact
signed transaction may have escaped even though the solver never learned its height. Once that swap
is `expired`, the contract cannot be settled and the autonomous runner deliberately retains the
payment inputs. It does not turn later daemon absence into an automatic thaw: an unqueried Monero
peer may keep and rebroadcast the transaction after those inputs have been reused.

Stop the runner under the one-process operating rule. Inspect the exact terminal payment first:

```bash
chainjump-solver --config config/solver.toml \
  recover-terminal-payment 0xSWAP_ID
```

The command accepts only an `expired` record with reserved inputs, a relay-attempt marker, no
payment height, and raw bytes whose txid, fee, and input key images match durable state. It validates
the trusted daemon's current tip and looks up that exact txid. A trusted canonical inclusion records
the height and clears the now-spent logical reservation without wallet thaw. A trusted mempool
sighting retains the reservation. If the trusted daemon reports absence, the command requires every
configured relay to have reached the durable relay marker, answer from within
`maximum_tip_skew_blocks` of the trusted tip, and report on that same txid; any sighting retains the
reservation. Unavailability, malformed data, a pre-marker height, or excessive skew fails closed.
Even unanimous absence returns `absent_reservation_retained` and changes nothing.

After investigating the relay incident, waiting an operator-chosen quarantine period, and accepting
that configured-daemon absence cannot cover an unqueried peer, the operator may authorize release:

```bash
chainjump-solver --config config/solver.toml \
  recover-terminal-payment 0xSWAP_ID \
  --abandon 0xEXACT_DURABLE_PAYMENT_TXID \
  --acknowledge-delayed-rebroadcast-risk
```

Both options are mandatory and the supplied txid must equal the durable payment. In addition to the
checks above, every exact input key image must currently be unspent at the trusted daemon. The
command repeats the trusted exact-transaction lookup immediately before release. It then thaws and
verifies every input and persists the wallet cache before atomically clearing the logical
reservation. A wallet error retains solver ownership and attempts to restore the freezes; a crash
after wallet persistence but before state persistence is repaired by normal reservation
reconciliation on restart.

This command is intentionally operator-authorized and is never scheduled by `run`. Its JSON report
records the txid, outcome, checked relay count, whether inputs were released, whether delayed
rebroadcast risk was acknowledged, and whether other state still blocks bidding. Preserve that
report with the incident record. Payment release is separate from bond-loss acknowledgement: if the
swap also recorded a bond loss, fix that cause and use `resume-bidding` separately.

## Resuming bidding after an investigated loss

Do not delete the loss, edit the JSON state, or initialize a new state file. Those actions discard
the evidence and can also discard nonce, payment, and proof recovery history. First investigate the
recorded block and transaction, correct the root cause, and let every other committed swap continue
to a terminal state. Then stop the autonomous runner and inspect the exact loss:

```bash
chainjump-solver --config config/solver.toml status 0xSWAP_ID
```

With the runner stopped, acknowledge that one loss:

```bash
chainjump-solver --config config/solver.toml \
  resume-bidding --acknowledge-loss 0xSWAP_ID
```

The one-process deployment rule requires the runner to remain stopped for this command. It requires
an exact recorded loss, atomically adds `acknowledged_at_unix_seconds`, and never removes or changes
the canonical evidence. Repeating it is idempotent and retains the first timestamp. If multiple
losses are recorded, run it once for each swap; its JSON report keeps `bondLossHaltActive: true`
until none remain. `newBiddingAllowed` can still be false if a committed-swap recovery hold exists.

Restart normal operation only after the report shows no unacknowledged losses:

```bash
chainjump-solver --config config/solver.toml run
```

An acknowledged historical loss remains visible in every later `status` result. Any newly
confirmed loss creates a new unacknowledged record and immediately halts fresh bidding again.
