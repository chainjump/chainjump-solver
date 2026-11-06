# Bidding halts and operator response

This is the complete list of deliberate **operator-acknowledged persistent bidding halts**.
Both are stored in the existing solver state file. Restarting, rebooting, restoring a dependency,
or completing another swap does not acknowledge them. Existing signed bids and awarded swaps
continue recovery; the halt prevents new exposure. Preserve the state file.

| Halt | Trigger | How it clears |
| --- | --- | --- |
| Confirmed bond loss | A canonically confirmed deadline with this signer still winning, or a confirmed `SwapExpired` event whose final accepted bid belongs to this signer. Evidence is retained in `bond_losses`. | Investigate and fix the cause, then acknowledge each exact swap with `resume-bidding --acknowledge-loss 0xSWAP_ID`. |
| Primary Monero RPC failure | An observed primary RPC error, timeout, or failed suitability check, including unusable PoW/data responses or an unsynchronized primary. The latest incident is retained in `monero_rpc_failure`. | Repair the primary, then use `resume-bidding --acknowledge-monero-rpc-failure`. This forces fresh suitability and height checks on the primary and every configured relay before recording acknowledgement. |

Acknowledging one reason leaves all others intact. A later incident sets the corresponding halt
again. No additional compromise detector, balance-anomaly latch, or generic repeated-error latch is
implemented. Existing transaction, deployment, proof and state checks continue to reject invalid
operations through their existing recovery/error paths.

## Primary failure and relay recovery

The primary is `monero.daemon_url`. The configured `monero.rebroadcast_daemon_urls` retain their
propagation role and also become approved recovery data sources. They must be honest, synchronized,
and capable of supplying the full witness inputs, including requested PoW hashes. See the
[suitability checks](OPERATIONS.md#required-monero-rpc-behavior-pow-hashes).

Full capability checks run at startup and every 15 minutes on their own timer. New-bid preflight
reads the recorded results and still checks current synchronization and height agreement. Bid and
payment paths never launch full probes. Observed RPC failures take effect immediately; wallet-error
diagnosis uses a direct status lookup, and operator acknowledgement forces full checks. Scheduled
checks keep refreshing provider eligibility while a persistent primary halt remains active.
Status responses must stay within the configured skew of the highest observed tip; stale responses
trigger rollover using the data already requested, without another capability probe.

A brief connection failure, timeout or temporary HTTP error (5xx, 408 or 429) during a scheduled
check preserves a provider's previously verified capabilities for recovery after the normal
30-second retry cooldown. New admission still requires a successful scheduled check. An endpoint
that has never passed qualification, or that returns unusable witness data, remains ineligible
until a full check succeeds. A probe already in flight cannot clear a newer observed RPC failure.

The solver persists the primary-failure halt before selecting a relay. Qualified relays are preferred
after failure. If they cannot finish an operation, a recovered, qualified primary may serve existing
commitments as a last resort, including after restart. A working recovery provider stays selected.
This never acknowledges the incident or re-enables new bids. Operator acknowledgement remains
required to resume new bidding; existing commitments do not need it. Reads, exact signed-payment
relay, confirmation and witness construction may finish existing commitments. A failed witness read
discards that attempt and starts the entire witness again on one qualified endpoint. Fresh bids, new payment construction
and new wallet-output maintenance cannot start on a relay. Already journaled maintenance can finish.
Once a witness is durably cached, proof/settlement recovery does not need a working Monero endpoint.

`monero-wallet-rpc` remains a separate service. The solver calls `set_daemon` before each
daemon-dependent wallet operation, with TLS certificate verification for HTTPS, and serializes
selection with the operation. This reapplies the choice even if the wallet restarts with its
original primary configuration. Payment relay completes daemon selection before its final award
and deadline checks, and holds that selection through sending the stored transaction.
A wallet error alone is not proof of a daemon outage: the selected
daemon is probed directly. Wallet mutations and raw-transaction broadcasts return errors to the
workflow before another attempt, allowing it to recheck the settlement deadline. Recovery uses
the already persisted transaction.

A failed relay check while the primary is healthy temporarily rejects new admission; it does not
create the primary-failure latch. Recovery needs one suitable endpoint, not every relay.
Qualification establishes current capability, not future availability. If all usable providers
fail before the witness is saved, a payment can still miss its settlement deadline.

## Awareness and acknowledgement

The runner logs `bond_loss_confirmed` or `monero_primary_rpc_failed` at ERROR on detection. Active
halts are reported at startup and approximately every minute while the runner is scheduling, as
`bond_loss_halt_active` and `monero_primary_rpc_halt_active`. `status <swap-id>` includes global
`newBiddingHaltedForBondLoss`, `newBiddingHaltedForMoneroRpcFailure`, and `moneroRpcFailure` fields,
even if that particular swap is unknown. An active systemd service does not establish that bidding
is enabled. Read logs while the runner is active:

```sh
sudo journalctl --namespace=chainjump -u chainjump-solver.service --follow --output=cat
```

Configure external monitoring to notify the operator on these ERROR events, process exits or
restart loops, and committed recovery errors approaching a deadline. The supplied systemd units
restart processes and retain journals; they do **not** send email, Matrix messages or other
notifications. No notification destination is configured by the solver.

After investigating and repairing the incident, use the same service account and configuration:

```sh
sudo systemctl stop chainjump-solver.service
./target/release/chainjump-solver --config config/solver.toml \
  resume-bidding --acknowledge-monero-rpc-failure
# Separately acknowledge each recorded bond loss, if any:
./target/release/chainjump-solver --config config/solver.toml \
  resume-bidding --acknowledge-loss 0xSWAP_ID
sudo systemctl start chainjump-solver.service
```

Keep wallet RPC available. The one-process rule requires the runner to be stopped before commands
which open mutable state, including acknowledgement and status. Avoid interrupting deadline-critical
recovery just to acknowledge a halt; existing commitments continue without acknowledgement. Check
the acknowledgement output: `newBiddingAllowed` can remain false because another hold is active.
Even a true value still requires the normal live admission checks before a bid.
Never delete state or call `init-state` to resume bidding.

## Other holds and fatal failures

These are distinct from the two manual-acknowledgement latches:

| Condition | Recovery behavior |
| --- | --- |
| A committed worker fails | Its durable `recovery_required` flag blocks new bids; committed work retries and clears the flag when that swap makes progress. Restart conservatively re-arms ambiguous operations. |
| Ambiguous payment preparation, EVM broadcast or paid-proof submission | Persisted phases and exact transaction/request bytes block conflicting exposure until their outcome is reconciled. Restart cannot discard the ambiguity. |
| Terminal payment inputs remain reserved | New bids remain blocked until safe release is established. A possibly relayed transaction can require the separate, explicit `recover-terminal-payment` procedure in the [runbook](OPERATIONS.md); absence alone never automatically releases it. |
| Funding, prices, gas, wallet synchronization, relay health or Ethereum admission checks fail | Reject or defer fresh candidates; admission can recover when every check passes. An error on a committed swap can also establish the recovery hold above. |
| Ordinary auction, confirmation, qualifying-PoW or known-proof wait | Continue waiting; these are not failures or manual-acknowledgement halts. |
| Invalid durable state/trust domain, failed state durability or a worker panic | Fail closed or exit. Systemd may restart, but the same invalid state/check still prevents the unsafe operation. These are not general persistent acknowledgement latches. |

If the primary-failure record itself cannot be saved, the shared state store is poisoned so no
worker can admit another bid in that process. Storage failure also prevents guaranteeing a new
record across restart: preserve the logs/state and repair storage under operator control. Never
interpret automatic restart as acknowledgement or proof that an incident has been investigated.
