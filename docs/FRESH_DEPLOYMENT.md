# Fresh machine deployment and restart setup

Start with a built solver and working solver/wallet RPC
[configurations](../README.md#configuration). Use your existing account, including
root, on a Linux host with systemd 252 or newer for the commands below. Keep the
configured state file, its `.artifacts` directory, keys, wallet files and passwords
on persistent disk. Run only one solver instance.

## Configure and check DNS

Before starting the services, check name resolution for the configured RPC hosts.
On the reviewed deployment host, intermittent UDP DNS timeouts added five seconds
before an RPC connection could start. Authenticated DNS over TLS removed those
stalls in the follow-up sample. This is host configuration; RPC URLs, wallet
authentication and solver timers do not change. Remote RPC responses can still be
slow after DNS is working.

For a host using **systemd-networkd and systemd-resolved**, first inspect and record
the current settings:

```sh
networkctl list
networkctl status eth0
resolvectl status eth0
```

Replace `eth0` below with the RPC-facing interface, and `10-netplan-eth0.network`
with the basename of the active **Network File** shown by `networkctl status`.
The supplied [DNS drop-in](systemd/60-chainjump-dns.conf) uses Quad9 and Cloudflare
with TLS certificate and hostname verification. Confirm outbound TCP port 853 is
allowed before applying it. From this repository:

```sh
solver_interface=eth0
solver_network_file=10-netplan-eth0.network
sudo install -d -m 0755 "/etc/systemd/network/${solver_network_file}.d"
sudo install -m 0644 docs/systemd/60-chainjump-dns.conf "/etc/systemd/network/${solver_network_file}.d/60-chainjump-dns.conf"
sudo networkctl reload
sudo resolvectl dns "$solver_interface" '9.9.9.9#dns.quad9.net' '1.1.1.1#cloudflare-dns.com'
sudo resolvectl dnsovertls "$solver_interface" yes
sudo resolvectl flush-caches
resolvectl status "$solver_interface"
```

The drop-in persists the settings across reboot; the `resolvectl` commands apply
them to the running resolver. Confirm `+DNSOverTLS` and both named DNS servers in
the output. Repeat `resolvectl query <rpc-hostname>` and `getent ahosts <rpc-hostname>`
for each actual Ethereum and Monero RPC hostname, checking for intermittent delays
as well as successful answers. Recheck the settings after the next planned reboot.

Keep the existing systemd-resolved `/etc/resolv.conf` symlink. Do not edit generated
files under `/run`, overwrite Netplan configuration, or disable TLS verification.
If DHCP supplies additional DNS servers, review its DNS settings so the effective
server list matches the intended configuration. For NetworkManager or another
resolver, configure the equivalent persistent settings through that manager.
To undo this step, remove only this drop-in, reload networkd, and restore the DNS
servers and TLS mode recorded above. See the upstream
[network DNS settings](https://www.freedesktop.org/software/systemd/man/252/systemd.network.html#DNS=).

## Install and start the services

The supplied services send stdout and stderr to the dedicated `chainjump` journal
namespace. Journald stores, compresses and rotates that output automatically, without
restarting the solver. Its initial disk budget is 5 GiB, shared by the solver and
wallet RPC service output. Host/kernel logs remain in the normal system journal.

1. In `config/solver.toml`, retain the example's `logging.level = "debug"`,
   `logging.format = "json"` and `logging.stderr = true`. Leave `logging.file`
   omitted. An enabled direct file receives another copy of every event and is
   outside the journal's retention budget.
2. Edit the [solver unit](systemd/chainjump-solver.service) and
   [wallet RPC unit](systemd/chainjump-wallet-rpc.service): set `User=`, replace the
   `/path/to/...` paths, and use each program's normal `WorkingDirectory=`.
   Retain `StandardOutput=journal`, `StandardError=journal` and
   `LogNamespace=chainjump` in both units. Wallet RPC must reopen the same wallet
   without prompting and run without `--detach`. Any native Monero file logs
   need their own retention settings; journald only manages the output it captures.
   Keep relative configuration paths under the same working directory used for
   initialization. If persistent data is on a separate mount, add
   `RequiresMountsFor=/absolute/data/path` under `[Unit]` in each service that
   needs it, using its actual data paths, so systemd mounts them before starting it.
3. Review the [journal policy](systemd/journald@chainjump.conf). Adjust
   `SystemMaxUse=5G` for a different log budget and `SystemKeepFree=10G` for the
   host's free-space reserve. Install the policy before the first service start.
   From the repository, omit `sudo` if already root:

   ```sh
   sudo systemd-analyze verify docs/systemd/chainjump-solver.service docs/systemd/chainjump-wallet-rpc.service
   sudo install -m 0644 docs/systemd/journald@chainjump.conf /etc/systemd/journald@chainjump.conf
   sudo install -m 0644 docs/systemd/*.service /etc/systemd/system/
   sudo systemctl daemon-reload
   ```

4. For a new deployment only, run this once from the solver directory, using the
   same account and configuration that the service will use:

   ```sh
   ./target/release/chainjump-solver --config config/solver.toml init-state
   ```

   Never add `init-state` to startup. Restore the original checkpoint if it is lost.
5. Enable and start both services. Systemd starts their journal namespace automatically:

   ```sh
   sudo systemctl enable --now chainjump-wallet-rpc.service chainjump-solver.service
   ```

Both services restart exited processes after five seconds and start at boot.
`StartLimitIntervalSec=0` keeps repeated startup failures from exhausting systemd's
start limit. An explicit `systemctl stop` leaves the service stopped until it is
started again or the enabled service is started at the next boot.
If you run a local `monerod`, enable automatic restart and boot startup for it too.
Restarts resume saved commitments; elapsed downtime still counts against swap deadlines.

`After=chainjump-wallet-rpc.service` orders process startup; it does not wait for wallet
synchronization or RPC readiness. The solver retries wallet-dependent work and uses
`Wants=` for the wallet service, allowing proof/settlement recovery to continue for
swaps that no longer need the wallet while it is unavailable.

Wallet RPC remains a separate process. Configure its initial daemon as the primary; the solver
uses authenticated `set_daemon` at wallet workflow boundaries under its existing operation lock to reapply the
currently qualified primary or recovery relay, including after a wallet restart. Every configured
relay must provide complete witness data, including block and seed headers. Missing PoW
hashes are computed locally; transaction propagation alone is insufficient.

Review [BIDDING_HALTS.md](BIDDING_HALTS.md) before enabling bidding. Confirmed bond loss and primary
Monero failure block new bids across service restarts until explicit acknowledgement; existing
commitments keep recovering. Monitor the documented ERROR events and service restart loops.
These units retain logs and restart processes but do not send operator notifications.
The agreed deployment uses local inspection; external notification delivery is optional.

## Check persistence and retrieve logs

Verify both services are enabled for boot and running:

```sh
sudo systemctl is-enabled chainjump-wallet-rpc.service chainjump-solver.service
sudo systemctl is-active chainjump-wallet-rpc.service chainjump-solver.service
```

Expect two `enabled` results and two `active` results. Repeat these checks after the
next planned reboot. Also inspect the solver events below: an active process may
still be retrying a dependency or deliberately halting new bids.

After startup, synchronize the namespace and inspect its disk usage and recent solver
events. These commands do not invoke a second solver process:

```sh
sudo journalctl --namespace=chainjump --sync
sudo journalctl --namespace=chainjump --disk-usage
sudo journalctl --namespace=chainjump -u chainjump-solver.service -b -n 50 --no-pager
```

Confirm that journal files exist under `/var/log/journal/<machine-id>.chainjump/`
on persistent storage. Do not accept a setup storing its only copy under `/run`.
After the next planned reboot, confirm retained prior-boot entries with
`sudo journalctl --namespace=chainjump -u chainjump-solver.service -b -1 --no-pager`.
Plain `journalctl -u chainjump-solver.service` omits this namespace's process output.

The policy rotates files at 128 MiB and deletes older archived files to respect the
space limits. The budget is approximate because active files remain; it does not
cover state/artifacts, Monero databases, exports or other journals. Age-based deletion
and rate limiting are disabled for initial diagnostics, but high volume still shortens
the retained history. Low free space can also reduce retention below the configured
budget; other processes can consume the free-space reserve. Monitor both namespace
usage and filesystem free space.

`SyncIntervalSec=1s` reduces the unsynced tail; it cannot guarantee every final event
survives sudden power loss or a disk fault. Export important incident windows before
retention removes them. See [logging and incident evidence](OPERATIONS.md#logging-and-incident-evidence)
for exports that preserve metadata and large-message fragments.

## Later changes and existing installations

For an existing solver, wait until all swaps are terminal and stop the solver before
changing its configuration or service unit. Preserve any old `solver.log` as incident
evidence, then omit `logging.file`, install these files, reload systemd and restart the
services. Do not run `init-state` again. The old file is not imported into the journal
or deleted automatically. Preserve identity, state and artifact paths throughout.

For a later change to the installed journal policy alone, apply it with
`sudo systemctl restart systemd-journald@chainjump.service`. Use a restart, not a
separate stop/start, to preserve service logging streams. No solver restart is needed
for retention changes or routine rotation. Export any needed history before lowering
the budget. See the upstream [journal settings](https://www.freedesktop.org/software/systemd/man/252/journald.conf.html)
and [journal service](https://www.freedesktop.org/software/systemd/man/252/systemd-journald.service.html)
references for the underlying behavior.
