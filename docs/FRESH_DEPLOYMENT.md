# Deploying a fresh solver

Use a dedicated Linux host with systemd, separate from the website. Run the solver
and official `monero-wallet-rpc` there; add `monerod` only if hosting the trusted
Monero node locally. Ethereum RPC and Succinct proving remain external services.
Use the [deployment checklist](DEPLOYMENT_CHECKLIST.md) for release and RPC
qualification, and the [operations runbook](OPERATIONS.md) for detailed recovery.

## 1. Install a fixed release and persistent files

Build the reviewed solver revision with the [pinned sibling protocol checkout and
toolchain](../README.md#source-and-release-pins):

```sh
cargo build --release --locked -p chainjump-solver-sp1 --bins
```

Create a dedicated `chainjump` OS user and group. Install the executables and guest,
then create the private configuration and data directories using this layout:

| Path | Contents |
| --- | --- |
| `/opt/chainjump-solver/bin/` | Built `chainjump-solver` and `chainjump-prover` executables |
| `/opt/chainjump-solver/chainjump-program` | Matching `../chainjump/artifacts/chainjump-program` guest ELF |
| `/opt/monero/monero-wallet-rpc` | Verified official wallet RPC executable |
| `/etc/chainjump-solver/` | `solver.toml` and `wallet-rpc.conf` |
| `/var/lib/chainjump-solver/state/` | Solver checkpoint, artifacts, Ethereum/requester keys and RPC password |
| `/var/lib/chainjump-solver/wallet/` | Monero wallet, `.keys` file, wallet password and wallet RPC logs |

Keep binaries and the ELF root-owned. Make the configuration and persistent
directories owned by `chainjump`, mode `0700`, with private files mode `0600`.
Keep them outside source checkouts on ordinary persistent local storage supporting
file/directory fsync. The service templates order that storage before startup.

Copy [config/example.toml](../config/example.toml) to `/etc/chainjump-solver/solver.toml`
and replace its deployment, RPC, prover, pricing and exposure settings. In particular:

- Use absolute paths for the ELF, keys, password and `storage.state_file`; use
  `/var/lib/chainjump-solver/state/solver-state.json` for the checkpoint. Its
  sibling `solver-state.json.artifacts/` is reserved for solver-managed artifacts.
- Provision dedicated Ethereum and SP1 requester key files in the documented raw
  key formats. Create a dedicated Monero wallet and use account zero exclusively
  for this solver. Keep the same identities across restarts.
- Set `logging.stderr = true`, `logging.redact_urls = true`, and omit
  `logging.file` to use the system journal. Restrict journal access and configure
  retention and disk-space monitoring.
- Qualify the trusted Monero endpoint's PoW-hash support and the Ethereum
  submission endpoints' privacy and revert-inclusion behavior using the runbook.
  Start with the intended low exposure limits and fund ETH, unlocked XMR and PROVE
  plus their configured reserves.

## 2. Configure the wallet RPC

Create `/etc/chainjump-solver/wallet-rpc.conf` with the existing wallet's paths and
your trusted daemon. Replace the example endpoint and password:

```ini
wallet-file=/var/lib/chainjump-solver/wallet/solver
password-file=/var/lib/chainjump-solver/wallet/wallet.password
daemon-address=https://monero-trusted.example.invalid
trusted-daemon=1
rpc-bind-ip=127.0.0.1
rpc-bind-port=18083
rpc-login=chainjump:REPLACE_WITH_RANDOM_RPC_PASSWORD
log-file=/var/lib/chainjump-solver/wallet/wallet-rpc.log
max-log-file-size=10485760
max-log-files=3
```

Set the solver's `monero.wallet_rpc_url` to `http://127.0.0.1:18083`, username to
`chainjump`, and password file to a private file containing exactly the RPC
password above. The wallet password decrypts the wallet; the RPC password
authenticates the solver. Keep the RPC bound to loopback and run it in the
foreground under systemd, without `--detach`.
See the [official wallet RPC options](https://docs.getmonero.org/interacting/monero-wallet-rpc-reference/).

## 3. Initialize once

With the service stopped, run these as the service user:

```sh
sudo -u chainjump /opt/chainjump-solver/bin/chainjump-solver --config /etc/chainjump-solver/solver.toml check-config
sudo -u chainjump /opt/chainjump-solver/bin/chainjump-solver --config /etc/chainjump-solver/solver.toml init-state
```

Both commands are offline. `check-config` validates structure, not live readiness.
`init-state` durably creates the initial checkpoint and refuses any existing state.
Never put initialization in `ExecStartPre`, a restart script, or a boot hook.
For an existing deployment with missing state, restore its original checkpoint.

## 4. Enable both services

Review the [solver unit](systemd/chainjump-solver.service) and
[wallet RPC unit](systemd/chainjump-wallet-rpc.service), adjusting paths if needed.
From this repository, install and start them on the solver host:

```sh
sudo install -m 0644 docs/systemd/chainjump-solver.service docs/systemd/chainjump-wallet-rpc.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now chainjump-wallet-rpc.service
# Confirm the intended wallet is open and fully refreshed before first bidding.
sudo systemctl enable --now chainjump-solver.service
sudo journalctl -u chainjump-solver.service -u chainjump-wallet-rpc.service -f
```

Both units use `Restart=always` with a five-second delay. An intentional
`systemctl stop` still leaves a service stopped. Enabling the units also starts
them after reboot. [systemd service reference](https://github.com/systemd/systemd/blob/main/man/systemd.service.xml)

`StartLimitIntervalSec=0` keeps a prolonged startup outage from exhausting retries.
The solver uses `Wants`/`After` for wallet RPC, so the services can recover
independently; ordering does not establish RPC readiness.
See the [systemd unit reference](https://github.com/systemd/systemd/blob/main/man/systemd.unit.xml).

The solver already retries wallet-dependent work while the wallet starts or
refreshes, and proof/settlement recovery that no longer needs the wallet can
continue. Monitor repeated failures: an invalid config or lost state needs repair.
If running a local `monerod`, also enable its own supervised service at boot and
order the wallet after it; preserve its blockchain database on persistent storage.

## 5. Verify restart recovery and retain backups

Before active swaps, rehearse a service restart and host reboot. Check that both
services return, the same wallet opens, and the solver loads the same checkpoint.
Keep the host clock synchronized and monitor recovery progress and deadlines;
automatic restart cannot recover time lost past a settlement deadline.

Retain private backups of keys, wallet files/passwords, config, checkpoint and
artifacts. For a consistent backup or upgrade, wait until idle, stop the solver,
then confirm no swaps, rebalance or other recovery work remain before proceeding.
If work remains, restart the same release and let it finish. Stop wallet RPC too
before copying its files. A wallet seed alone cannot recover solver commitments,
and an older checkpoint can omit signed actions: use the
[recovery runbook](OPERATIONS.md) after state loss. Routine crash recovery simply
uses `run` with the same release, paths and identities. Run only one solver process
and stop it before invoking a separate diagnostic or recovery command.
