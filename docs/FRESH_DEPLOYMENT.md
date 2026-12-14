# Fresh machine deployment and restart setup

Run these commands as root on a Linux host with systemd 252 or newer. They
install one solver for the shared Ethereum mainnet contract under `/srv/chainjump`.

## Build the solver from main

New installations track the solver's `main` branch. Keep the protocol and
RandomX at the revisions below. The [November 29 mainnet run](https://github.com/chainjump/chainjump-deployment-test/blob/ba4de39be1bb0ab4949a3d7c91200e8f4ee2d9ed/revisions.toml)
verified solver `9371e74`. Later commits on `main` were outside that run.
For an [existing installation](#later-changes-and-existing-installations), skip the clone and setup steps.

Install Git, rustup, a C/C++ build toolchain, CMake, pkg-config and the Protocol
Buffers compiler and headers. The repository selects Rust 1.97.1 and the lockfile
selects SP1 6.10.0. Clone the repositories as siblings in a fresh directory.
Use HTTPS clone URLs if that is how you authenticate to GitHub.

```sh
mkdir -p /srv/chainjump
cd /srv/chainjump
git clone --branch main git@github.com:chainjump/chainjump-solver.git
git clone --no-checkout git@github.com:chainjump/chainjump.git
git clone --no-checkout git@github.com:chainjump/randomx-sp1.git
git -C chainjump checkout --detach f15a5a5b7409d968e8c10b6382ae7f2ced364870
git -C randomx-sp1 checkout --detach af41b2c51b19d7a540ecbae781ad24ed569900d8
cd chainjump-solver
cargo build --release --locked -p chainjump-solver-sp1 --bins
```

The build produces `target/release/chainjump-solver` and `target/release/chainjump-prover`.
Keep the sibling protocol checkout in place. The default proof configuration reads
its shipped guest from `../chainjump/artifacts/chainjump-program` at runtime.
Run the remaining commands from the solver directory.

## Configure the solver for the shared contract

```sh
umask 077
mkdir -p state ../wallet
cp config/example.toml config/solver.toml
```

In the existing `[ethereum]` section of `config/solver.toml`, replace these three
example values with the shared mainnet deployment values. Every solver uses the
same binding. [Deployment record](https://github.com/chainjump/chainjump-website/blob/main/docs/release-evidence/2026-11-18/deployment-readback.json)

```toml
contract_address = "0x73f27b7eec07f16ffd2919509093f57a0178d6fa"
contract_code_keccak = "0x90cbbc4307ac0fbe199a5eac40711a7b93c12904dab4950b3096966b61dbbcb2"
deployment_block = 26438763
```

With the example paths, put the Ethereum signer key in `state/ethereum.key` and the
funded Succinct requester key in `state/prover.key`. Fill in your Ethereum RPCs,
Monero primary and recovery relays, prover whitelist and bidding limits.
See the [annotated configuration](../config/example.toml) and [checks before bidding](OPERATIONS.md#before-bidding).

## Set up Monero wallet RPC

Install the official `monero-wallet-cli` and `monero-wallet-rpc` binaries in
`/usr/local/bin`. The reviewed deployment used v0.18.5.4. Create or restore the
mainnet spend wallet at `/srv/chainjump/wallet/solver` with `monero-wallet-cli`.
Record its account-zero primary address, then close the CLI.
[Monero CLI downloads](https://www.getmonero.org/downloads/)

- Put the wallet's unlock password on one line in `../wallet/wallet.password`. The service
  reads it on each start to reopen the wallet.
- Choose a separate random hex password for RPC login. Save just that password on one line
  in `state/wallet-rpc.password` and put the same value after `chainjump:` below.

Save this as `../wallet/wallet-rpc.conf`. Replace the RPC password and example
URL with your own password and trusted HTTPS primary. Use your host's CA bundle.
`wallet-file` points to the wallet base file alongside `solver.keys`.

```ini
wallet-file=/srv/chainjump/wallet/solver
password-file=/srv/chainjump/wallet/wallet.password
non-interactive=1
rpc-bind-ip=127.0.0.1
rpc-bind-port=18083
rpc-ssl=disabled
rpc-login=chainjump:REPLACE_WITH_RPC_PASSWORD
daemon-address=https://primary.example.invalid:443
trusted-daemon=1
daemon-ssl=enabled
daemon-ssl-ca-certificates=/etc/ssl/certs/ca-certificates.crt
daemon-ssl-allow-chained=1
log-file=/srv/chainjump/wallet/wallet-rpc.log
```

Match these entries in the existing `[monero]` section of `config/solver.toml`
to the wallet service, using the same primary and CA bundle.

```toml
daemon_url = "https://primary.example.invalid:443"
wallet_daemon_ca_file = "/etc/ssl/certs/ca-certificates.crt"
wallet_rpc_url = "http://127.0.0.1:18083"
wallet_rpc_username = "chainjump"
wallet_rpc_password_file = "state/wallet-rpc.password"
```

## Configure and check DNS

Check that each configured RPC hostname resolves with `getent ahosts <hostname>`.
If lookups intermittently stall on a host using systemd-networkd and systemd-resolved,
the reviewed host's [DNS-over-TLS drop-in](systemd/60-chainjump-dns.conf) is available.

## Install and start the services

Install the two supplied root units, set their paths, and start the wallet service.
The [solver unit](systemd/chainjump-solver.service) and [wallet unit](systemd/chainjump-wallet-rpc.service)
both restart the process after five seconds if it exits. The journal policy stores
their output in the `chainjump` namespace.

```sh
install -m 0644 docs/systemd/chainjump-wallet-rpc.service docs/systemd/chainjump-solver.service /etc/systemd/system/
sed -i 's|/path/to/chainjump-solver|/srv/chainjump/chainjump-solver|g' /etc/systemd/system/chainjump-solver.service
sed -i -e 's|/path/to/monero-wallet-rpc|/usr/local/bin/monero-wallet-rpc|' \
       -e 's|/path/to/wallet-directory|/srv/chainjump/wallet|' \
       -e 's|/path/to/wallet-rpc.conf|/srv/chainjump/wallet/wallet-rpc.conf|' \
       /etc/systemd/system/chainjump-wallet-rpc.service
install -m 0644 docs/systemd/journald@chainjump.conf /etc/systemd/journald@chainjump.conf
systemd-analyze verify /etc/systemd/system/chainjump-wallet-rpc.service /etc/systemd/system/chainjump-solver.service
systemctl daemon-reload
systemctl enable --now chainjump-wallet-rpc.service
```

From a terminal, check the open wallet. Each command prompts for the RPC password.

```sh
curl --fail --silent --show-error --digest --user chainjump -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":"0","method":"get_address","params":{"account_index":0}}' \
  http://127.0.0.1:18083/json_rpc
curl --fail --silent --show-error --digest --user chainjump -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":"0","method":"get_height"}' \
  http://127.0.0.1:18083/json_rpc
```

Confirm `result.address` is the account-zero primary address you recorded and
`result.height` catches up to the synchronized primary daemon's block count.
For startup or refresh errors, use `journalctl --namespace=chainjump -u chainjump-wallet-rpc.service -b`.
[Monero wallet RPC methods](https://docs.getmonero.org/rpc-library/wallet-rpc/)

When the wallet is ready and the identities are funded, check the configuration
and initialize the new solver's state once.

```sh
chmod 0600 state/ethereum.key state/prover.key state/wallet-rpc.password
./target/release/chainjump-solver --config config/solver.toml check-config
./target/release/chainjump-solver --config config/solver.toml init-state
```

After state initialization succeeds, start the solver when you are ready for live bids.
This also enables startup at boot.

```sh
systemctl enable --now chainjump-solver.service
```

## Check persistence and retrieve logs

```sh
systemctl is-enabled chainjump-wallet-rpc.service chainjump-solver.service
systemctl is-active chainjump-wallet-rpc.service chainjump-solver.service
journalctl --namespace=chainjump -u chainjump-solver.service -b -n 50 --no-pager
```

Both services should report `enabled` and `active`. Check the solver journal for
bidding halts or dependency failures. After a reboot, use `-b -1` to read the last
boot's entries. See [logging and incident evidence](OPERATIONS.md#logging-and-incident-evidence)
and [bidding halts](BIDDING_HALTS.md).

## Later changes and existing installations

Let outstanding swaps finish before changing the build or configuration.
Keep the existing configuration, wallet, keys, state file and sibling
`.artifacts` directory. Do not repeat `init-state`.

To update the solver, stop the service and rebuild from `main`. The
`git switch` step also handles a checkout left at a detached revision by
earlier versions of this guide.

```sh
cd /srv/chainjump/chainjump-solver &&
systemctl stop chainjump-solver.service &&
git switch main &&
git pull --ff-only origin main &&
cargo build --release --locked -p chainjump-solver-sp1 --bins &&
./target/release/chainjump-solver --config config/solver.toml check-config &&
systemctl start chainjump-solver.service
```

If any step fails, resolve the error before restarting the solver.
