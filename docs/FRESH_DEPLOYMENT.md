# Restart and reboot setup

Use your existing account, including root. No separate user or group is required.
Start with a built solver and working solver/wallet RPC configurations; see the
[configuration instructions](../README.md#configuration) if needed.

1. Keep the state file, its `.artifacts` directory, keys, wallet files and passwords
   on persistent disk. Use the same files, configuration and binary after a restart.
   Run only one solver instance.
2. For a new deployment only, run this once from the solver directory, using the
   same account and configuration that the service will use:

   ```sh
   ./target/release/chainjump-solver --config config/solver.toml init-state
   ```

   Never initialize during automatic startup. If existing state disappears,
   restore the original checkpoint.
3. Edit the [solver unit](systemd/chainjump-solver.service) and
   [wallet RPC unit](systemd/chainjump-wallet-rpc.service). Set `User=` to your
   existing account (the examples use root), replace the `/path/to/...` paths, and
   set `WorkingDirectory=` to the directory used for each program's manual runs.
   Wallet RPC must reopen the same wallet without a password prompt and run in the
   foreground, without `--detach`.
4. From the repository, install and enable both services. Omit `sudo` if already root:

   ```sh
   sudo cp docs/systemd/*.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now chainjump-wallet-rpc.service chainjump-solver.service
   ```

The units restart exited processes after five seconds, keep retrying, and start at
boot without a login. A slow-starting wallet RPC is handled by the solver's existing
retries. If you run a local `monerod`, enable automatic restart and boot startup for
it too.

While idle, test a restart and reboot, then check
`systemctl status chainjump-wallet-rpc chainjump-solver`.
For an intentional stop, use `systemctl stop chainjump-solver.service`; it stays stopped
until started again or the next boot. Recovery still needs to finish before swap deadlines.
