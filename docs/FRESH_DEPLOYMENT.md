# Restart and reboot setup

Start with a built solver and working solver/wallet RPC
[configurations](../README.md#configuration). Use your existing account, including
root. Keep the configured state file, its `.artifacts` directory, keys, wallet files
and passwords on persistent disk. Run only one solver instance.

1. For a new deployment only, run this once from the solver directory, using the
   same account and configuration that the service will use:

   ```sh
   ./target/release/chainjump-solver --config config/solver.toml init-state
   ```

   Never add `init-state` to startup. Restore the original checkpoint if it is lost.
2. Edit the [solver unit](systemd/chainjump-solver.service) and
   [wallet RPC unit](systemd/chainjump-wallet-rpc.service): set `User=`, replace the
   `/path/to/...` paths, and use each program's normal `WorkingDirectory=`.
   Wallet RPC must reopen the same wallet without prompting and run without `--detach`.
3. From the repository, install and enable both services. Omit `sudo` if already root:

   ```sh
   sudo cp docs/systemd/*.service /etc/systemd/system/
   sudo systemctl enable --now chainjump-wallet-rpc.service chainjump-solver.service
   ```

Both services restart exited processes after five seconds and start at boot.
If you run a local `monerod`, enable automatic restart and boot startup for it too.
