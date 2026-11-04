# Pregenerated SP1 program key

`chainjump-program-key.json` is public release data for the exact reviewed
Chainjump guest and SP1 SDK/circuit. It contains the complete verifying key,
not just its 32-byte identifiers. It contains no wallet key, witness, or proof.

The solver embeds this artifact into its release binaries. It validates the
artifact checksum, format, SDK/circuit version, guest ELF hash, and both key
identifiers before use. The configured ELF is independently checked against
its reviewed SHA-256. There is no runtime key generation or writable key cache.

The current artifact targets SP1 6.10.0. It does not supply proof evidence;
fresh proof and gateway validation remain pending for this guest.

To reproduce the artifact offline from the solver repository:

```sh
cargo run --release --locked -p chainjump-solver-sp1 --example program-key -- \
  --elf ../chainjump/artifacts/chainjump-program \
  --output artifacts/chainjump-program-key.json --check
```

For a newly reviewed guest/SP1 release, omit `--check` and select a new output
path. The generator refuses to overwrite an existing file. Review the new
artifact, update its release pins, and validate it before building binaries.
Generation uses the local light prover; it needs neither a wallet/requester
configuration nor a paid network proof. The release tests derive the current
key from the retained ELF and require byte-for-byte equality with the embedded
artifact.
