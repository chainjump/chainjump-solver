# Dependency assessment — 2026-11-12

This is a source-level assessment for the bounded deployment rehearsal, not an
independent audit or a constant-time certification. `cargo audit --json` refreshed
RustSec at commit `fd6f39814c4d3c359fdbe223d0280dec4933f78f`. The raw audit remains
nonzero for `crypto-bigint`; no advisory is suppressed in the audit configuration.

## Secret-integer timing

[RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)
affects `crypto-bigint 0.5.5`; the published fix requires 0.7.6. The pinned
`elliptic-curve 0.13.8` requires the 0.5 line, so updating only the lockfile cannot
apply that fix. `cargo tree --workspace -i crypto-bigint@0.5.5` reaches both
Alloy 2.3.0's local ECDSA signer and SP1's Alloy 1.8.3 signing path through
`k256 0.13.4`. This is not only a public-proof verification path.

Source inspection of `k256/src/arithmetic/scalar.rs` finds fixed-width `U256`
arithmetic, modular addition/subtraction and reduction. Scalar inversion uses an
addition chain rather than the advisory's boxed Montgomery inversion. The 0.5.5
limb subtraction uses widened wrapping arithmetic. These observations narrow the
affected paths but do not establish constant-time machine code for this compiler
and CPU, or exclude secret-dependent timing. EVM and requester signing keys remain
potentially exposed to a sufficiently capable timing or microarchitectural attacker.

The engineering disposition is to keep this finding open. A bounded rehearsal on
the existing trusted, single-owner host does not require broadening the service's
network interface or granting local access to untrusted workloads. Keep its
existing small ETH/XMR limits and proof caps, and do not treat successful tests as
evidence that the side channel is absent. Before expanding funded service, migrate
the compatible signing dependency family to patched arithmetic, or obtain a
target-specific assessment. No crypto primitive is locally patched for this release.

## LRU panic safety

[RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253.html)
is now classified as an unsoundness warning. It concerns `LruCache::pop` when a
stored key's destructor panics, unwinding is caught, and the cache is reused.
Alloy 2.3.0's cache stores `B256` keys; its block stream stores `BlockNumber`
(`u64`) keys. Neither has a panicking destructor. No solver-defined LRU key or
cache layer appears in the production source. The stated trigger is therefore
not reachable through these pinned uses. Retain the warning and reassess any
Alloy/cache change; 0.18.2 is outside Alloy's current 0.16 constraint.

## Extended attributes and maintenance

The newly reported
[RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486.html)
concerns zero-length extended-attribute buffers. The host lockfile advances
`rustix` from 1.1.4 to the fixed 1.1.6 without changing guest inputs or program
identities. Release tests and binaries must use this updated lockfile.

The audit also reports unmaintained transitive packages: `ansi_term`, `backoff`,
`bincode`, `derivative`, `instant`, `number_prefix`, `paste`, `pin-utils`, and
`proc-macro-error2`. These are maintenance findings, not an assertion that each
has an exploitable vulnerability. Keep their versions visible in the raw audit
and reassess SDK/toolchain upgrades. Bounded proof decoding and the configured
trusted prover pool remain required; this assessment does not broaden that trust.
