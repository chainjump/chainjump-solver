# Settlement risk review, November 19–20, 2026

I reviewed the solver at `8f3bb8f` against Monero mainnet block version 16 and compared the payment and settlement paths with the November 18 rehearsal, which used solver revision `5d3b1fe`. [Rehearsal revisions][revisions] · [Monero mainnet activation table][schedule]

## A paid swap can miss settlement with a healthy Monero relay available

The solver assumes at least one configured Monero node remains usable until it saves the witness. After sending XMR, it relies on the selected node to see the payment enter a block. After confirming the payment, it also relies on that node to see any later qualifying work. Even after every node passes startup qualification, the selected node can keep returning valid data from the same old height. Recovery compares each height with the highest the pool has already seen. After startup, new-bid admission compares current relay heights using separate clients. The paid-swap recovery loop lacks that comparison. Monero’s synchronization flag can remain set after a previously synchronized node loses its peers. [Solver assumptions][availability] · [Payment confirmation][observe-payment] · [Node selection and height check][selection] · [Admission-only relay clients][relay-heights] · [Witness construction][build-attempt] · [Work retry][work-retry] · [Monero RPC synchronization flag][rpc-synced] · [Synchronization state][monero-synced] · [Peer disconnect handling][monero-disconnect]

**Impact hypothesis.** The recipient could already have the XMR, and another startup-qualified relay could already have the canonical blocks needed to prove it. If the solver misses the Ethereum deadline and nobody settles on its behalf, it can lose its XMR outlay and its bond, worth 5% of the ETH principal rounded down to whole wei. The creator can then reclaim the ETH principal and bond. Several paid swaps can share the affected node. For four concurrent paid swaps, the example caps total payments at 8 XMR and total bonds at 0.4 ETH, before fees. The November 18 rehearsal recorded an HTTP 500 followed by successful failover. It contains no reported loss attributable to stale replies. [Qualifying-work wait][work-pending] · [Settlement destination][escrow] · [Expiry payout][expiry] · [Deployment parameters][readback] · [Example exposure limits][exposure] · [Recorded failover][rehearsal-failover] · [Recorded RPC errors][rehearsal-rpc]

**Future direction.** While a paid swap is waiting for chain progress, compare its selected tip with another qualified relay. If the relay has advanced, compare a shared block hash, recheck the recorded payment transaction ID there, and build the complete witness from one node. Alert the operator while time remains to settle.

## A relay can pass qualification and still be unusable by the Monero wallet

The solver accepts a daemon URL with a path prefix. Its direct RPC client keeps that prefix, including during startup qualification. During payment confirmation the solver passes the same URL to the official Monero wallet. In Monero v0.18.5.4, the wallet’s HTTP client keeps the host and port and drops the path. The wallet then asks the host root for the recorded transaction when checking its payment proof. [Solver URL validation][daemon-urls] · [Direct RPC routing][direct-routing] · [Qualification][daemon-qualification] · [Wallet daemon selection][wallet-selection] · [Monero URL handling][wallet-routing] · [Monero payment-proof lookup][wallet-payment-lookup]

**Impact hypothesis.** If a selected recovery relay serves Monero RPC only under a prefix, the solver can see an included payment there while its wallet cannot confirm it. A wallet proof-lookup error returns to the swap worker without retiring the selected relay. A paid swap could therefore miss settlement even with a second wallet-compatible relay available. This affects the interval before the solver records payment confirmation. The example configuration uses URLs that serve RPC at the root. I found no recorded loss from this condition. [Wallet proof check][wallet-confirm] · [Committed-worker retry][worker-retry] · [Confirmed-payment handling][confirmed-cache] · [Example relay URLs][relay-example]

**Future direction.** Check wallet compatibility for each payment-recovery relay before admitting bids. Use an RPC address that works at the host root or configure a separate wallet-compatible address. Let confirmation switch to another qualified relay on an endpoint-specific wallet read failure while retaining the recorded payment and its verification checks.

## What the 99.9% bid-admission threshold measures

The published example leaves 3,780 seconds for qualifying work after reserving 3,420 seconds of a 7,200-second window. At five times network difficulty, the solver counts the payment block and 31 successors as 32 opportunities, giving **99.9207%** against the configured **99.9%** minimum. The website offers 1×, 2× and 4×, while the solver’s example ceiling is 5×. [Website options][web-options] · [Website ceiling][web-ceiling] · [Admission calculation][admission-math] · [Published example][admission-example] · [Example configuration][admission-config]

**Model hypothesis.** Suppose the payment block is available at the start, successors arrive independently at a constant average of one per 120 seconds (a Poisson process), and each block independently qualifies with probability 1/5. The expected successor count is 31.5. The probability of qualifying within the allocated time is at most `1 − (4/5) × exp(−31.5/5)`, or **99.8531%**. The 64-successor limit can only lower this value. Under this model the example admits a bid below its threshold. This estimate covers only the time allocated to qualifying work, with all later settlement stages still to come.

**Future direction.** Calculate admission probability over the distribution of successor counts, including the 64-successor limit. With those assumptions and the cap, 4,011 seconds of work time meets the example threshold, 231 seconds more than the published allowance. Report the work estimate separately from the time reserved for proving and Ethereum settlement.

## An upgrade can strand an otherwise valid payment

The settlement proof requires version 16 for the block containing the payment and every block linking it to qualifying RandomX work. The solver checks the block version when qualifying a daemon at startup. Before bidding and before its first XMR relay, it reads the current tip and difficulty without comparing the tip version with the proof’s requirement. [Proof format][header] · [Block links and work][links] · [Startup qualification][startup] · [Bid admission][bid] · [Live tip check][tip] · [Payment relay][relay]

**Impact hypothesis.** A payment included under version 16 could still need a later block to meet the agreed difficulty. If the network changes version first, the recipient could receive the XMR while the mainnet chain can no longer supply the version 16 work the solver needs for that payment. At expiry the creator can reclaim the ETH principal and the solver’s entire bond, set at 5% of the ETH principal and rounded down to whole wei. The contract can still settle a payment backed by qualifying version 16 work before its Ethereum deadline. [Monero version rule][fork-rule] · [Witness selection][work] · [Settlement][escrow] · [Expiry payout][expiry] · [Deployment parameters][readback]

**Future direction.** Check the supported Monero version at bid admission and first payment relay. Once a new mainnet activation height is announced, stop admitting swaps early enough for outstanding payments to obtain qualifying work under the old rules. Keep proof generation and Ethereum settlement available for payments that already have that work.

## Other paths checked across the five repositories

- **User funding.** The website sends the reviewed recipient, ETH principal and minimum XMR to the contract. Its receipt check matches the funding event against those terms, the wallet, payment height, difficulty and settlement window. [Wallet request][form] · [Funding receipt][receipt]
- **Monero payments using multiple inputs.** The solver requests one destination and checks the returned amount before bidding. The reference wallet accumulates partial input contributions to the original destination. Its `transfer` RPC rejects a result requiring multiple transactions. I found no ordinary multi-input case here that would split the award into unprovable payments. [Solver transfer][transfer] · [Wallet destination accounting][wallet] · [Monero RPC][wallet-rpc]
- **Amount credited to the recipient.** The proof checks the recipient’s output key, view tag, amount and commitment at the same output index. Its amount decoding and commitment calculation agree with Monero’s reference implementation. I also decoded the retained Ethereum proof’s 352-byte public statement. Its seven fields re-encode to the exact bytes recorded for verification. [Payment checks][amount] · [Monero amount decoding][decode] · [Monero commitment check][commitment] · [Ethereum proof record][public-values]
- **Paid proof retries.** The solver journals the signed request before sending it and reuses the same signed bytes when delivery is uncertain. Succinct’s published clearing code derives the request ID from the signed request and signer, rejects a second clearing of that ID, and checks the signed price and gas limits. A replacement is a separately authorized expense. [Request journal][journal] · [Recovery][retry] · [Request identity][request-id] · [Price limit][price] · [Gas limit][charge]
- **Release identity.** The retained proof program’s SHA-256 digest and both its Ethereum and Succinct verification-key identifiers match the solver’s pins. Between the RandomX revision pinned by the protocol and the revision used for the rehearsal, only the standalone proof requester’s build settings and README changed. The website’s contract bytecode hashes to the value in both archived Ethereum deployment observations, which also record the expected program key, verifier address and route selector. [Protocol manifest][manifest] · [Solver pins][pins] · [RandomX revisions][randomx] · [Website contract][binding] · [Deployment observations][readback]
- **Transaction inclusion.** The solver and guest agree with Monero on the ordering of paired and unpaired leaves when a block’s transaction count is not a power of two. The guest checks both the payment and the miner transaction against the same block root. [Solver tree and path][solver-tree] · [Guest path verification][guest-tree] · [Common root][links] · [Monero transaction tree][monero-tree]
- **Proof-of-work interpretation.** I compared the 29 nonzero RandomX instruction frequencies with all 256 byte assignments in the optimized decoder, the program and iteration counts, the solver’s seed-height rule, and the little-endian difficulty comparison in the guest. These rules agreed with the upstream references. [Optimized decoder][decoder] · [RandomX configuration][rx-config] · [Solver seed and target][seed] · [Monero seed rule][rx-seed] · [Guest target][guest-target] · [Monero target][xmr-target]
- **Ethereum signer recovery.** The five successful swaps used ten consecutive signer nonces, 98 through 107. All ten bid and settlement hashes match the archived receipts. Six recorded solver restarts occurred during the four-swap run, spanning bid persistence through settlement persistence. At the end, the solver and both Ethereum nonce readings agreed on 108. [Restart records][restarts] · [Nonce readings][final-nonce] · [Ethereum receipts][eth-fees]

For the November 18 rehearsal, I matched the five successful swaps to five distinct Monero transaction IDs, recipient-bound output nullifiers, proof requests and Ethereum settlement transactions. Recalculating the five proof fees from the published base fees, prices and usage gives **17.28079557194 PROVE**, exactly the recorded requester balance decrease. Their reported usage ranged from 7,859,993,247 to 7,910,483,105 prover gas units against the solver’s fixed limit of 10 billion. These records cover the solver revision used for that rehearsal. This review used source, release artifacts and archived receipts. [Settlement checks in the deployment harness][harness] · [Swap records][records] · [Ethereum receipts][eth-fees] · [Proof fees][proof-fees] · [Proof gas limit][proof-gas]

[availability]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/docs/ASSUMPTIONS.md#L35
[observe-payment]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/workflow.rs#L1956
[selection]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/monero_rpc.rs#L197
[relay-heights]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/preflight.rs#L416
[build-attempt]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/workflow.rs#L2223
[work-retry]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/runner.rs#L733
[monero-synced]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/cryptonote_protocol/cryptonote_protocol_handler.inl#L2406
[monero-disconnect]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/cryptonote_protocol/cryptonote_protocol_handler.inl#L2850
[rehearsal-failover]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/verified-release.json#L200
[rehearsal-rpc]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/live-measurements.json#L17
[schedule]: https://github.com/monero-project/monero/blob/05fa7646f4dcf073712a7eba7307a958909c9d0d/src/hardforks/hardforks.cpp#L75
[fork-rule]: https://github.com/monero-project/monero/blob/05fa7646f4dcf073712a7eba7307a958909c9d0d/src/cryptonote_basic/hardfork.cpp#L111
[header]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/monero.rs#L454
[links]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/lib.rs#L69
[startup]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/monero.rs#L418
[bid]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/preflight.rs#L140
[tip]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/preflight.rs#L389
[relay]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/workflow.rs#L1801
[work]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/monero.rs#L140
[escrow]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/contracts/src/EthXmrIntentSwap.sol#L203
[expiry]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/contracts/src/EthXmrIntentSwap.sol#L249
[form]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/components/IntentForm.tsx#L600
[receipt]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/lib/receipts.ts#L15
[transfer]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/rpc.rs#L855
[wallet]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/wallet/wallet2.cpp#L10266
[wallet-rpc]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/wallet/wallet_rpc_server.cpp#L1283
[amount]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/monero.rs#L184
[decode]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/ringct/rctOps.cpp#L734
[commitment]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/ringct/rctSigs.cpp#L1563
[public-values]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/evidence/sp1-6.10.0-network-proof/evm-verification.json#L8
[journal]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/crates/sp1/src/prover.rs#L791
[retry]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/crates/sp1/src/prover.rs#L1542
[request-id]: https://github.com/succinctlabs/network/blob/5c6fd544096a530df159259eb2ea85468d4c9392/crates/vapp/src/state.rs#L664
[price]: https://github.com/succinctlabs/network/blob/5c6fd544096a530df159259eb2ea85468d4c9392/crates/vapp/src/state.rs#L734
[charge]: https://github.com/succinctlabs/network/blob/5c6fd544096a530df159259eb2ea85468d4c9392/crates/vapp/src/state.rs#L902
[manifest]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/artifacts/MANIFEST.json#L8
[pins]: https://github.com/chainjump/chainjump-solver/blob/a0fcdd75e78cdf19878a8f165b1129159515769c/src/lib.rs#L75
[randomx]: https://github.com/chainjump/randomx-sp1/compare/6efd6ec399e270877ea447473c6d3566859cd398...af41b2c51b19d7a540ecbae781ad24ed569900d8
[binding]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/lib/fixtures/mainnet-deployment.json#L9
[readback]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/deployment-readback.json#L15
[harness]: https://github.com/chainjump/chainjump-deployment-test/blob/bb9e0c4807268b9e14167c35d1cbec334acdc197/src/chainjump_deployment_test/orchestrator.py#L7747
[records]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/verified-release.json#L41
[eth-fees]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/ethereum-cost-reconciliation.json
[proof-fees]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/proof-cost-reconciliation.json
[work-pending]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/monero.rs#L189
[admission-math]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/preflight.rs#L641
[admission-config]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/config/example.toml#L381
[admission-example]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/src/content/docs/solvers/operations/pricing-and-admission.md#L34
[decoder]: https://github.com/chainjump/randomx-sp1/blob/af41b2c51b19d7a540ecbae781ad24ed569900d8/randomx-sp1/src/lib.rs#L528
[rx-config]: https://github.com/tevador/RandomX/blob/12f2c2ffe2108d6cf54c391fee33c8bc3646cdab/src/configuration.h#L85
[seed]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/monero.rs#L1030
[rx-seed]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/crypto/rx-slow-hash.c#L179
[guest-target]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/difficulty.rs#L7
[xmr-target]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/cryptonote_basic/difficulty.cpp#L171
[restarts]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/verified-release.json#L144
[final-nonce]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/verified-release.json#L231
[exposure]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/config/example.toml#L322
[web-options]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/components/IntentForm.tsx#L59
[web-ceiling]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/lib/contract.ts#L21
[daemon-urls]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/config.rs#L992
[direct-routing]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/rpc.rs#L1453
[daemon-qualification]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/monero.rs#L414
[wallet-selection]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/rpc.rs#L738
[wallet-routing]: https://github.com/monero-project/monero/blob/85f036ba7019cd36f08e8a38a27c37ea7b522618/contrib/epee/src/abstract_http_client.cpp#L134
[wallet-payment-lookup]: https://github.com/monero-project/monero/blob/85f036ba7019cd36f08e8a38a27c37ea7b522618/src/wallet/wallet2.cpp#L13369
[wallet-confirm]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/workflow.rs#L3082
[confirmed-cache]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/workflow.rs#L1899
[relay-example]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/config/example.toml#L211
[solver-tree]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/monero.rs#L1044
[guest-tree]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/merkle.rs#L4
[monero-tree]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/crypto/tree-hash.c#L62
[proof-gas]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/lib.rs#L69
[revisions]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/verified-release.json#L5
[worker-retry]: https://github.com/chainjump/chainjump-solver/blob/8f3bb8f1a41c6977f72eaa8ef2beb7e6b3e6c3e7/src/runner.rs#L756
[rpc-synced]: https://github.com/monero-project/monero/blob/25baaafad81a6e202a0cb5ee6df0b2c9b8a6ec64/src/rpc/core_rpc_server.cpp#L380
