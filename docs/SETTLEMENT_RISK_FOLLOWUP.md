# Settlement risk review, November 19, 2026

I found one condition in which an honest solver could pay XMR and lose its bond at a Monero network upgrade. The published Monero mainnet activation table checked for this review ends at block version 16. I found no additional critical defect in the current version 16 paths reviewed below. [Monero mainnet activation table][schedule]

## An upgrade can strand an otherwise valid payment

The settlement proof requires version 16 for the block containing the payment and every block linking it to qualifying RandomX work. The solver checks the block version when qualifying a daemon at startup. Before bidding and before its first XMR relay, it reads the current tip and difficulty without comparing the tip version with the proof’s requirement. [Proof format][header] · [Block links and work][links] · [Startup qualification][startup] · [Bid admission][bid] · [Live tip check][tip] · [Payment relay][relay]

**Impact hypothesis.** A payment included under version 16 could still need a later block to meet the agreed difficulty. If the network changes version first, the recipient could receive the XMR while the mainnet chain can no longer supply the version 16 work the solver needs for that payment. At expiry the creator can reclaim the ETH principal and the solver’s entire bond, set at 5% of the ETH principal and rounded down to whole wei. The contract can still settle a payment backed by qualifying version 16 work before its Ethereum deadline. [Monero version rule][fork-rule] · [Witness selection][work] · [Settlement][escrow] · [Expiry payout][expiry] · [Deployment parameters][readback]

**Future direction.** Check the supported Monero version at bid admission and first payment relay. Once a new mainnet activation height is announced, stop admitting swaps early enough for outstanding payments to obtain qualifying work under the old rules. Keep proof generation and Ethereum settlement available for payments that already have that work.

## Other paths checked

- **User funding.** The website sends the reviewed recipient, ETH principal and minimum XMR to the contract. Its receipt check matches the funding event against those terms, the wallet, payment height, difficulty and settlement window. [Wallet request][form] · [Funding receipt][receipt]
- **Monero payments using multiple inputs.** The solver requests one destination and checks the returned amount before bidding. The reference wallet accumulates partial input contributions to the original destination. Its `transfer` RPC rejects a result requiring multiple transactions. I found no ordinary multi-input case here that would split the award into unprovable payments. [Solver transfer][transfer] · [Wallet destination accounting][wallet] · [Monero RPC][wallet-rpc]
- **Amount credited to the recipient.** The proof checks the recipient’s output key, view tag, amount and commitment at the same output index. Its amount decoding and commitment calculation agree with Monero’s reference implementation. I also decoded the retained Ethereum proof’s 352-byte public statement. Its seven fields re-encode to the exact bytes recorded for verification. [Payment checks][amount] · [Monero amount decoding][decode] · [Monero commitment check][commitment] · [Ethereum proof record][public-values]
- **Paid proof retries.** The solver journals the signed request before sending it and reuses the same signed bytes when delivery is uncertain. Succinct’s published clearing code derives the request ID from the signed request and signer, rejects a second clearing of that ID, and checks the signed price and gas limits. A replacement is a separately authorized expense. [Request journal][journal] · [Recovery][retry] · [Request identity][request-id] · [Price limit][price] · [Gas limit][charge]
- **Release identity.** The retained proof program’s SHA-256 digest and both its Ethereum and Succinct verification-key identifiers match the solver’s pins. Between the RandomX revision pinned by the protocol and the revision used for the rehearsal, only the standalone proof requester’s build settings and README changed. The website’s contract bytecode hashes to the value in both archived Ethereum deployment observations, which also record the expected program key, verifier address and route selector. [Protocol manifest][manifest] · [Solver pins][pins] · [RandomX revisions][randomx] · [Website contract][binding] · [Deployment observations][readback]

For the November 18 rehearsal, I matched the five successful swaps to five distinct Monero transaction IDs, recipient-bound output nullifiers, proof requests and Ethereum settlement transactions. Recalculating the five proof fees from the published base fees, prices and usage gives **17.28079557194 PROVE**, exactly the recorded requester balance decrease. These records cover the solver revision used for that rehearsal. This review used source, release artifacts and archived receipts. [Settlement checks in the deployment harness][harness] · [Swap records][records] · [Ethereum receipts][eth-fees] · [Proof fees][proof-fees]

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
