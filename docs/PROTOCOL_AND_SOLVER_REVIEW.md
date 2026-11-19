# Chainjump protocol and solver review

The November 19, 2026 static review followed an intent from the website through Monero payment, proof generation, Ethereum settlement, and solver recovery. The two findings concern whether the solver can finish an award on time. Their frequency, duration, and effect on completed swaps remain unmeasured.

## Solver reliability findings

### Wallet priority after the first-payment cutoff

An awarded swap may retain priority in the shared wallet queue from the cutoff for starting its first Monero payment until its settlement deadline. [Wallet scheduling][queue] · [Payment cutoff][cutoff] · [Deadline handling][deadline]

The **impact hypothesis** is that another eligible award could miss its own payment cutoff while waiting for the wallet.

### Monero endpoint availability after startup

The solver caches endpoint qualification after a single startup check. An endpoint unavailable during that check may remain excluded until the solver restarts, even if the endpoint has recovered. [Qualification][qualification] · [Endpoint selection][selection]

The **impact hypothesis** is that an in-progress swap could miss its settlement deadline if it needs Monero data and the remaining eligible endpoints cannot supply it in time.

## Paths checked

| Stage | What the review traced | Source paths |
| --- | --- | --- |
| Website funding | Contract selection, the intent terms submitted for signature, and the terms checked on the funding receipt. | [src/lib/contract.ts][site-contract] · [src/components/IntentForm.tsx][form] · [src/lib/receipts.ts][receipt] |
| Monero payment proof | The recipient, selected output, and amount from payment verification through encoding the public values for settlement. | [crates/protocol/src/monero.rs][payment] · [crates/protocol/src/witness.rs][journal] |
| Inclusion and work | Transaction inclusion, block links, and the guest’s RandomX computation and difficulty check. | [crates/protocol/src/merkle.rs][inclusion] · [crates/protocol/src/lib.rs][predicate] · [program/src/main.rs][guest] · [randomx-sp1/src/lib.rs][randomx] |
| Ethereum escrow | Winner selection, payment reuse checks, and the destinations of ETH on settlement and expiry. | [contracts/src/EthXmrIntentSwap.sol][escrow] |
| Solver commitments | Bid pricing, exposure checks, and the record of the prepared Monero payment and its reserved inputs. | [src/pricing.rs][pricing] · [src/preflight.rs][preflight] · [src/workflow.rs][reservation] |
| Proving and settlement | Local proof and public-value verification, followed by signing the Ethereum settlement transaction. | [crates/sp1/src/prover.rs][verify] · [src/ethereum.rs][signing] |
| Recovery | Wallet priority among awards, deadline handling, and endpoint eligibility for work already in progress. | [src/state.rs][queue] · [src/runner.rs][deadline] · [src/monero_rpc.rs][selection] |
| Release identity | The retained guest, the solver’s verification key, and the recorded Ethereum deployment parameters. | [artifacts/MANIFEST.json][manifest] · [crates/sp1/src/program_key.rs][program-key] · [deployment-readback.json][readback] |

## Future directions

1. Evaluate whether an award past its first-payment cutoff should yield wallet priority while the solver continues tracking its settlement deadline. Compare the time other eligible awards spend waiting with the time remaining in their payment windows.
2. Evaluate requalifying previously unavailable endpoints for in-progress swaps using the existing suitability checks. Measure the interval between an endpoint becoming healthy and the solver being able to use it again.
3. For both findings, compare those delays with actual award completion and missed deadlines before assigning an operational priority.

[queue]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/state.rs#L1116
[cutoff]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/workflow.rs#L3470
[deadline]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/runner.rs#L997
[qualification]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/monero_rpc.rs#L262
[selection]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/monero_rpc.rs#L148
[site-contract]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/lib/contract.ts#L7
[form]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/components/IntentForm.tsx#L600
[receipt]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/src/lib/receipts.ts#L15
[payment]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/monero.rs#L145
[journal]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/witness.rs#L178
[inclusion]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/merkle.rs#L4
[predicate]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/crates/protocol/src/lib.rs#L54
[guest]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/program/src/main.rs#L7
[randomx]: https://github.com/chainjump/randomx-sp1/blob/af41b2c51b19d7a540ecbae781ad24ed569900d8/randomx-sp1/src/lib.rs#L177
[escrow]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/contracts/src/EthXmrIntentSwap.sol#L203
[pricing]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/pricing.rs#L316
[preflight]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/preflight.rs#L84
[reservation]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/workflow.rs#L839
[verify]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/crates/sp1/src/prover.rs#L2295
[signing]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/src/ethereum.rs#L1804
[manifest]: https://github.com/chainjump/chainjump/blob/fa9ee4cb7c37ffb76eb20be6e1ce6b952c0edc50/artifacts/MANIFEST.json
[program-key]: https://github.com/chainjump/chainjump-solver/blob/f60b0abd11a64508d8f1b42beba08672bc1de52c/crates/sp1/src/program_key.rs#L94
[readback]: https://github.com/chainjump/chainjump-website/blob/7d5f57c8d0652459508cdf47e017f2b3efc4fbfd/docs/release-evidence/2026-11-18/deployment-readback.json
