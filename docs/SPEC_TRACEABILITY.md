# Solver specification traceability

This record maps the solver-facing requirements in `../chainjump/SPECIFICATION.md` to the
deployment-candidate implementation. It is not an independent audit or a mainnet authorization.

| Specification requirement | Implementation boundary | Local evidence |
| --- | --- | --- |
| Validate the complete intent before every bid: address, network, amount/economics, height, difficulty, link/time budget, proving and EVM latency | `preflight::preflight`, `validate_intent_policy`, `validate_settlement_strategy`; `workflow::place_bid` always invokes preflight before signing a new bid | Preflight policy regressions cover malformed and valid-checksum wrong-network addresses, wallet disagreement, unsupported/uneconomic amounts, exact `tip + 1` acceptance and `tip + 2` rejection, stale heights, the exact 7,200-second window floor, the exact four-times-network difficulty boundary, and configured timing/probability limits |
| Stop new bids on unavailable or anomalous pricing without stranding commitments | `pricing::PriceOracle` requires KuCoin and Kraken ticker/OHLC success, exact 60-minute coverage, and 10% component-price and provider-ratio TWAP bounds; repeated prices are valid but duplicate/missing timestamps are not. Only `observed` invokes pricing | Exact 80/20 ratio arithmetic, response-shape, complete-window, duplicate-minute, repeated-value, and exact deviation-boundary tests; every later durable phase maps directly to recovery/payment/proof/settlement |
| Use a refund-compatible bidding address | Preflight rejects bidder bytecode unless `allow_contract_bidder` is explicitly reviewed; it also reserves exact bond and capped transaction gas | Configuration/preflight tests and production-contract refund tests in the pinned protocol suite |
| Wait for the auction result to reach assumed EVM finality before paying | `confirm_award` persists the first auction-closed block number/hash, requires configured canonical depth, checks the exact winner/quote/snapshot, and revalidates the anchor immediately before Monero relay | Mock Ethereum tests accept the canonical anchor and reject a deep reorganization; state schema requires the anchor |
| Do not trust one Ethereum provider at an irreversible boundary | `ChainjumpContract` requires distinct-host primary and secondary providers to agree on contract reads, shared canonical blocks, simulations, and receipts; only nonce selection and broadcast use the primary. State recovers the signer and validates chain/contract/calldata/hash plus unique contiguous nonces | Provider-disagreement, raw-transaction binding, nonce-gap, and canonical receipt/reorg regressions fail closed |
| Construct one ordinary Monero payment with one recipient output large enough for the winning quote | Authenticated loopback official wallet identity/height is checked with `get_address`/`get_height`; `transfer` fixes one destination, exact amount, ring size 16, `unlock_time = 0`, and `do_not_relay = true`; confirmation requires exactly one awarded wallet destination/amount | Strict identity/height/transfer RPC mocks plus complete witness-builder fixture |
| Recover interrupted preparation without duplicating a payment; propagate only the durably prepared payment | `payment_preparing` automatically repeats the official wallet's uncommitted `do_not_relay` call; after durable preparation and relay, recovery uses the stored txid/bytes, and after two observed blocks those exact bytes are sent once to one durably selected propagation-only daemon | Preparation-phase retry regression, exact two-block boundary, wallet raw-byte retention, and daemon submission regressions |
| Use a distinct transaction ID per swap and do not batch swap payments | State validation rejects a txid assigned to two swaps; preparation checks all local records and on-chain `usedTxid`; one-destination transfer construction prevents protocol batching | State duplicate-txid regression and Foundry test proving one txid cannot settle two live swaps |
| Bind the outgoing proof to the exact swap message and selected output | `payment_proof_message`, strict OutProofV2 decoder, and `WitnessBuilder` invoke the production predicate locally for every candidate association | Fixed message/tuple vectors and mocked end-to-end witness build |
| Supply the fixed guest witness to a remote prover; never trust returned journal/proof implicitly | The state-driven runner uses the official SP1 SDK; requester identity, ELF SHA/vkey, program registration, quote/balance/caps are checked before new bids, and exact public values, Groth16 route, request caps, and downloaded proof are checked locally before durable output. Requester nonce/time state and filtered history automate interrupted submission recovery | Default/all-features compile and lint, ELF/vkey and recovery-filter fail-closed tests, Rust/Solidity 320-byte public-values fixture |
| Stop new exposure globally when committed recovery is unhealthy without abandoning funds | `runner` persists `recovery_required` on committed errors, re-arms it after restart, blocks bid admission while any hold exists, and continues every committed worker. State/trust corruption and worker panic exit fatally | State phase/hold validation and runner phase mapping; deployment rehearsal remains required for live dependency failures |
| Submit the proof-bound txid before the deadline | Settlement reconstructs calldata from durable txid/proof state, simulates it, signs and stores exact raw EIP-1559 bytes before broadcast, then checks canonical confirmations and `usedTxid` | Ethereum RPC receipt/reorg tests and Foundry production-contract settlement/deadline/rollback tests |
| Reject unsupported encodings, versions, sizes, paths, and link counts | Host parsing is bounded and canonical; witness construction calls the pinned production predicate before proof submission | Monero vectors, varint/Base58 properties, tree boundary tests, witness fixture, and the pinned protocol's differential suite |

## Release gates outside this implementation

The following specification/deployment requirements remain open and cannot be represented by a
local unit test:

- independent audits of the guest, Monero cryptography, RandomX integration, Solidity accounting
  and refund gas, verifier integration, economics, privacy, solver operations, and recovery;
- a fresh fulfilled Groth16 request for the current reviewed ELF/vkey, measured cycle/PGU and latency
  evidence, local SP1 verification, and a read-only canonical mainnet gateway call;
- deployment of the reviewed immutable runtime, independently verified address/code hash/getters,
  production configuration binding, custody rehearsal, and signed go/no-go approval.

The task prohibited network proof generation, so the fresh-proof gate intentionally remains open.
See `DEPLOYMENT_CHECKLIST.md` and `VALIDATION.md` for the authoritative release record.
