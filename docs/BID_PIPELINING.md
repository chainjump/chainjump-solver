# Bid submission and confirmation

Several bids may await Ethereum confirmation at once. Fresh admission still
serializes exact Monero input reservation, EVM nonce allocation, signing, and
the first private broadcast. Each bid's raw transaction is durable before
submission, and a positive response for that exact transaction is durably
recorded before the next bid may use the signer while its receipt is pending.

`bid_broadcast_acknowledged` records only that RPC response. It does not consume
the nonce, prove inclusion, confirm an award, or authorize an XMR relay. Those
steps retain their existing canonical receipt and post-auction checks. The
acknowledgement merely allows another independently funded, input-backed bid
to use the next durable nonce while a receipt is pending.

An unacknowledged submission without a confirmed receipt, recovery error,
confirmed bond loss, unresolved wallet preparation, ambiguous proof submission,
or settlement broadcast still blocks new exposure. Old state snapshots without
the acknowledgement field load conservatively and attempt exact-byte replay
before admission reopens.
Unacknowledged transactions retain nonce-priority recovery; rebroadcasts never
allocate another nonce. The existing inclusion-timeout and dedicated-EOA
assumptions remain unchanged.

Writer acknowledgements are not a prerequisite for canonical receipt recovery.
After any failed broadcast, bids, settlements, and terminal nonce cleanup still
check the exact transaction's receipt through the configured read providers.
A valid receipt can consume the nonce without setting `bid_broadcast_acknowledged`;
an RPC failure, null lookup, or `nonce too low` error alone cannot. This also
allows restart recovery when the transaction was mined before the crash but
every private writer now rejects replay and cannot retrieve it.
If that read pass finds no valid canonical receipt, recovery returns for the
normal worker retry instead of waiting out the receipt timeout before retrying
delivery. Acknowledged submissions retain the normal receipt polling behavior.

The full SP1 program key is generated offline for the exact release and embedded
in both binaries. Startup loads and validates it before runner readiness; first
admission and process restarts never derive it. Release validation reproduces
the artifact from the pinned ELF and verifies the retained proof with the loaded
key. See [the artifact instructions](../artifacts/README.md).

SP1 program registration is still confirmed once per process and shared by concurrent
admissions and later retries. Only a successful check of the reviewed immutable
program is reused; failed or cancelled checks remain retryable, and restarting
the process requires confirmation again. Quotes, auction parameters, requester
balances, wallet synchronization, and final bid-signing checks are not cached by
this optimization.
