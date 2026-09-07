# Bid submission and confirmation

Several bids may await Ethereum confirmation at once. Fresh admission still
serializes exact Monero input reservation, EVM nonce allocation, signing, and
the first private broadcast. Each bid's raw transaction is durable before
submission, and a positive response for that exact transaction is durably
recorded before the next bid may use the signer.

`bid_broadcast_acknowledged` records only that RPC response. It does not consume
the nonce, prove inclusion, confirm an award, or authorize an XMR relay. Those
steps retain their existing canonical receipt and post-auction checks. The
acknowledgement merely allows another independently funded, input-backed bid
to use the next durable nonce while a receipt is pending.

An unacknowledged submission, recovery error, confirmed bond loss, unresolved
wallet preparation, ambiguous proof submission, or settlement broadcast still
blocks new exposure. Old state snapshots without the acknowledgement field
load conservatively and require exact-byte replay before admission reopens.
Unacknowledged transactions retain nonce-priority recovery; rebroadcasts never
allocate another nonce. The existing inclusion-timeout and dedicated-EOA
assumptions remain unchanged.

SP1 program registration is confirmed once per process and shared by concurrent
admissions and later retries. Only a successful check of the reviewed immutable
program is reused; failed or cancelled checks remain retryable, and restarting
the process requires confirmation again. Quotes, auction parameters, requester
balances, wallet synchronization, and final bid-signing checks are not cached by
this optimization.
