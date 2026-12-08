# Raven Core 5.0.1 release notes

5.0.1 follows the same chain rules, version bits and activation dates as 5.0.0.
It fixes node, mempool, P2P and wallet bugs found in the review of v5.0.1-rc1.

## Action for index nodes that ran v5.0.1-rc1

v5.0.1-rc1 changed how the address and spent indexes are written (FINDING-209).
That change is withdrawn. On a node that ran rc1 with `-addressindex` or
`-spentindex`, a reorg combined with an unclean shutdown could leave rows for a
block outside the active chain, so `getaddressbalance`, `getaddressutxos` and
`getaddressdeltas` could report funds that don't exist. Restart such nodes once
with `-reindex`.

Nodes that never ran rc1, or ran it without these indexes, need no action.

## Address index after an unclean shutdown

The address and spent indexes are written when a block connects or
disconnects, before the coin cache is flushed. This is the 5.0.0 behaviour.
If the node is killed and the chain also reorganizes before it restarts, the
index can keep rows for blocks that are no longer in the active chain, without
a warning. Operators of explorers, exchanges and other index nodes should
restart with `-reindex` after an unclean shutdown that may have coincided with
a reorg.

## Fixes

- FINDING-210: an asset-index node can disconnect a block holding an
  out-of-range mineable claim without shutting down. New claims outside
  `1..MAX_MONEY` were already rejected.

- FINDING-212: when a block changes a qualifier tag, a restricted asset's
  verifier, or a global freeze, the mempool now evicts the transactions that
  became invalid, with their descendants. Before, none were evicted, and
  `getblocktemplate` could fail until the mempool cleared. Miners should
  upgrade.
- FINDING-213: a reorg back across asset-authorization (bit 14) activation
  removes native P2AH payments that are no longer allowed from the mempool.
- FINDING-214: once post-quantum rules are active, a peer that relays a
  witness spend failing consensus script checks is disconnected and banned
  (DoS 100), on direct relay and through the orphan pool. Policy-only failures
  are unchanged. The reject reason for such transactions is now
  `mandatory-script-verify-flag-failed (...)`, not
  `non-mandatory-script-verify-flag (...)`.
- FINDING-215: `spendassetauth` can release an owner token held at a
  one-of-two P2AH by using the other token.
- FINDING-216: on a build with an unpatched Berkeley DB, `encryptwallet` now
  refuses before changing anything (error -16), and the wallet stays
  unencrypted and usable. Before, it encrypted the keys and then left a node
  that would not start.

## Builds with a system Berkeley DB

Wallet encryption needs the patched Berkeley DB 4.8 from `depends`, which
clears new database pages in full (FINDING-168). Builds configured with
`--with-incompatible-bdb`, or with an unpatched 4.8, run but refuse
`encryptwallet`.

## -maxuploadtarget

Raven Core 5.0 raised the maximum serialized block size to 16 MB. The upload
target keeps a day's worth of maximum-size blocks, about 22 GB, for relaying new
blocks, so with `-maxuploadtarget` below about 22,000 MiB a node never serves
historical blocks. In 4.x the threshold was about 11 GB.

## Test gate

- Thirteen functional tests were committed without the executable bit, and
  `feature_addressindex_flush.py` had CRLF line endings, so a clean
  `test_runner.py --extended` run crashed before finishing.
- Nine tests, including the RIP-25 reject, network, persistence, RPC-matrix
  and model suites, were not registered in `test_runner.py`, so they never
  ran. They are registered now, and an unregistered test script now stops the
  runner instead of only printing a warning.
