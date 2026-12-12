SegWit activation on Catcoin mainnet
====================================

Starting at block **465000**, Catcoin mainnet enforces these soft forks together:

| Fork | BIPs | Effect |
|---|---|---|
| CHECKLOCKTIMEVERIFY | BIP65 | `OP_CHECKLOCKTIMEVERIFY` is enforced; block `nVersion` must be at least 4 |
| Strict DER signatures | BIP66 | Non-DER ECDSA signatures are invalid; block `nVersion` must be at least 3 |
| CHECKSEQUENCEVERIFY | BIP68, BIP112, BIP113 | Relative lock-times, `OP_CHECKSEQUENCEVERIFY`, and median-time-past for lock-time checks |
| Segregated Witness | BIP141, BIP143, BIP147 | Witness programs are validated, blocks may carry witness data, NULLDUMMY is enforced; block `nVersion` must have the top bits set (`0x20000000`) |
| Taproot | BIP340, BIP341, BIP342 | Already active by height from 460000, but its rules are checked inside witness validation, so they take effect here too |

Blocks below 465000 are validated exactly as before, whether a node is
syncing for the first time, reindexing or reorganizing. Nothing about the
existing chain is re-evaluated.

Why
---

These soft forks were never activated on Catcoin mainnet (`SegwitHeight =
INT_MAX`). Activating them:

- **lets witness transactions be mined.** Until now blocks may not carry
  witness data, so SegWit transactions wait in mempools until they expire,
  and coins sent to a SegWit or Taproot address (bech32 `cat1...` or
  P2SH-wrapped SegWit) cannot be moved by their owner. **Do not send coins to
  SegWit or Taproot addresses before block 465000.** The wallet's default
  address type is legacy;
- **brings the script rules in line with upstream** (CLTV, CSV, strict DER,
  NULLDUMMY);
- **is a prerequisite for planned post-quantum outputs**, which need witness
  space for their keys and signatures.

Choice of height
----------------

The tip was 458108 when the height was chosen, with blocks arriving about
every 11.2 minutes on average over the previous 5000 blocks, so 465000 is
about 6900 blocks (seven to eight weeks) away. Mining is concentrated in a
few pools, so miners can upgrade within that time; node operators, exchanges
and wallet services should upgrade as soon as the release is out.

These are fixed activation heights, not versionbits deployments, so the
height need not fall on a boundary of the 10000-block versionbits window.
The unknown-soft-fork warning (`MinBIP9WarningHeight`) starts one window
later, at 475000.

Every block from 437571 to the tip used `nVersion = 0x20000000`, so the new
header-version rules do not affect any current miner.

Node operators
--------------

- **Upgrade before block 465000.** A node that is still running an old version
  when 465000 passes keeps following the chain (this is a soft fork), but it
  does not check witness data and is served blocks with the witness data
  stripped.
- **Upgrading after 465000 costs a partial re-download.** On first start, an
  upgraded node disconnects and re-downloads every block from 465000 to its
  tip, because the copies it stored lack witness data.
- **Pruned nodes that upgrade after 465000** may be unable to rewind if the
  needed blocks have been pruned, and then need a full resync. Upgrade pruned
  nodes before 465000.
- Upgraded nodes advertise `NODE_WITNESS` straight away. After 465000 they can
  only download full blocks from other upgraded nodes, so how many nodes
  upgrade early matters.

Miners and pools
----------------

- `getblocktemplate` already requires the `segwit` and `mweb` rules, so pool
  software already uses the SegWit template format.
- From 465000, templates carry `default_witness_commitment`. When a block
  includes witness transactions, its coinbase **must** contain that commitment,
  or the block is invalid (`unexpected-witness`). Standard Litecoin-derived pool
  software already handles this.
- Before 465000, blocks built by upgraded nodes include a zero-value
  `OP_RETURN` witness commitment output. Old nodes accept it.

Mempool behaviour before activation
-----------------------------------

- SegWit v0 transactions are accepted into the mempool but not mined until
  465000 (unchanged from upstream).
- Taproot spends are rejected as non-standard (`bad-txns-nonstandard-inputs`)
  until SegWit is active, even though the Taproot deployment itself is ACTIVE
  from 460000. Before SegWit, Taproot spends can be neither validated nor
  mined. Tested by `test/functional/feature_taproot_needs_segwit.py`.

Wallet
------

Until SegWit is active the wallet does not hand out p2sh-segwit or bech32
addresses (an `-addresstype` or `-changetype` asking for one falls back to
legacy, and an explicit request is refused), and it refuses to pay to a
witness program. Taproot addresses are refused until Taproot is active as
well. Raw transactions built and signed by hand are not checked. Tested by
`test/functional/wallet_segwit_gating.py`.

Testnets and regtest
--------------------

Testnets 1-5 are unchanged; SegWit stays disabled there until a live testnet
is chosen. Regtest activates SegWit at block 0, or at `-segwitheight=<n>`.

Not included
------------

The wallet still cannot create Taproot outputs or sign Schnorr signatures, and
its default address type remains legacy. Taproot wallet support is separate
work.
