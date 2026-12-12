#!/usr/bin/env python3
# Copyright (c) 2026 The Catcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that Taproot spends are only standard once SegWit is active.

Taproot rules are enforced inside the witness program check, which only runs
once SegWit (BIP141) is active, and blocks may not carry witness data before
then. So on a chain where the Taproot deployment is ACTIVE but SegWit is not,
a Taproot spend can be neither validated nor mined, and the mempool must not
accept it.

Regtest runs Taproot as always active, so start the node with a SegWit
activation height and check:

- before activation, a valid Taproot script-path spend is rejected from the
  mempool as non-standard, even one block before the activation height;
- from the block before activation onwards (when the next block enforces
  SegWit), the same spend is accepted and is mined.
"""

from test_framework.descriptors import descsum_create
from test_framework.key import ECKey, compute_xonly_pubkey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ToHex,
)
from test_framework.script import (
    CScript,
    OP_EQUAL,
    OP_HASH160,
    OP_TRUE,
    hash160,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SEGWIT_HEIGHT = 300
# ~2,000 sat/vB for these ~100 vB transactions: above the 1,000 sat/vB relay
# minimum and below the default 10,000 sat/vB maxfeerate.
FEE = 200000


class TaprootNeedsSegwitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-segwitheight={}".format(SEGWIT_HEIGHT),
            "-vbparams=mweb:-2:0",
        ]]

    def run_test(self):
        node = self.nodes[0]

        # Coinbases pay to P2SH(OP_TRUE): spendable without keys or witness,
        # and standard to spend.
        redeem_script = CScript([OP_TRUE])
        p2sh_spk = CScript([OP_HASH160, hash160(redeem_script), OP_EQUAL])
        mine_desc = descsum_create("raw({})".format(p2sh_spk.hex()))
        mine = lambda n: node.generatetodescriptor(n, mine_desc)
        mine(150)

        # A Taproot output with a single OP_TRUE leaf, spent by script path.
        privkey = ECKey()
        privkey.generate()
        internal_key, _ = compute_xonly_pubkey(privkey.get_bytes())
        taproot = taproot_construct(internal_key, [("always", CScript([OP_TRUE]))])
        leaf = taproot.leaves["always"]
        control_block = bytes([leaf.version + taproot.negflag]) + internal_key + leaf.merklebranch

        self.log.info("Create a Taproot output before SegWit activation (no witness needed)")
        coinbase_txid = node.getblock(node.getblockhash(1))["tx"][0]
        coinbase_value = int(round(node.gettxout(coinbase_txid, 0)["value"] * COIN))
        fund = CTransaction()
        fund.vin = [CTxIn(COutPoint(int(coinbase_txid, 16), 0), CScript([redeem_script]))]
        fund.vout = [CTxOut(coinbase_value - FEE, taproot.scriptPubKey)]
        fund.rehash()
        node.sendrawtransaction(ToHex(fund))
        mine(1)
        assert_equal(node.gettxout(fund.hash, 0)["scriptPubKey"]["type"], "witness_v1_taproot")

        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(fund.sha256, 0))]
        spend.vout = [CTxOut(coinbase_value - 2 * FEE, p2sh_spk)]
        spend.wit.vtxinwit = [CTxInWitness()]
        spend.wit.vtxinwit[0].scriptWitness.stack = [bytes(leaf.script), control_block]
        spend.rehash()
        spend_hex = ToHex(spend)

        info = node.getblockchaininfo()
        assert_equal(info["softforks"]["taproot"]["active"], True)
        assert_equal(info["softforks"]["segwit"]["active"], False)

        self.log.info("Taproot spend is non-standard while SegWit is inactive")
        assert_raises_rpc_error(-26, "bad-txns-nonstandard-inputs", node.sendrawtransaction, spend_hex)

        self.log.info("...including when the next block is the last one before activation")
        mine(SEGWIT_HEIGHT - 2 - node.getblockcount())
        assert_equal(node.getblockcount(), SEGWIT_HEIGHT - 2)
        assert_raises_rpc_error(-26, "bad-txns-nonstandard-inputs", node.sendrawtransaction, spend_hex)

        self.log.info("Taproot spend is accepted once the next block enforces SegWit")
        mine(1)
        assert_equal(node.getblockcount(), SEGWIT_HEIGHT - 1)
        assert_equal(node.sendrawtransaction(spend_hex), spend.hash)

        self.log.info("...and it is mined in the activation block")
        block_hash = mine(1)[0]
        assert_equal(node.getblockcount(), SEGWIT_HEIGHT)
        assert spend.hash in node.getblock(block_hash)["tx"]
        assert_equal(node.getblockchaininfo()["softforks"]["segwit"]["active"], True)


if __name__ == '__main__':
    TaprootNeedsSegwitTest().main()
