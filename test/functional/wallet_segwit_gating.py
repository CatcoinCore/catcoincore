#!/usr/bin/env python3
# Copyright (c) 2026 The Catcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that the wallet does not use SegWit or Taproot outputs before they are active.

Until SegWit is enabled on Catcoin, coins sent to a witness program cannot be
moved by their owner, and a version 1 (Taproot) program stays unusable until
Taproot is active too. So before activation the wallet must:

- refuse an explicitly requested p2sh-segwit or bech32 address,
- fall back to legacy when -addresstype or -changetype asks for one,
- refuse to pay to a witness program.

node0 activates SegWit at SEGWIT_HEIGHT. node1 has SegWit from genesis but
Taproot never active.
"""

from decimal import Decimal

from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SEGWIT_HEIGHT = 150
V0_ADDR = encode_segwit_address("rcat", 0, bytes(range(20)))
V1_ADDR = encode_segwit_address("rcat", 1, bytes(range(32)))
NOT_YET_SEGWIT = "cannot be used until SegWit is active on the chain (SegWit activates at block {})".format(SEGWIT_HEIGHT)


class WalletSegwitGatingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-segwitheight={}".format(SEGWIT_HEIGHT), "-vbparams=mweb:-2:0",
             "-addresstype=bech32", "-changetype=bech32"],
            ["-vbparams=mweb:-2:0", "-vbparams=taproot:-2:0", "-addresstype=bech32"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # The nodes run different consensus rules: keep them apart.
        self.setup_nodes()

    def address_type(self, node, addr):
        info = node.getaddressinfo(addr)
        if info["iswitness"]:
            return "bech32m" if info["witness_version"] == 1 else "bech32"
        return "p2sh" if info["isscript"] else "legacy"

    def run_test(self):
        self.test_before_segwit()
        self.test_after_segwit()
        self.test_segwit_without_taproot()

    def test_before_segwit(self):
        node = self.nodes[0]
        self.log.info("Before SegWit: addresses")
        # Default type (-addresstype=bech32) falls back to legacy
        addr = node.getnewaddress()
        assert_equal(self.address_type(node, addr), "legacy")
        assert_equal(self.address_type(node, node.getrawchangeaddress()), "legacy")
        for t in ["bech32", "p2sh-segwit"]:
            assert_raises_rpc_error(-4, "Error: {} addresses {}".format(t, NOT_YET_SEGWIT), node.getnewaddress, "", t)
            assert_raises_rpc_error(-4, "Error: {} addresses {}".format(t, NOT_YET_SEGWIT), node.getrawchangeaddress, t)
        pubkey = node.getaddressinfo(addr)["pubkey"]
        assert_raises_rpc_error(-4, NOT_YET_SEGWIT, node.addmultisigaddress, 1, [pubkey], "", "bech32")
        assert_equal(self.address_type(node, node.addmultisigaddress(1, [pubkey])["address"]), "p2sh")

        self.log.info("Before SegWit: payments")
        node.generatetoaddress(110, addr)
        assert node.getblockcount() + 1 < SEGWIT_HEIGHT
        for dest in [V0_ADDR, V1_ADDR]:
            assert_raises_rpc_error(None, "Cannot pay to a witness program (SegWit address) before SegWit activates at block {}".format(SEGWIT_HEIGHT),
                                    node.sendtoaddress, dest, 1)
            raw = node.createrawtransaction([], {dest: 1})
            assert_raises_rpc_error(None, "Cannot pay to a witness program", node.fundrawtransaction, raw)
        # A legacy payment works, and its change (-changetype=bech32) is legacy
        txid = node.sendtoaddress(node.getnewaddress("", "legacy"), 1)
        tx = node.getrawtransaction(txid, True)
        assert_equal(len(tx["vout"]), 2)
        for out in tx["vout"]:
            assert_equal(out["scriptPubKey"]["type"], "pubkeyhash")

    def test_after_segwit(self):
        node = self.nodes[0]
        self.log.info("SegWit active from the next block")
        node.generatetoaddress(SEGWIT_HEIGHT - 1 - node.getblockcount(), node.getnewaddress())
        assert_equal(node.getblockcount() + 1, SEGWIT_HEIGHT)
        assert_equal(self.address_type(node, node.getnewaddress()), "bech32")
        assert_equal(self.address_type(node, node.getrawchangeaddress()), "bech32")
        assert_equal(self.address_type(node, node.getnewaddress("", "p2sh-segwit")), "p2sh")
        txid = node.sendtoaddress(V0_ADDR, 1)
        node.sendtoaddress(V1_ADDR, 1)
        node.generate(1)
        assert_equal(node.gettransaction(txid)["confirmations"], 1)
        assert_equal(node.getblockchaininfo()["softforks"]["segwit"]["active"], True)

    def test_segwit_without_taproot(self):
        node = self.nodes[1]
        self.log.info("SegWit active, Taproot not active")
        assert_equal(self.address_type(node, node.getnewaddress()), "bech32")
        node.generatetoaddress(110, node.getnewaddress())
        assert_raises_rpc_error(None, "Cannot pay to a Taproot address before Taproot is active", node.sendtoaddress, V1_ADDR, 1)
        # Paying to v0 works, and the change is bech32
        txid = node.sendtoaddress(V0_ADDR, Decimal("1.5"))
        tx = node.getrawtransaction(txid, True)
        types = sorted(out["scriptPubKey"]["type"] for out in tx["vout"])
        assert_equal(types, ["witness_v0_keyhash", "witness_v0_keyhash"])


if __name__ == '__main__':
    WalletSegwitGatingTest().main()
