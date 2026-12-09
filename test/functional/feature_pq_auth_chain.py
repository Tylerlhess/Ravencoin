#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Every owner named by a P2AH must trace back to a PQ-anchored owner.

A token cannot be deposited into a vault that names that token. A deposit
into a vault whose mover sits in a vault this token authorizes is the same
failure: the walk never reaches an anchored owner outside the loop.
"""

from decimal import Decimal

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class PQAuthChainTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-fallbackfee=0.0001",
            "-vbparams=pq_assets:0:999999999999",
            "-assetindex", "-txindex",
        ]]

    def run_test(self):
        node = self.nodes[0]
        node.generate(861)
        while node.getblockchaininfo()["bip9_softforks"]["mineable_assets"]["status"] != "active":
            node.generate(100)
        forks = node.getblockchaininfo()["bip9_softforks"]
        assert_equal(forks["assetauth"]["status"], "active")
        assert_equal(forks["pq_assets"]["status"], "active")

        holder_a = node.getnewpqassetaddress()
        holder_e = node.getnewpqassetaddress()
        pq_a = holder_a.split("|")[1]
        pq_e = holder_e.split("|")[1]
        node.issue("ALPHA", 1, holder_a)
        node.issue("ECHO", 1, holder_e)
        node.generate(1)
        node.sendmany("", {pq_a: 1, pq_e: 1})
        node.generate(1)

        loop = node.addassetauthaddress(1, ["ECHO!", "ALPHA!"])["address"]
        assert_raises_rpc_error(-25, "lock it permanently", node.transfer, "ECHO!", 1, loop)

        vault_a = node.addassetauthaddress(1, ["ALPHA!"])["address"]
        moved = node.transfer("ECHO!", 1, vault_a)[0]
        node.generate(1)
        raw = node.getrawtransaction(moved, True)
        carriers = [out for out in raw["vout"] if out["scriptPubKey"]["type"] == "nulldata"]
        assert_equal(len(carriers), 1)

        vault_e = node.addassetauthaddress(1, ["ECHO!"])["address"]
        assert_raises_rpc_error(-25, "anchored", node.transfer, "ALPHA!", 1, vault_e)

        self.restart_node(0)
        node = self.nodes[0]
        holder_d = node.getnewpqassetaddress()
        node.issue("DELTA", 1, holder_d)
        node.generate(1)
        node.sendmany("", {holder_d.split("|")[1]: 1})
        node.generate(1)
        again = node.transfer("DELTA!", 1, vault_a)[0]
        node.generate(1)
        second = node.getrawtransaction(again, True)
        assert_equal([out for out in second["vout"] if out["scriptPubKey"]["type"] == "nulldata"], [])

        holder_f = node.getnewpqassetaddress()
        node.issue("FOXT", 1, holder_f)
        node.generate(1)
        node.sendmany("", {holder_f.split("|")[1]: 1})
        node.generate(1)
        fee_address = node.getnewaddress()
        node.sendtoaddress(fee_address, Decimal("1"))
        node.generate(1)
        fresh = node.addassetauthaddress(1, ["DELTA!"])["address"]
        owner = node.listmyassets("FOXT!", True)["FOXT!"]["outpoints"][0]
        pq_f = holder_f.split("|")[1]
        anchor = next(coin for coin in node.listunspent(1, 9999999, [pq_f]) if coin["amount"] > 0)
        fund = node.listunspent(1, 9999999, [fee_address])[0]
        change = fund["amount"] + anchor["amount"] - Decimal("0.1")
        raw_hex = node.createrawtransaction(
            [{"txid": owner["txid"], "vout": owner["vout"]},
             {"txid": anchor["txid"], "vout": anchor["vout"]},
             {"txid": fund["txid"], "vout": fund["vout"]}],
            {fresh: {"transfer": {"FOXT!": 1}}, node.getnewaddress(): change})
        signed = node.signrawtransaction(raw_hex)
        assert_equal(signed["complete"], True)
        assert_raises_rpc_error(-26, "bad-txns-assetauth-chain", node.sendrawtransaction, signed["hex"])


if __name__ == "__main__":
    PQAuthChainTest().main()
