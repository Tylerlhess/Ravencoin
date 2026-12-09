#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""A PQ program that holds both an anchor and a protected asset stays paired.

The first deposit is allowed. A later deposit and an anchor-only spend are
rejected. transfer and spendassetauth already spend the asset with the anchor
and write that anchor back once, so they stay the same size.
"""

from decimal import Decimal

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class PQAnchorBindTest(RavenTestFramework):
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

        holder = node.getnewpqassetaddress()
        pq = holder.split("|")[1]
        node.issue("BINDKEY", 1000, holder)
        node.generate(1)

        fund = node.sendmany("", {pq: 1})
        node.generate(1)
        anchor = self.anchor_output(node, fund, pq)
        self.restart_node(0)
        node = self.nodes[0]

        assert_raises_rpc_error(-4, "bad-pq-anchor-bind-output", node.sendmany, "", {pq: 1})
        assert node.gettxout(fund, anchor["n"]) is not None

        fresh = node.getnewaddress()
        raw = node.createrawtransaction(
            [{"txid": fund, "vout": anchor["n"]}], {fresh: Decimal("0.9")})
        signed = node.signrawtransaction(raw)
        assert signed["complete"]
        assert_raises_rpc_error(-26, "bad-pq-anchor-bind-spend",
                                node.sendrawtransaction, signed["hex"])
        assert node.gettxout(fund, anchor["n"]) is not None

        others = [{"txid": coin["txid"], "vout": coin["vout"]}
                  for coin in node.listunspent()
                  if not (coin["txid"] == fund and coin["vout"] == anchor["n"])]
        node.lockunspent(False, others)
        assert_raises_rpc_error(-4, "Insufficient funds",
                                node.sendtoaddress, node.getnewaddress(), Decimal("0.1"))
        node.lockunspent(True)

        other = node.getnewpqassetaddress()
        moved = node.transfer("BINDKEY", 10, other)[0]
        node.generate(1)
        assert node.gettxout(fund, anchor["n"]) is None
        raw_move = node.getrawtransaction(moved, True)
        moved_amounts = sorted(out["scriptPubKey"]["asset"]["amount"]
                               for out in raw_move["vout"]
                               if out["scriptPubKey"].get("asset", {}).get("name") == "BINDKEY")
        assert_equal(moved_amounts, [Decimal("10.00000000"), Decimal("990.00000000")])
        native = [out for out in raw_move["vout"]
                  if out["scriptPubKey"].get("type") == "witness_v2_pq_keyhash"
                  and pq in out["scriptPubKey"].get("addresses", [])]
        assert_equal(len(native), 1)
        assert_raises_rpc_error(-4, "bad-pq-anchor-bind-output", node.sendmany, "", {pq: 1})

        p2ah = node.addassetauthaddress(1, ["BINDKEY!"])["address"]
        node.transfer("BINDKEY", 20, p2ah)
        node.generate(1)
        node.sendtoaddress(p2ah, 5)
        node.generate(1)
        spend = node.spendassetauth(p2ah, {node.getnewpqassetaddress(): {"transfer": {"BINDKEY": 7}}})
        node.generate(1)
        raw_spend = node.getrawtransaction(spend["txid"], True)
        returned = [out for out in raw_spend["vout"]
                    if out["scriptPubKey"].get("type") == "witness_v2_pq_keyhash"
                    and pq in out["scriptPubKey"].get("addresses", [])]
        assert_equal(len(returned), 1)
        assert_raises_rpc_error(-4, "bad-pq-anchor-bind-output", node.sendmany, "", {pq: 1})

    def anchor_output(self, node, txid, address):
        raw = node.getrawtransaction(txid, True)
        for out in raw["vout"]:
            script = out["scriptPubKey"]
            if script.get("type") == "witness_v2_pq_keyhash" and address in script.get("addresses", []):
                return out
        raise AssertionError("funding transaction did not create the anchor")


if __name__ == "__main__":
    PQAnchorBindTest().main()
