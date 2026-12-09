// Copyright (c) 2026 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/anchorbind.h>
#include <assets/assets.h>
#include <consensus/pqanchorbind.h>
#include <consensus/validation.h>
#include <key.h>
#include <script/standard.h>
#include <test/test_raven.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>

namespace {

class MapBindView : public CAnchorBindView
{
public:
    std::map<CAnchorBindKey, CAnchorBindState> states;

    bool Get(const CAnchorBindKey& key, CAnchorBindState& state) const override
    {
        std::map<CAnchorBindKey, CAnchorBindState>::const_iterator it = states.find(key);
        if (it == states.end())
            return false;
        state = it->second;
        return true;
    }

    void Set(const CAnchorBindKey& key, const CAnchorBindState& state) override
    {
        if (state.IsEmpty())
            states.erase(key);
        else
            states[key] = state;
    }
};

static const int ACTIVATION = 100;

static uint256 Program(uint32_t n)
{
    return uint256S(strprintf("%064x", 0xabcd0000u + n));
}

static CScript Protected(const std::string& name, CAmount amount, const uint256& program, int nVersion)
{
    CKey key;
    key.MakeNewKey(true);
    CScript legacy = GetScriptForDestination(key.GetPubKey().GetID());
    CAssetTransfer(name, amount).ConstructTransaction(legacy);
    CScript out;
    BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, program, out, nVersion));
    return out;
}

static CScript Native(const uint256& program, int nVersion)
{
    if (nVersion == 2)
        return GetScriptForWitnessV2PQ(program);
    return CScript() << OP_3 << ToByteVector(program);
}

static Coin SpentCoin(const CScript& script, CAmount value, int nHeight)
{
    return Coin(CTxOut(value, script), nHeight, false);
}

static bool Accept(const CMutableTransaction& mtx, const std::vector<Coin>& coins, MapBindView& view,
                   bool fEnforce, int nHeight, std::string& reason)
{
    CTransaction tx(mtx);
    CValidationState state;
    if (!CheckPQAnchorBind(tx, coins, view, ACTIVATION, nHeight, fEnforce, state)) {
        reason = state.GetRejectReason();
        return false;
    }
    return ApplyPQAnchorBind(tx, coins, view, ACTIVATION, nHeight, reason);
}

static CAnchorBindState Count(const MapBindView& view, int nVersion, const uint256& program)
{
    CAnchorBindState state;
    view.Get(CAnchorBindKey(static_cast<unsigned char>(nVersion), program), state);
    return state;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(anchorbind_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(first_pair_binds_and_a_later_deposit_is_rejected)
{
    MapBindView view;
    const uint256 program = Program(1);
    std::string reason;

    CMutableTransaction create;
    create.vin.emplace_back(COutPoint(uint256S("01"), 0));
    create.vout.emplace_back(0, Protected("BIND!", OWNER_ASSET_AMOUNT, program, 2));
    create.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> dummy(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    BOOST_CHECK(Accept(create, dummy, view, true, ACTIVATION, reason));
    CAnchorBindState bound = Count(view, 2, program);
    BOOST_CHECK(bound.IsBound());
    BOOST_CHECK_EQUAL(bound.nAnchors, 1u);
    BOOST_CHECK_EQUAL(bound.nAssets, 1u);

    CMutableTransaction deposit;
    deposit.vin.emplace_back(COutPoint(uint256S("02"), 0));
    deposit.vout.emplace_back(COIN, Native(program, 2));
    BOOST_CHECK(!Accept(deposit, dummy, view, true, ACTIVATION + 1, reason));
    BOOST_CHECK(reason == "bad-pq-anchor-bind-output");
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAnchors, 1u);
}

BOOST_AUTO_TEST_CASE(anchor_alone_cannot_be_spent_or_paid)
{
    MapBindView view;
    const uint256 program = Program(2);
    CAnchorBindState seeded;
    seeded.nAnchors = 1;
    seeded.nAssets = 2;
    view.Set(CAnchorBindKey(2, program), seeded);

    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(uint256S("03"), 0));
    spend.vout.emplace_back(COIN / 2, CScript() << OP_TRUE);
    std::vector<Coin> coins(1, SpentCoin(Native(program, 2), COIN, ACTIVATION));
    std::string reason;
    BOOST_CHECK(!Accept(spend, coins, view, true, ACTIVATION, reason));
    BOOST_CHECK(reason == "bad-pq-anchor-bind-spend");

    CMutableTransaction payAsset;
    payAsset.vin.emplace_back(COutPoint(uint256S("04"), 0));
    payAsset.vout.emplace_back(0, Protected("BIND", 5 * COIN, program, 2));
    std::vector<Coin> other(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    BOOST_CHECK(!Accept(payAsset, other, view, true, ACTIVATION, reason));
    BOOST_CHECK(reason == "bad-pq-anchor-bind-output");
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAssets, 2u);
}

BOOST_AUTO_TEST_CASE(moving_an_asset_may_refresh_the_anchor_once)
{
    MapBindView view;
    const uint256 program = Program(3);
    std::string reason;

    CMutableTransaction create;
    create.vin.emplace_back(COutPoint(uint256S("05"), 0));
    create.vout.emplace_back(0, Protected("BIND", 10 * COIN, program, 2));
    create.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> dummy(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    BOOST_REQUIRE(Accept(create, dummy, view, true, ACTIVATION, reason));

    CMutableTransaction move;
    move.vin.emplace_back(COutPoint(uint256S("06"), 0));
    move.vin.emplace_back(COutPoint(uint256S("07"), 1));
    move.vout.emplace_back(0, Protected("BIND", 4 * COIN, program, 2));
    move.vout.emplace_back(0, Protected("BIND", 6 * COIN, Program(9), 2));
    move.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> spent;
    spent.push_back(SpentCoin(Protected("BIND", 10 * COIN, program, 2), 0, ACTIVATION));
    spent.push_back(SpentCoin(Native(program, 2), COIN, ACTIVATION));
    BOOST_CHECK(Accept(move, spent, view, true, ACTIVATION + 1, reason));
    CAnchorBindState after = Count(view, 2, program);
    BOOST_CHECK(after.IsBound());
    BOOST_CHECK_EQUAL(after.nAnchors, 1u);
    BOOST_CHECK_EQUAL(after.nAssets, 1u);

    CMutableTransaction twoAnchors = move;
    twoAnchors.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> spentAgain = spent;
    // The previous move already consumed the counted outputs. Re-seed and reject two native outputs.
    view.Set(CAnchorBindKey(2, program), after);
    after.nAnchors = 1;
    after.nAssets = 1;
    view.Set(CAnchorBindKey(2, program), after);
    BOOST_CHECK(!Accept(twoAnchors, spentAgain, view, true, ACTIVATION + 2, reason));
    BOOST_CHECK(reason == "bad-pq-anchor-bind-output");
}

BOOST_AUTO_TEST_CASE(spending_the_pair_without_recreating_it_unlocks_the_program)
{
    MapBindView view;
    const uint256 program = Program(4);
    CAnchorBindState seeded;
    seeded.nAnchors = 1;
    seeded.nAssets = 1;
    view.Set(CAnchorBindKey(2, program), seeded);

    CMutableTransaction drop;
    drop.vin.emplace_back(COutPoint(uint256S("08"), 0));
    drop.vin.emplace_back(COutPoint(uint256S("09"), 1));
    drop.vout.emplace_back(0, Protected("BIND", COIN, Program(8), 2));
    drop.vout.emplace_back(COIN, CScript() << OP_TRUE);
    std::vector<Coin> spent;
    spent.push_back(SpentCoin(Protected("BIND", COIN, program, 2), 0, ACTIVATION));
    spent.push_back(SpentCoin(Native(program, 2), COIN, ACTIVATION));
    std::string reason;
    BOOST_CHECK(Accept(drop, spent, view, true, ACTIVATION, reason));
    BOOST_CHECK(!Count(view, 2, program).IsBound());

    CMutableTransaction later;
    later.vin.emplace_back(COutPoint(uint256S("0a"), 0));
    later.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> dummy(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    BOOST_CHECK(Accept(later, dummy, view, true, ACTIVATION + 1, reason));
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAnchors, 1u);
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAssets, 0u);
}

BOOST_AUTO_TEST_CASE(preactivation_coins_and_unenforced_checks_do_not_drift)
{
    MapBindView view;
    const uint256 program = Program(5);
    CMutableTransaction spendOld;
    spendOld.vin.emplace_back(COutPoint(uint256S("0b"), 0));
    spendOld.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> oldCoin(1, SpentCoin(Native(program, 2), COIN, ACTIVATION - 1));
    std::string reason;
    BOOST_CHECK(Accept(spendOld, oldCoin, view, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAnchors, 1u);
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAssets, 0u);

    CAnchorBindState seeded;
    seeded.nAnchors = 1;
    seeded.nAssets = 1;
    view.Set(CAnchorBindKey(2, program), seeded);
    CMutableTransaction second;
    second.vin.emplace_back(COutPoint(uint256S("0c"), 0));
    second.vout.emplace_back(2 * COIN, Native(program, 2));
    std::vector<Coin> dummy(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    BOOST_CHECK(Accept(second, dummy, view, false, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(Count(view, 2, program).nAnchors, 2u);
    CValidationState state;
    CTransaction tx(second);
    BOOST_CHECK(!CheckPQAnchorBind(tx, dummy, view, ACTIVATION, ACTIVATION, true, state));
    BOOST_CHECK(state.GetRejectReason() == "bad-pq-anchor-bind-output");
}

BOOST_AUTO_TEST_CASE(p2ah_outputs_are_not_anchors)
{
    MapBindView view;
    const uint256 program = Program(6);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256S("0d"), 0));
    tx.vout.emplace_back(0, Protected("BIND", COIN, program, 4));
    tx.vout.emplace_back(COIN, CScript() << OP_4 << ToByteVector(program));
    std::vector<Coin> dummy(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    std::string reason;
    BOOST_CHECK(Accept(tx, dummy, view, true, ACTIVATION, reason));
    BOOST_CHECK(view.states.empty());
}

BOOST_AUTO_TEST_CASE(cache_undo_restores_the_previous_counts)
{
    CAnchorBindCache base(static_cast<CAnchorBindDB*>(nullptr));
    const uint256 program = Program(7);
    const CAnchorBindKey key(2, program);

    CMutableTransaction create;
    create.vin.emplace_back(COutPoint(uint256S("0e"), 0));
    create.vout.emplace_back(0, Protected("BIND!", OWNER_ASSET_AMOUNT, program, 2));
    create.vout.emplace_back(COIN, Native(program, 2));
    std::vector<Coin> dummy(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
    std::string reason;
    {
        CAnchorBindCache layer(&base);
        BOOST_REQUIRE(ApplyPQAnchorBind(CTransaction(create), dummy, layer, ACTIVATION, ACTIVATION, reason));
        CAnchorBindBlockUndo undo;
        BOOST_CHECK(layer.BuildUndo(undo));
        BOOST_CHECK_EQUAL(undo.vPrograms.size(), 1u);
        BOOST_CHECK(!undo.vPrograms[0].fExisted);
        BOOST_CHECK(layer.Flush());
    }
    CAnchorBindState bound;
    BOOST_CHECK(base.Get(key, bound));
    BOOST_CHECK(bound.IsBound());

    CMutableTransaction drop;
    drop.vin.emplace_back(COutPoint(uint256S("0f"), 0));
    drop.vin.emplace_back(COutPoint(uint256S("10"), 1));
    drop.vout.emplace_back(COIN, CScript() << OP_TRUE);
    std::vector<Coin> spent;
    spent.push_back(SpentCoin(Protected("BIND!", OWNER_ASSET_AMOUNT, program, 2), 0, ACTIVATION));
    spent.push_back(SpentCoin(Native(program, 2), COIN, ACTIVATION));
    CAnchorBindBlockUndo undo;
    {
        CAnchorBindCache layer(&base);
        BOOST_REQUIRE(ApplyPQAnchorBind(CTransaction(drop), spent, layer, ACTIVATION, ACTIVATION + 1, reason));
        BOOST_CHECK(layer.BuildUndo(undo));
        BOOST_CHECK(layer.Flush());
    }
    BOOST_CHECK(!base.Get(key, bound));
    BOOST_REQUIRE_EQUAL(undo.vPrograms.size(), 1u);
    BOOST_CHECK(undo.vPrograms[0].fExisted);
    base.Set(undo.vPrograms[0].key, undo.vPrograms[0].state);
    BOOST_CHECK(base.Get(key, bound));
    BOOST_CHECK(bound.IsBound());
    BOOST_CHECK_EQUAL(bound.nAnchors, 1u);
    BOOST_CHECK_EQUAL(bound.nAssets, 1u);
}

BOOST_AUTO_TEST_SUITE_END()
