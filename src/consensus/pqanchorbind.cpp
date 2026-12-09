// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "consensus/pqanchorbind.h"

#include "assets/assets.h"
#include "script/script.h"

#include <limits>

namespace {

enum class OutputKind {
    None,
    Native,
    Asset,
};

bool Classify(const CScript& script, CAnchorBindKey& key, OutputKind& kind)
{
    int version = -1;
    std::vector<unsigned char> program;
    if (script.IsWitnessProgram(version, program) &&
        (version == 2 || version == 3) && program.size() == 32) {
        key.version = static_cast<unsigned char>(version);
        std::copy(program.begin(), program.end(), key.program.begin());
        kind = OutputKind::Native;
        return true;
    }

    std::string name;
    CAmount amount = 0;
    uint256 assetProgram;
    int assetVersion = 0;
    if (!GetAssetInfoFromScript(script, name, amount) ||
        !GetPQAssetProgramVersion(script, assetProgram, assetVersion) ||
        (assetVersion != 2 && assetVersion != 3))
        return false;
    key.version = static_cast<unsigned char>(assetVersion);
    key.program = assetProgram;
    kind = OutputKind::Asset;
    return true;
}

struct Tally {
    uint32_t nativeIn{0};
    uint32_t assetIn{0};
    uint32_t nativeOut{0};
    uint32_t assetOut{0};
};

bool Add(uint32_t& count, uint32_t amount, std::string& strError)
{
    if (count > std::numeric_limits<uint32_t>::max() - amount) {
        strError = "bad-pq-anchor-bind-state";
        return false;
    }
    count += amount;
    return true;
}

} // namespace

void AnchorBindInputCoins(const CTransaction& tx, const CCoinsViewCache& view, std::vector<Coin>& coins)
{
    coins.clear();
    if (tx.IsCoinBase())
        return;
    coins.reserve(tx.vin.size());
    for (const CTxIn& input : tx.vin)
        coins.push_back(view.AccessCoin(input.prevout));
}

bool CheckPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       const CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       bool fEnforce, CValidationState& state)
{
    if (!fEnforce || pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    if (!tx.IsCoinBase() && vinCoins.size() != tx.vin.size())
        return state.DoS(100, false, REJECT_INVALID, "bad-pq-anchor-bind-state");

    std::map<CAnchorBindKey, Tally> tally;
    const uint32_t activation = static_cast<uint32_t>(pqActivationHeight);
    for (const Coin& coin : vinCoins) {
        if (coin.IsSpent() || coin.nHeight < activation)
            continue;
        CAnchorBindKey key;
        OutputKind kind = OutputKind::None;
        if (!Classify(coin.out.scriptPubKey, key, kind))
            continue;
        if (kind == OutputKind::Native)
            tally[key].nativeIn++;
        else if (kind == OutputKind::Asset)
            tally[key].assetIn++;
    }
    for (const CTxOut& output : tx.vout) {
        CAnchorBindKey key;
        OutputKind kind = OutputKind::None;
        if (!Classify(output.scriptPubKey, key, kind))
            continue;
        if (kind == OutputKind::Native)
            tally[key].nativeOut++;
        else if (kind == OutputKind::Asset)
            tally[key].assetOut++;
    }

    for (const auto& item : tally) {
        CAnchorBindState bound;
        if (!view.Get(item.first, bound) || !bound.IsBound())
            continue;
        const Tally& count = item.second;
        if (count.nativeIn > 0 && count.assetIn == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-anchor-bind-spend");
        if (count.assetIn == 0 && (count.nativeOut > 0 || count.assetOut > 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-anchor-bind-output");
        if (count.nativeOut > 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-anchor-bind-output");
    }
    return true;
}

bool ApplyPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       std::string& strError)
{
    if (pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    if (!tx.IsCoinBase() && vinCoins.size() != tx.vin.size()) {
        strError = "bad-pq-anchor-bind-state";
        return false;
    }

    std::map<CAnchorBindKey, Tally> tally;
    const uint32_t activation = static_cast<uint32_t>(pqActivationHeight);
    for (const Coin& coin : vinCoins) {
        if (coin.IsSpent() || coin.nHeight < activation)
            continue;
        CAnchorBindKey key;
        OutputKind kind = OutputKind::None;
        if (!Classify(coin.out.scriptPubKey, key, kind))
            continue;
        if (kind == OutputKind::Native)
            tally[key].nativeIn++;
        else if (kind == OutputKind::Asset)
            tally[key].assetIn++;
    }
    for (const CTxOut& output : tx.vout) {
        CAnchorBindKey key;
        OutputKind kind = OutputKind::None;
        if (!Classify(output.scriptPubKey, key, kind))
            continue;
        if (kind == OutputKind::Native)
            tally[key].nativeOut++;
        else if (kind == OutputKind::Asset)
            tally[key].assetOut++;
    }

    for (const auto& item : tally) {
        CAnchorBindState bound;
        view.Get(item.first, bound);
        const Tally& count = item.second;
        if (bound.nAnchors < count.nativeIn || bound.nAssets < count.assetIn) {
            strError = "bad-pq-anchor-bind-state";
            return false;
        }
        bound.nAnchors -= count.nativeIn;
        bound.nAssets -= count.assetIn;
        if (!Add(bound.nAnchors, count.nativeOut, strError) ||
            !Add(bound.nAssets, count.assetOut, strError))
            return false;
        view.Set(item.first, bound);
    }
    return true;
}
