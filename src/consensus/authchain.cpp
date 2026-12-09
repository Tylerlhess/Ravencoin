// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "consensus/authchain.h"

#include "assets/assets.h"
#include "streams.h"
#include "tinyformat.h"

#include <deque>
#include <limits>

namespace {

const int AUTH_CHAIN_MAX_DEPTH = 128;

bool SamePreimage(const CAssetAuthPreimage& left, const CAssetAuthPreimage& right)
{
    return left.nRequired == right.nRequired && left.vOwnerAssetNames == right.vOwnerAssetNames;
}

bool OwnerPlaceFromScript(const CScript& script, int nHeight, int pqActivationHeight,
                          std::string& name, CAuthOwnerPlace& place)
{
    CAmount amount = 0;
    if (!GetAssetInfoFromScript(script, name, amount) || !IsAssetNameAnOwner(name))
        return false;
    uint256 program;
    int nVersion = 0;
    place = CAuthOwnerPlace();
    if (GetPQAssetProgramVersion(script, program, nVersion) &&
        (nVersion == 2 || nVersion == 3 || nVersion == 4)) {
        place.nVersion = static_cast<uint8_t>(nVersion);
        place.program = program;
        place.fPostActivation = pqActivationHeight >= 0 && nHeight >= pqActivationHeight ? 1 : 0;
        return true;
    }
    place.nVersion = 1;
    return true;
}

bool RevealFromInput(const CTransaction& tx, const Coin& coin, size_t nInput, CAssetAuthPreimage& preimage)
{
    const CScript& script = coin.out.scriptPubKey;
    std::string strError;
    if (script.IsPayToAssetAuthHash()) {
        if (tx.vin[nInput].scriptWitness.stack.size() != 1 || !tx.vin[nInput].scriptSig.empty())
            return false;
        return AssetAuthPreimageStrictFromRaw(tx.vin[nInput].scriptWitness.stack[0], preimage, strError);
    }
    if (script.IsP2AHHeldAssetScript()) {
        if (!tx.vin[nInput].scriptWitness.IsNull())
            return false;
        return AssetAuthPreimageFromScriptSig(tx.vin[nInput].scriptSig, preimage);
    }
    return false;
}

struct BindTally {
    uint32_t nativeIn{0};
    uint32_t assetIn{0};
    uint32_t nativeOut{0};
    uint32_t assetOut{0};
};

enum class BindKind { None, Native, Asset };

bool ClassifyBind(const CScript& script, CAnchorBindKey& key, BindKind& kind)
{
    int nVersion = -1;
    std::vector<unsigned char> program;
    if (script.IsWitnessProgram(nVersion, program) &&
        (nVersion == 2 || nVersion == 3) && program.size() == 32) {
        key.version = static_cast<unsigned char>(nVersion);
        std::copy(program.begin(), program.end(), key.program.begin());
        kind = BindKind::Native;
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
    kind = BindKind::Asset;
    return true;
}

/** Post-transaction bind counts for programs this transaction touches.
 *  The classification matches ApplyPQAnchorBind. */
bool PostBind(const CTransaction& tx, const std::vector<Coin>& vinCoins, const CAnchorBindView& anchors,
              int pqActivationHeight, int nHeight, std::map<CAnchorBindKey, CAnchorBindState>& post,
              std::string& strError)
{
    post.clear();
    if (pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    std::map<CAnchorBindKey, BindTally> tally;
    const uint32_t activation = static_cast<uint32_t>(pqActivationHeight);
    for (const Coin& coin : vinCoins) {
        if (coin.IsSpent() || coin.nHeight < activation)
            continue;
        CAnchorBindKey key;
        BindKind kind = BindKind::None;
        if (!ClassifyBind(coin.out.scriptPubKey, key, kind))
            continue;
        if (kind == BindKind::Native)
            tally[key].nativeIn++;
        else
            tally[key].assetIn++;
    }
    for (const CTxOut& output : tx.vout) {
        CAnchorBindKey key;
        BindKind kind = BindKind::None;
        if (!ClassifyBind(output.scriptPubKey, key, kind))
            continue;
        if (kind == BindKind::Native)
            tally[key].nativeOut++;
        else
            tally[key].assetOut++;
    }
    for (const auto& item : tally) {
        CAnchorBindState state;
        anchors.Get(item.first, state);
        const BindTally& count = item.second;
        if (state.nAnchors < count.nativeIn || state.nAssets < count.assetIn) {
            strError = "bad-pq-anchor-bind-state";
            return false;
        }
        const uint32_t anchorsLeft = state.nAnchors - count.nativeIn;
        const uint32_t assetsLeft = state.nAssets - count.assetIn;
        if (anchorsLeft > std::numeric_limits<uint32_t>::max() - count.nativeOut ||
            assetsLeft > std::numeric_limits<uint32_t>::max() - count.assetOut) {
            strError = "bad-pq-anchor-bind-state";
            return false;
        }
        state.nAnchors = anchorsLeft + count.nativeOut;
        state.nAssets = assetsLeft + count.assetOut;
        post[item.first] = state;
    }
    return true;
}

class BindOverlay : public CAnchorBindView
{
public:
    BindOverlay(const CAnchorBindView& baseIn, const std::map<CAnchorBindKey, CAnchorBindState>& postIn)
        : base(baseIn), post(postIn) {}

    bool Get(const CAnchorBindKey& key, CAnchorBindState& state) const override
    {
        std::map<CAnchorBindKey, CAnchorBindState>::const_iterator found = post.find(key);
        if (found != post.end()) {
            state = found->second;
            return true;
        }
        return base.Get(key, state);
    }

    void Set(const CAnchorBindKey&, const CAnchorBindState&) override {}

private:
    const CAnchorBindView& base;
    const std::map<CAnchorBindKey, CAnchorBindState>& post;
};

bool LookupPreimage(const CAuthChainView& chain, const uint256& program, CAssetAuthPreimage& preimage)
{
    return chain.GetPreimage(program, preimage);
}

bool IsAnchoredRoot(const CAuthOwnerPlace& place, const CAnchorBindView& anchors)
{
    if ((place.nVersion != 2 && place.nVersion != 3) || !place.fPostActivation)
        return false;
    CAnchorBindState state;
    CAnchorBindKey key(place.nVersion, place.program);
    return anchors.Get(key, state) && state.IsBound();
}

/** Every name in the vault that holds `name` reaches an anchored root without
 *  crossing a cycle or a hop deeper than AUTH_CHAIN_MAX_DEPTH. */
bool VaultTraces(const CAuthChainView& chain, const CAnchorBindView& anchors, const std::string& name,
                 std::string& strError)
{
    CAuthOwnerPlace held;
    if (!chain.GetOwner(name, held) || held.nVersion != 4) {
        strError = "bad-txns-assetauth-chain";
        return false;
    }
    CAssetAuthPreimage preimage;
    if (!LookupPreimage(chain, held.program, preimage) || preimage.vOwnerAssetNames.empty()) {
        strError = "bad-txns-assetauth-chain";
        return false;
    }

    std::map<std::string, CAuthOwnerPlace> places;
    chain.ForEachOwner([&](const std::string& owner, const CAuthOwnerPlace& place) {
        places[owner] = place;
    });
    places[name] = held;

    const auto placeOf = [&](const std::string& owner, CAuthOwnerPlace& place) {
        std::map<std::string, CAuthOwnerPlace>::const_iterator found = places.find(owner);
        if (found == places.end())
            return false;
        place = found->second;
        return place.IsPresent();
    };

    std::set<std::string> stack;
    const auto traces = [&](const auto& self, const std::string& owner) -> bool {
        if (stack.size() >= AUTH_CHAIN_MAX_DEPTH)
            return false;
        if (!stack.insert(owner).second)
            return false;
        CAuthOwnerPlace place;
        if (!placeOf(owner, place)) {
            stack.erase(owner);
            return false;
        }
        if (IsAnchoredRoot(place, anchors)) {
            stack.erase(owner);
            return true;
        }
        if (place.nVersion != 4) {
            stack.erase(owner);
            return false;
        }
        CAssetAuthPreimage next;
        if (!LookupPreimage(chain, place.program, next)) {
            stack.erase(owner);
            return false;
        }
        for (const std::string& child : next.vOwnerAssetNames) {
            if (!self(self, child)) {
                stack.erase(owner);
                return false;
            }
        }
        stack.erase(owner);
        return !next.vOwnerAssetNames.empty();
    };

    stack.insert(name);
    for (const std::string& mover : preimage.vOwnerAssetNames) {
        if (!traces(traces, mover)) {
            strError = "bad-txns-assetauth-chain";
            return false;
        }
    }
    return true;
}

bool ChainsHold(const CAuthChainView& chain, const CAnchorBindView& anchors,
                const std::set<std::string>& touched, std::string& strError)
{
    if (touched.empty())
        return true;

    std::set<std::string> dirty = touched;
    std::deque<std::string> queue(touched.begin(), touched.end());
    while (!queue.empty()) {
        const std::string name = queue.front();
        queue.pop_front();
        chain.ForEachOwner([&](const std::string& owner, const CAuthOwnerPlace& place) {
            if (place.nVersion != 4 || dirty.count(owner))
                return;
            CAssetAuthPreimage preimage;
            if (!LookupPreimage(chain, place.program, preimage))
                return;
            for (const std::string& mover : preimage.vOwnerAssetNames) {
                if (mover == name) {
                    dirty.insert(owner);
                    queue.push_back(owner);
                    return;
                }
            }
        });
    }

    for (const std::string& name : dirty) {
        CAuthOwnerPlace place;
        if (!chain.GetOwner(name, place) || place.nVersion != 4)
            continue;
        if (!VaultTraces(chain, anchors, name, strError))
            return false;
    }
    return true;
}

} // namespace

bool ParseAuthChainCarrier(const CScript& script, std::vector<CAssetAuthPreimage>& preimages)
{
    preimages.clear();
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> item;
    if (!script.GetOp(pc, opcode, item) || opcode != OP_RETURN || pc == script.end())
        return false;
    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode, item) || opcode != OP_4)
            return false;
        if (!script.GetOp(pc, opcode, item) || opcode > OP_PUSHDATA4)
            return false;
        CAssetAuthPreimage preimage;
        std::string strError;
        if (!AssetAuthPreimageStrictFromRaw(item, preimage, strError))
            return false;
        preimages.push_back(preimage);
    }
    return !preimages.empty();
}

bool IsAuthChainCarrier(const CScript& script)
{
    std::vector<CAssetAuthPreimage> preimages;
    return ParseAuthChainCarrier(script, preimages);
}

CScript AuthChainCarrierScript(const std::vector<CAssetAuthPreimage>& preimages)
{
    CScript script;
    script << OP_RETURN;
    for (const CAssetAuthPreimage& preimage : preimages) {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << preimage;
        script << OP_4 << std::vector<unsigned char>(stream.begin(), stream.end());
    }
    return script;
}

bool ApplyAuthChain(const CTransaction& tx, const std::vector<Coin>& vinCoins, CAuthChainView& view,
                    int pqActivationHeight, int nHeight, std::set<std::string>& touched,
                    std::set<uint256>& fresh, std::string& strError)
{
    touched.clear();
    fresh.clear();
    if (pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    if (!tx.IsCoinBase() && vinCoins.size() != tx.vin.size()) {
        strError = "bad-txns-assetauth-chain";
        return false;
    }

    std::map<uint256, CAssetAuthPreimage> reveals;
    const auto addReveal = [&](const CAssetAuthPreimage& preimage) {
        const uint256 program = preimage.GetHash();
        std::map<uint256, CAssetAuthPreimage>::const_iterator have = reveals.find(program);
        if (have != reveals.end() && !SamePreimage(have->second, preimage)) {
            strError = "bad-txns-assetauth-chain";
            return false;
        }
        reveals[program] = preimage;
        return true;
    };

    if (!tx.IsCoinBase()) {
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = vinCoins[i];
            if (coin.IsSpent())
                continue;
            if (!coin.out.scriptPubKey.IsPayToAssetAuthHash() && !coin.out.scriptPubKey.IsP2AHHeldAssetScript())
                continue;
            CAssetAuthPreimage preimage;
            if (!RevealFromInput(tx, coin, i, preimage)) {
                strError = "bad-txns-assetauth-bad-preimage";
                return false;
            }
            if (!addReveal(preimage))
                return false;
        }
    }
    for (const CTxOut& output : tx.vout) {
        std::vector<CAssetAuthPreimage> carriers;
        if (!ParseAuthChainCarrier(output.scriptPubKey, carriers))
            continue;
        for (const CAssetAuthPreimage& preimage : carriers) {
            if (!addReveal(preimage))
                return false;
        }
    }
    for (const auto& item : reveals) {
        CAssetAuthPreimage stored;
        if (view.GetPreimage(item.first, stored)) {
            if (!SamePreimage(stored, item.second)) {
                strError = "bad-txns-assetauth-chain";
                return false;
            }
            continue;
        }
        fresh.insert(item.first);
    }

    std::map<std::string, CAuthOwnerPlace> next;
    if (!tx.IsCoinBase()) {
        for (const Coin& coin : vinCoins) {
            if (coin.IsSpent())
                continue;
            std::string name;
            CAuthOwnerPlace place;
            if (!OwnerPlaceFromScript(coin.out.scriptPubKey, coin.nHeight, pqActivationHeight, name, place))
                continue;
            next[name] = CAuthOwnerPlace();
        }
    }
    for (const CTxOut& output : tx.vout) {
        std::string name;
        CAuthOwnerPlace place;
        if (!OwnerPlaceFromScript(output.scriptPubKey, nHeight, pqActivationHeight, name, place))
            continue;
        next[name] = place;
    }

    for (const auto& item : reveals) {
        if (!fresh.count(item.first))
            continue;
        view.SetPreimage(item.first, item.second);
    }
    for (const auto& item : next) {
        CAuthOwnerPlace current;
        const bool have = view.GetOwner(item.first, current);
        if (have && current == item.second)
            continue;
        if (!have && !item.second.IsPresent())
            continue;
        view.SetOwner(item.first, item.second);
        touched.insert(item.first);
    }
    return true;
}

bool CheckAuthChain(const CTransaction& tx, const std::vector<Coin>& vinCoins, CAuthChainView& chain,
                    const CAnchorBindView& anchors, int pqActivationHeight, int nHeight, bool fEnforce,
                    CValidationState& state)
{
    if (!fEnforce || pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;

    class Overlay final : public CAuthChainView
    {
    public:
        explicit Overlay(CAuthChainView& baseIn) : base(baseIn) {}

        bool GetOwner(const std::string& name, CAuthOwnerPlace& place) const override
        {
            std::map<std::string, std::pair<bool, CAuthOwnerPlace>>::const_iterator found = owners.find(name);
            if (found != owners.end()) {
                if (found->second.first)
                    return false;
                place = found->second.second;
                return true;
            }
            return base.GetOwner(name, place);
        }

        void SetOwner(const std::string& name, const CAuthOwnerPlace& place) override
        {
            owners[name] = std::make_pair(!place.IsPresent(), place);
        }

        bool GetPreimage(const uint256& program, CAssetAuthPreimage& preimage) const override
        {
            std::map<uint256, CAssetAuthPreimage>::const_iterator found = preimages.find(program);
            if (found != preimages.end()) {
                preimage = found->second;
                return true;
            }
            return base.GetPreimage(program, preimage);
        }

        void SetPreimage(const uint256& program, const CAssetAuthPreimage& preimage) override
        {
            preimages[program] = preimage;
        }

        void ForEachOwner(const std::function<void(const std::string&, const CAuthOwnerPlace&)>& visit) const override
        {
            std::set<std::string> seen;
            for (const auto& item : owners) {
                seen.insert(item.first);
                if (!item.second.first)
                    visit(item.first, item.second.second);
            }
            base.ForEachOwner([&](const std::string& name, const CAuthOwnerPlace& place) {
                if (!seen.count(name))
                    visit(name, place);
            });
        }

        std::map<std::string, std::pair<bool, CAuthOwnerPlace>> owners;
        std::map<uint256, CAssetAuthPreimage> preimages;

    private:
        CAuthChainView& base;
    };

    Overlay overlay(chain);
    std::set<std::string> touched;
    std::set<uint256> fresh;
    std::string strError;
    if (!ApplyAuthChain(tx, vinCoins, overlay, pqActivationHeight, nHeight, touched, fresh, strError))
        return state.DoS(100, false, REJECT_INVALID, strError);

    std::map<CAnchorBindKey, CAnchorBindState> post;
    if (!PostBind(tx, vinCoins, anchors, pqActivationHeight, nHeight, post, strError))
        return state.DoS(100, false, REJECT_INVALID, strError);
    for (const auto& item : post) {
        CAnchorBindState before;
        anchors.Get(item.first, before);
        if (before.IsBound() == item.second.IsBound())
            continue;
        overlay.ForEachOwner([&](const std::string& name, const CAuthOwnerPlace& place) {
            if (place.nVersion == item.first.version && place.program == item.first.program)
                touched.insert(name);
        });
    }
    if (!fresh.empty()) {
        overlay.ForEachOwner([&](const std::string& name, const CAuthOwnerPlace& place) {
            if (place.nVersion == 4 && fresh.count(place.program))
                touched.insert(name);
        });
    }

    BindOverlay bound(anchors, post);
    if (!ChainsHold(overlay, bound, touched, strError))
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-assetauth-chain");
    return true;
}
