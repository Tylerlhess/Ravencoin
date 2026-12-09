// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_CONSENSUS_PQANCHORBIND_H
#define RAVEN_CONSENSUS_PQANCHORBIND_H

#include "coins.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"
#include "serialize.h"
#include "uint256.h"

#include <map>
#include <vector>

/** One post-quantum program that may hold a native anchor and asset outputs. */
struct CAnchorBindKey
{
    unsigned char version;
    uint256 program;

    CAnchorBindKey() : version(0) {}
    CAnchorBindKey(unsigned char versionIn, const uint256& programIn) : version(versionIn), program(programIn) {}

    bool operator<(const CAnchorBindKey& other) const
    {
        if (version != other.version)
            return version < other.version;
        return program < other.program;
    }
    bool operator==(const CAnchorBindKey& other) const
    {
        return version == other.version && program == other.program;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(program);
    }
};

/** Unspent native anchors and protected asset outputs at one program. */
struct CAnchorBindState
{
    uint32_t nAnchors;
    uint32_t nAssets;

    CAnchorBindState() : nAnchors(0), nAssets(0) {}
    bool IsEmpty() const { return nAnchors == 0 && nAssets == 0; }
    bool IsBound() const { return nAnchors > 0 && nAssets > 0; }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nAnchors);
        READWRITE(nAssets);
    }
};

/** Read and update the bind counts for the transactions in one block. */
class CAnchorBindView
{
public:
    virtual ~CAnchorBindView() {}
    virtual bool Get(const CAnchorBindKey& key, CAnchorBindState& state) const = 0;
    virtual void Set(const CAnchorBindKey& key, const CAnchorBindState& state) = 0;
};

/**
 * While a program holds both a native witness anchor and a protected asset,
 * the anchor can be spent only by a transaction that also spends one of those
 * assets, and no other transaction may pay the program. The spending
 * transaction may write the anchor back once.
 *
 * vinCoins matches tx.vin and is empty for a coinbase. Counts themselves are
 * updated by ApplyPQAnchorBind.
 */
bool CheckPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       const CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       bool fEnforce, CValidationState& state);

/** Update bind counts for outputs created at or after PQ asset activation. */
bool ApplyPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       std::string& strError);

/** Copy the inputs this transaction spends. A coinbase contributes none. */
void AnchorBindInputCoins(const CTransaction& tx, const CCoinsViewCache& view, std::vector<Coin>& coins);

#endif
