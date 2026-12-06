// Copyright (c) 2026 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// RIP-25 witness v3: post-quantum script hash. The witness script runs with
// SIGVERSION_WITNESS_V3_PQ, where CHECK(MULTI)SIG verifies ML-DSA-44.

#include "base58.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/rip25.h"
#include "consensus/validation.h"
#include "crypto/mldsa.h"
#include "crypto/sha256.h"
#include "hash.h"
#include "key.h"
#include "policy/policy.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script_error.h"
#include "script/sign.h"
#include "script/standard.h"
#include "test/test_raven.h"

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_FIXTURE_TEST_SUITE(pqscript_tests, BasicTestingSetup)

namespace {

const unsigned int PRE_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                               SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_NULLFAIL | SCRIPT_VERIFY_NULLDUMMY |
                               SCRIPT_VERIFY_MINIMALDATA;
const unsigned int ACTIVE_FLAGS = PRE_FLAGS | SCRIPT_VERIFY_PQ_HYBRID;
const CAmount AMOUNT = 10 * COIN;

const Consensus::PQSignatureContext& Context()
{
    return GetParams().GetConsensus().pqSignatureContext;
}

struct Spend {
    CTransaction funding;
    CMutableTransaction tx;
};

Spend MakeSpend(const CScript& witnessScript, uint32_t nLockTime = 0, uint32_t nSequence = CTxIn::SEQUENCE_FINAL)
{
    CMutableTransaction funding;
    funding.vout.emplace_back(AMOUNT, GetScriptForWitnessV3PQScript(witnessScript));
    Spend s{CTransaction(funding), CMutableTransaction()};
    s.tx.nLockTime = nLockTime;
    s.tx.vin.emplace_back(COutPoint(s.funding.GetHash(), 0), CScript(), nSequence);
    s.tx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
    s.tx.vout.emplace_back(500, CScript() << OP_TRUE);
    return s;
}

std::vector<unsigned char> SignV3(const CPQKey& key, const CMutableTransaction& tx, const CScript& witnessScript,
                                  int nHashType = SIGHASH_ALL, SigVersion sigversion = SIGVERSION_WITNESS_V3_PQ)
{
    const uint256 sighash = SignatureHash(witnessScript, CTransaction(tx), 0, nHashType, AMOUNT, sigversion);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(sighash, sig, Context().data(), Context().size()));
    BOOST_REQUIRE_EQUAL(sig.size(), mldsa::SIGNATURE_BYTES);
    sig.push_back(static_cast<unsigned char>(nHashType));
    return sig;
}

bool Verify(const Spend& s, unsigned int flags, ScriptError& error)
{
    const CTransaction tx(s.tx);
    return VerifyScript(tx.vin[0].scriptSig, s.funding.vout[0].scriptPubKey, &tx.vin[0].scriptWitness, flags,
                        TransactionSignatureChecker(&tx, 0, AMOUNT, Context()), &error);
}

void SetWitness(Spend& s, std::vector<std::vector<unsigned char>> items, const CScript& witnessScript)
{
    items.emplace_back(witnessScript.begin(), witnessScript.end());
    s.tx.vin[0].scriptWitness.stack = items;
}

CPQKey NewKey()
{
    CPQKey key;
    key.MakeNewKey();
    BOOST_REQUIRE(key.IsValid());
    return key;
}

std::vector<unsigned char> PubBytes(const CPQKey& key)
{
    return key.GetPubKey().GetVch();
}

CScript MultisigScript(int m, const std::vector<CPQKey>& keys)
{
    CScript script;
    script << CScript::EncodeOP_N(m);
    for (const CPQKey& key : keys)
        script << PubBytes(key);
    script << CScript::EncodeOP_N(keys.size()) << OP_CHECKMULTISIG;
    return script;
}

} // namespace

BOOST_AUTO_TEST_CASE(single_key_spend)
{
    const CPQKey key = NewKey();
    const CScript ws = CScript() << PubBytes(key) << OP_CHECKSIG;
    Spend s = MakeSpend(ws);
    SetWitness(s, {SignV3(key, s.tx, ws)}, ws);

    ScriptError error;
    BOOST_CHECK(Verify(s, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_OK);

    // A corrupted signature fails (NULLFAIL: a non-empty failing signature is an error)
    Spend bad = s;
    bad.tx.vin[0].scriptWitness.stack[0][10] ^= 0x01;
    BOOST_CHECK(!Verify(bad, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_SIG_NULLFAIL);

    // Another key's signature fails
    const CPQKey other = NewKey();
    Spend wrongKey = s;
    wrongKey.tx.vin[0].scriptWitness.stack[0] = SignV3(other, s.tx, ws);
    BOOST_CHECK(!Verify(wrongKey, ACTIVE_FLAGS, error));
}

BOOST_AUTO_TEST_CASE(script_must_match_program)
{
    const CPQKey key = NewKey();
    const CScript ws = CScript() << PubBytes(key) << OP_CHECKSIG;
    const CScript otherScript = CScript() << PubBytes(NewKey()) << OP_CHECKSIG;
    Spend s = MakeSpend(ws);
    SetWitness(s, {SignV3(key, s.tx, otherScript)}, otherScript);
    ScriptError error;
    BOOST_CHECK(!Verify(s, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

    Spend empty = MakeSpend(ws);
    empty.tx.vin[0].scriptWitness.stack.clear();
    BOOST_CHECK(!Verify(empty, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY);
}

BOOST_AUTO_TEST_CASE(multisig_two_of_three)
{
    const std::vector<CPQKey> keys = {NewKey(), NewKey(), NewKey()};
    const CScript ws = MultisigScript(2, keys);
    Spend s = MakeSpend(ws);
    SetWitness(s, {{}, SignV3(keys[0], s.tx, ws), SignV3(keys[2], s.tx, ws)}, ws);
    ScriptError error;
    BOOST_CHECK(Verify(s, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_OK);

    // One signature is not enough
    Spend one = MakeSpend(ws);
    SetWitness(one, {{}, SignV3(keys[1], one.tx, ws), {}}, ws);
    BOOST_CHECK(!Verify(one, ACTIVE_FLAGS, error));

    // Out-of-order signatures fail, as in CHECKMULTISIG generally
    Spend swapped = MakeSpend(ws);
    SetWitness(swapped, {{}, SignV3(keys[2], swapped.tx, ws), SignV3(keys[0], swapped.tx, ws)}, ws);
    BOOST_CHECK(!Verify(swapped, ACTIVE_FLAGS, error));

    // Sigop cost: 3 keys x 2
    const CTransaction tx(s.tx);
    BOOST_CHECK_EQUAL(CountWitnessSigOps(tx.vin[0].scriptSig, s.funding.vout[0].scriptPubKey,
                                         &tx.vin[0].scriptWitness, ACTIVE_FLAGS),
                      3U * PQ_WITNESS_V2_SIGOPS_COST);
}

BOOST_AUTO_TEST_CASE(multisig_fifteen_of_fifteen_fits)
{
    std::vector<CPQKey> keys;
    for (int i = 0; i < 15; ++i)
        keys.push_back(NewKey());
    const CScript ws = MultisigScript(15, keys);
    BOOST_CHECK_GT(ws.size(), (size_t)MAX_SCRIPT_SIZE);
    BOOST_CHECK_LE(ws.size(), (size_t)MAX_PQ_WITNESS_SCRIPT_SIZE);
    Spend s = MakeSpend(ws);
    std::vector<std::vector<unsigned char>> items = {{}};
    for (const CPQKey& key : keys)
        items.push_back(SignV3(key, s.tx, ws));
    SetWitness(s, items, ws);
    ScriptError error;
    BOOST_CHECK(Verify(s, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(oversized_script_rejected)
{
    CScript ws;
    while (ws.size() <= (size_t)MAX_PQ_WITNESS_SCRIPT_SIZE)
        ws << std::vector<unsigned char>(4000, 0x01) << OP_DROP;
    ws << OP_TRUE;
    Spend s = MakeSpend(ws);
    SetWitness(s, {}, ws);
    ScriptError error;
    BOOST_CHECK(!Verify(s, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_SCRIPT_SIZE);
}

BOOST_AUTO_TEST_CASE(ecdsa_key_refused_inside_v3)
{
    CKey ecdsa;
    ecdsa.MakeNewKey(true);
    const CScript ws = CScript() << ToByteVector(ecdsa.GetPubKey()) << OP_CHECKSIG;
    Spend s = MakeSpend(ws);
    const uint256 sighash = SignatureHash(ws, CTransaction(s.tx), 0, SIGHASH_ALL, AMOUNT, SIGVERSION_WITNESS_V0);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(ecdsa.Sign(sighash, sig));
    sig.push_back(SIGHASH_ALL);
    SetWitness(s, {sig}, ws);
    ScriptError error;
    BOOST_CHECK(!Verify(s, ACTIVE_FLAGS, error));
    BOOST_CHECK(error == SCRIPT_ERR_PQ_SIGNATURE_SIZE || error == SCRIPT_ERR_PQ_PUBKEY_SIZE);
}

BOOST_AUTO_TEST_CASE(timelock_cltv)
{
    const CPQKey key = NewKey();
    const CScript ws = CScript() << CScriptNum(500) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << PubBytes(key) << OP_CHECKSIG;

    Spend early = MakeSpend(ws, 499, 0);
    SetWitness(early, {SignV3(key, early.tx, ws)}, ws);
    ScriptError error;
    BOOST_CHECK(!Verify(early, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_UNSATISFIED_LOCKTIME);

    Spend late = MakeSpend(ws, 500, 0);
    SetWitness(late, {SignV3(key, late.tx, ws)}, ws);
    BOOST_CHECK(Verify(late, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(hashlock_sha256)
{
    const CPQKey key = NewKey();
    const std::vector<unsigned char> secret = {'r', 'v', 'n', 's', 'w', 'a', 'p'};
    uint256 h;
    CSHA256().Write(secret.data(), secret.size()).Finalize(h.begin());
    const CScript ws = CScript() << OP_SHA256 << ToByteVector(h) << OP_EQUALVERIFY << PubBytes(key) << OP_CHECKSIG;

    Spend s = MakeSpend(ws);
    SetWitness(s, {SignV3(key, s.tx, ws), secret}, ws);
    ScriptError error;
    BOOST_CHECK(Verify(s, ACTIVE_FLAGS, error));

    Spend wrong = MakeSpend(ws);
    SetWitness(wrong, {SignV3(key, wrong.tx, ws), {'n', 'o'}}, ws);
    BOOST_CHECK(!Verify(wrong, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_EQUALVERIFY);
}

BOOST_AUTO_TEST_CASE(sighash_types)
{
    const CPQKey key = NewKey();
    const CScript ws = CScript() << PubBytes(key) << OP_CHECKSIG;
    const int types[] = {SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE,
                         SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY};
    for (int type : types) {
        Spend s = MakeSpend(ws);
        SetWitness(s, {SignV3(key, s.tx, ws, type)}, ws);
        ScriptError error;
        BOOST_CHECK_MESSAGE(Verify(s, ACTIVE_FLAGS, error), "sighash type " << type);
        // With the P2AH authorization flag, only SIGHASH_ALL is accepted
        const bool requireAll = Verify(s, ACTIVE_FLAGS | SCRIPT_VERIFY_REQUIRE_SIGHASH_ALL, error);
        BOOST_CHECK_EQUAL(requireAll, type == SIGHASH_ALL);
    }

    // An undefined sighash byte is rejected
    Spend undefined = MakeSpend(ws);
    std::vector<unsigned char> sig = SignV3(key, undefined.tx, ws, SIGHASH_ALL);
    sig.back() = 0x04;
    SetWitness(undefined, {sig}, ws);
    ScriptError error;
    BOOST_CHECK(!Verify(undefined, ACTIVE_FLAGS, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_SIG_HASHTYPE);

    // SIGHASH_NONE lets outputs change; SIGHASH_ALL does not
    Spend none = MakeSpend(ws);
    SetWitness(none, {SignV3(key, none.tx, ws, SIGHASH_NONE)}, ws);
    none.tx.vout[1].nValue = 400;
    BOOST_CHECK(Verify(none, ACTIVE_FLAGS, error));
    Spend all = MakeSpend(ws);
    SetWitness(all, {SignV3(key, all.tx, ws, SIGHASH_ALL)}, ws);
    all.tx.vout[1].nValue = 400;
    BOOST_CHECK(!Verify(all, ACTIVE_FLAGS, error));
}

BOOST_AUTO_TEST_CASE(domain_separated_from_v0_and_v2_digests)
{
    const CPQKey key = NewKey();
    const CScript ws = CScript() << PubBytes(key) << OP_CHECKSIG;
    // A signature over the same fields with the v2 digest must not verify in v3
    Spend s = MakeSpend(ws);
    SetWitness(s, {SignV3(key, s.tx, ws, SIGHASH_ALL, SIGVERSION_WITNESS_V2_PQ)}, ws);
    ScriptError error;
    BOOST_CHECK(!Verify(s, ACTIVE_FLAGS, error));
    // Nor with the v0 digest
    Spend v0 = MakeSpend(ws);
    SetWitness(v0, {SignV3(key, v0.tx, ws, SIGHASH_ALL, SIGVERSION_WITNESS_V0)}, ws);
    BOOST_CHECK(!Verify(v0, ACTIVE_FLAGS, error));
}

BOOST_AUTO_TEST_CASE(soft_fork_semantics_before_activation)
{
    const CScript ws = CScript() << OP_FALSE;
    Spend s = MakeSpend(ws);
    SetWitness(s, {}, ws);
    ScriptError error;
    // Without the RIP-25 flag, v3 keeps future-witness semantics
    BOOST_CHECK(Verify(s, PRE_FLAGS, error));
    BOOST_CHECK(!Verify(s, PRE_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, error));
    BOOST_CHECK_EQUAL(error, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    // With it, the script runs and fails
    BOOST_CHECK(!Verify(s, ACTIVE_FLAGS, error));
}

BOOST_AUTO_TEST_CASE(address_solver_and_weight)
{
    const CPQKey key = NewKey();
    const CScript ws = CScript() << PubBytes(key) << OP_CHECKSIG;
    const CScript spk = GetScriptForWitnessV3PQScript(ws);

    std::vector<std::vector<unsigned char>> solutions;
    txnouttype type;
    BOOST_REQUIRE(Solver(spk, type, solutions));
    BOOST_CHECK_EQUAL(type, TX_WITNESS_V3_PQ_SCRIPTHASH);

    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(spk, dest));
    const WitnessV3PQScriptDestination* v3 = boost::get<WitnessV3PQScriptDestination>(&dest);
    BOOST_REQUIRE(v3 != nullptr);
    BOOST_CHECK(GetScriptForDestination(dest) == spk);

    const std::string address = EncodeDestination(dest);
    BOOST_CHECK(!address.empty());
    BOOST_CHECK(DecodeDestination(address) == dest);
    BOOST_CHECK(IsValidDestinationString(address));
    // v2 and v3 addresses for the same 32 bytes differ
    BOOST_CHECK(EncodeDestination(WitnessV2PQDestination(v3->scriptHash)) != address);

    // Weight: the signature and inline key get the PQ discount, other bytes do not
    Spend s = MakeSpend(ws);
    SetWitness(s, {SignV3(key, s.tx, ws)}, ws);
    const int64_t discount = GetPQScriptWitnessInputDiscount(CTransaction(s.tx).vin[0]);
    BOOST_CHECK_EQUAL(discount, (2421 + 1312) * (PQ_WITNESS_SCALE_FACTOR - WITNESS_SCALE_FACTOR) / PQ_WITNESS_SCALE_FACTOR);
}

BOOST_AUTO_TEST_CASE(wallet_template_parser)
{
    const CPQKey a = NewKey(), b = NewKey();
    int nRequired = 0;
    bool fSingle = false, fTimelocked = false;
    std::vector<std::vector<unsigned char>> keys;

    const CScript single = CScript() << PubBytes(a) << OP_CHECKSIG;
    BOOST_CHECK(ParsePQScriptTemplate(single, nRequired, keys, fSingle, &fTimelocked));
    BOOST_CHECK(fSingle && !fTimelocked && nRequired == 1 && keys.size() == 1);

    const CScript multi = MultisigScript(1, {a, b});
    BOOST_CHECK(ParsePQScriptTemplate(multi, nRequired, keys, fSingle, &fTimelocked));
    BOOST_CHECK(!fSingle && !fTimelocked && nRequired == 1 && keys.size() == 2);

    // Timelocked forms are recognized and reported, so the wallet won't select them
    const CScript cltv = CScript() << 500 << OP_CHECKLOCKTIMEVERIFY << OP_DROP << PubBytes(a) << OP_CHECKSIG;
    BOOST_CHECK(ParsePQScriptTemplate(cltv, nRequired, keys, fSingle, &fTimelocked));
    BOOST_CHECK(fTimelocked);
    const CScript csv = CScript() << 3 << OP_CHECKSEQUENCEVERIFY << OP_DROP << PubBytes(a) << OP_CHECKSIG;
    BOOST_CHECK(ParsePQScriptTemplate(csv, nRequired, keys, fSingle, &fTimelocked));
    BOOST_CHECK(fTimelocked);

    // A lock prefix that isn't a plain number can never be satisfied or isn't what it seems
    const CScript badLock = CScript() << OP_RETURN << OP_CHECKLOCKTIMEVERIFY << OP_DROP << PubBytes(a) << OP_CHECKSIG;
    BOOST_CHECK(!ParsePQScriptTemplate(badLock, nRequired, keys, fSingle, &fTimelocked));

    // Malformed templates
    const std::vector<unsigned char> shortKey(33, 2);
    BOOST_CHECK(!ParsePQScriptTemplate(CScript() << shortKey << OP_CHECKSIG, nRequired, keys, fSingle));
    BOOST_CHECK(!ParsePQScriptTemplate(CScript() << OP_2 << PubBytes(a) << OP_1 << OP_CHECKMULTISIG, nRequired, keys, fSingle));
    BOOST_CHECK(!ParsePQScriptTemplate(CScript() << OP_1 << PubBytes(a) << PubBytes(b) << OP_1 << OP_CHECKMULTISIG, nRequired, keys, fSingle));
    BOOST_CHECK(!ParsePQScriptTemplate(CScript() << OP_1 << PubBytes(a) << shortKey << OP_2 << OP_CHECKMULTISIG, nRequired, keys, fSingle));
    BOOST_CHECK(!ParsePQScriptTemplate(CScript(), nRequired, keys, fSingle));
    BOOST_CHECK(!ParsePQScriptTemplate(CScript() << OP_SHA256 << OP_CHECKSIG, nRequired, keys, fSingle));
}

BOOST_AUTO_TEST_CASE(combine_partial_signatures)
{
    const std::vector<CPQKey> keys = {NewKey(), NewKey(), NewKey()};
    const CScript ws = MultisigScript(2, keys);
    Spend s = MakeSpend(ws);
    const CTransaction tx(s.tx);
    const TransactionSignatureChecker checker(&tx, 0, AMOUNT, Context());
    const CScript& spk = s.funding.vout[0].scriptPubKey;
    const std::vector<unsigned char> wsBytes(ws.begin(), ws.end());

    SignatureData first, second;
    first.scriptWitness.stack = {{}, SignV3(keys[2], s.tx, ws), {}, wsBytes};
    second.scriptWitness.stack = {{}, SignV3(keys[0], s.tx, ws), {}, wsBytes};

    // Either order yields the signatures in key order, which is what consensus needs
    for (const auto& order : {std::make_pair(first, second), std::make_pair(second, first)}) {
        const SignatureData merged = CombineSignatures(spk, checker, order.first, order.second);
        Spend done = s;
        done.tx.vin[0].scriptWitness = merged.scriptWitness;
        ScriptError error;
        BOOST_CHECK(Verify(done, ACTIVE_FLAGS, error));
    }

    // A partial transaction carrying another script must not displace the right one
    const CScript other = MultisigScript(1, {keys[0]});
    SignatureData forged;
    forged.scriptWitness.stack = {{}, SignV3(keys[2], s.tx, ws), std::vector<unsigned char>(other.begin(), other.end())};
    for (const auto& order : {std::make_pair(forged, first), std::make_pair(first, forged)}) {
        const SignatureData merged = CombineSignatures(spk, checker, order.first, order.second);
        BOOST_REQUIRE(!merged.scriptWitness.stack.empty());
        BOOST_CHECK(std::vector<unsigned char>(merged.scriptWitness.stack.back()) == wsBytes);
    }

    // Garbage and signatures by keys outside the script are dropped
    SignatureData stray;
    stray.scriptWitness.stack = {{}, SignV3(NewKey(), s.tx, ws), std::vector<unsigned char>(2421, 7), wsBytes};
    const SignatureData merged = CombineSignatures(spk, checker, stray, first);
    BOOST_REQUIRE_EQUAL(merged.scriptWitness.stack.size(), 4U);
    BOOST_CHECK(std::vector<unsigned char>(merged.scriptWitness.stack[1]) == std::vector<unsigned char>(first.scriptWitness.stack[1]));
    BOOST_CHECK(merged.scriptWitness.stack[2].empty());
}

BOOST_AUTO_TEST_CASE(protected_recipient_decoding)
{
    const CScript ws = CScript() << PubBytes(NewKey()) << OP_CHECKSIG;
    uint256 program;
    CSHA256().Write(ws.data(), ws.size()).Finalize(program.begin());

    CKeyID id;
    uint256 decoded;
    int nVersion = 0;
    for (int version : {2, 3, 4}) {
        const std::string text = EncodeProtectedAssetDestination(version, program);
        BOOST_REQUIRE(!text.empty());
        BOOST_CHECK(DecodeProtectedAssetDestination(text, id, decoded, nVersion));
        BOOST_CHECK_EQUAL(nVersion, version);
        BOOST_CHECK(decoded == program);
        BOOST_CHECK(id == CKeyID(Hash160(program.begin(), program.end())));
    }
    BOOST_CHECK(EncodeProtectedAssetDestination(1, program).empty());

    const std::string v3 = EncodeDestination(WitnessV3PQScriptDestination(program));
    const std::string holderID = EncodeDestination(CKeyID(Hash160(program.begin(), program.end())));

    // The holder ID has to commit to the program
    const std::string wrongID = EncodeDestination(CKeyID(uint160()));
    BOOST_CHECK(!DecodeProtectedAssetDestination(wrongID + "|" + v3, id, decoded, nVersion));
    // Bare script or key addresses, classical addresses and malformed pairs are refused
    BOOST_CHECK(!DecodeProtectedAssetDestination(v3, id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination(holderID, id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination(holderID + "|", id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination("|" + v3, id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination(holderID + "|" + v3 + "|" + v3, id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination(holderID + "|" + holderID, id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination(holderID + "|" + EncodeDestination(CAssetAuthID(program)), id, decoded, nVersion));
    BOOST_CHECK(!DecodeProtectedAssetDestination("", id, decoded, nVersion));
}

BOOST_AUTO_TEST_SUITE_END()
