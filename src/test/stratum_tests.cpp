// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <hash.h>
#include <interfaces/stratum.h>
#include <node/stratum.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <vector>

namespace {

std::vector<uint8_t> BuildLegacyCoinbase(const interfaces::StratumMiningJob& job,
                                         const std::vector<uint8_t>& miner_extranonce,
                                         const std::vector<uint8_t>& miner_graffiti,
                                         uint16_t miner_vout_count,
                                         const std::vector<uint8_t>& miner_vouts)
{
    std::vector<uint8_t> script_sig;
    script_sig.insert(script_sig.end(), job.script_sig_head.begin(), job.script_sig_head.end());
    script_sig.insert(script_sig.end(), miner_extranonce.begin(), miner_extranonce.end());
    script_sig.insert(script_sig.end(), job.template_graffiti.begin(), job.template_graffiti.end());
    script_sig.insert(script_sig.end(), miner_graffiti.begin(), miner_graffiti.end());
    script_sig.insert(script_sig.end(), job.script_sig_tail.begin(), job.script_sig_tail.end());

    DataStream s;
    s << job.coinbase_version;
    WriteCompactSize(s, 1); // vin count
    s << uint256::ZERO;
    s << uint32_t{0xFFFFFFFF};
    WriteCompactSize(s, script_sig.size());
    s.write(std::as_bytes(std::span{script_sig}));
    s << job.coinbase_sequence;
    WriteCompactSize(s, static_cast<uint64_t>(miner_vout_count) + job.template_vout_count);
    s.write(std::as_bytes(std::span{miner_vouts}));
    s.write(std::as_bytes(std::span{job.template_vouts}));
    s << job.coinbase_lock_time;

    std::vector<uint8_t> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
}

uint256 DeriveMerkleRoot(const std::vector<uint8_t>& legacy_cb, const std::vector<uint8_t>& merkle_path)
{
    BOOST_REQUIRE_EQUAL(merkle_path.size() % 32, 0U);
    uint256 h{Hash(legacy_cb)};
    for (size_t i = 0; i < merkle_path.size(); i += 32) {
        uint256 sibling{std::span<const uint8_t>{merkle_path.data() + i, 32}};
        h = Hash(h, sibling);
    }
    return h;
}

uint32_t GrindNonce(uint32_t version, const uint256& prev_hash, const uint256& merkle_root, uint32_t ntime, uint32_t nbits, uint256& out_hash)
{
    arith_uint256 target;
    target.SetCompact(nbits);

    CBlockHeader header;
    header.nVersion = static_cast<int32_t>(version);
    header.hashPrevBlock = prev_hash;
    header.hashMerkleRoot = merkle_root;
    header.nTime = ntime;
    header.nBits = nbits;

    for (uint32_t nonce = 0; nonce < 0x100000; ++nonce) {
        header.nNonce = nonce;
        out_hash = header.GetHash();
        if (UintToArith256(out_hash) <= target) {
            return nonce;
        }
    }
    BOOST_FAIL("Failed to find valid regtest nonce");
    return 0;
}

std::vector<uint8_t> SerializeTxOut(CAmount value, const CScript& script)
{
    DataStream s;
    s << CTxOut{value, script};
    std::vector<uint8_t> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(stratum_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(high_bit_slot_encoding)
{
    auto check = [](uint32_t slot, std::vector<uint8_t> expected) {
        auto encoded{node::EncodeHighBitSlot(slot)};
        BOOST_REQUIRE(encoded.has_value());
        BOOST_CHECK(*encoded == expected);
    };

    // Tier 0 (1 byte)
    check(0, {0x00});
    check(127, {0x7F});

    // Tier 1 (2 bytes)
    check(128, {0x80, 0x00});
    check(255, {0x80, 0x7F});
    check(256, {0x80, 0x80});
    check(16'511, {0xBF, 0xFF});

    // Tier 2 (3 bytes)
    check(16'512, {0xC0, 0x00, 0x00});
    check(2'113'663, {0xDF, 0xFF, 0xFF});

    // Tier 3 (4 bytes)
    check(2'113'664, {0xE0, 0x00, 0x00, 0x00});
    check(270'549'119, {0xEF, 0xFF, 0xFF, 0xFF});

    // Exhausted above Tier 3
    BOOST_CHECK(!node::EncodeHighBitSlot(270'549'120).has_value());
}

BOOST_AUTO_TEST_CASE(stratum_registration_job_and_solve)
{
    auto stratum{interfaces::MakeStratum(m_node, /*wait_loaded=*/false)};
    BOOST_REQUIRE(stratum);

    // Over-length userIdentity rejected
    interfaces::StratumRegisterResponse bad_resp;
    auto bad_session{stratum->registerSession({std::string(65, 'a'), "miner/1.0", 1000}, bad_resp)};
    BOOST_CHECK(!bad_session);
    BOOST_CHECK(bad_resp.status == interfaces::StratumRegisterStatus::REJECTED);
    BOOST_CHECK_EQUAL(bad_resp.reject_reason, "invalid-identity");
    BOOST_CHECK(bad_resp.session_extranonce.empty());

    // Two valid sessions receive distinct prefix-free extranonces
    interfaces::StratumRegisterResponse resp1;
    auto session1{stratum->registerSession({"axe01", "ESP-Miner/2.15.0", 500'000'000'000ULL}, resp1)};
    BOOST_REQUIRE(session1);
    BOOST_CHECK(resp1.status == interfaces::StratumRegisterStatus::ACCEPTED);
    BOOST_CHECK_EQUAL(resp1.server_identity, "bitcoin-node");
    BOOST_CHECK_EQUAL(resp1.network_magic, 0xDAB5BFFAU); // regtest
    BOOST_CHECK(resp1.reject_reason.empty());
    BOOST_REQUIRE_EQUAL(resp1.session_extranonce.size(), 1U);

    interfaces::StratumRegisterResponse resp2;
    auto session2{stratum->registerSession({"proxy01", "sl-router/0.1.0", 0}, resp2)};
    BOOST_REQUIRE(session2);
    BOOST_CHECK(resp2.status == interfaces::StratumRegisterStatus::ACCEPTED);
    BOOST_CHECK(resp1.session_extranonce != resp2.session_extranonce);

    // Initial targets
    const auto target1{session1->getTarget()};
    BOOST_CHECK_EQUAL(target1.target_id, 1);
    const auto target2{session2->getTarget()};
    BOOST_CHECK_EQUAL(target2.target_id, 0);

    // Broadcast-identical jobs across sessions
    const auto job1{session1->getJob(/*cooldown=*/false)};
    const auto job2{session2->getJob(/*cooldown=*/false)};
    BOOST_REQUIRE(job1.has_value());
    BOOST_REQUIRE(job2.has_value());
    BOOST_CHECK_EQUAL(job1->job_id, job2->job_id);
    BOOST_CHECK(job1->prev_hash == job2->prev_hash);
    BOOST_CHECK(job1->script_sig_head == job2->script_sig_head);
    BOOST_CHECK(job1->template_vouts == job2->template_vouts);
    BOOST_CHECK_EQUAL(job1->script_sig_len, 0);
    BOOST_CHECK_EQUAL(job1->version_rolling_mask, 0x1FFFFFE0U);
    BOOST_CHECK_GT(job1->unallocated_sats, 0U);
    BOOST_CHECK_GT(job1->coinbase_weight_budget, 0U);
    BOOST_CHECK_GT(job1->graffiti_budget, 0U);

    const CScript payout_script{CScript() << OP_TRUE};
    const auto payout_bytes{SerializeTxOut(static_cast<CAmount>(job1->unallocated_sats), payout_script)};
    std::vector<uint8_t> extranonce1{resp1.session_extranonce};
    extranonce1.push_back(0x01);
    const std::vector<uint8_t> graffiti{'/', 'S', 'L', '/'};

    auto base_share = [&]() {
        interfaces::StratumSubmitShare s;
        s.share_id = 1;
        s.job_id = job1->job_id;
        s.nonce = 0;
        s.ntime = job1->ntime;
        s.version = job1->version;
        s.miner_extranonce = extranonce1;
        s.miner_graffiti = graffiti;
        s.miner_vout_count = 1;
        s.miner_vouts = payout_bytes;
        s.coinbase_weight_need = 1000;
        s.target_id = target1.target_id;
        return s;
    };

    // Unknown job -> stale-job
    {
        auto s{base_share()};
        s.job_id = job1->job_id + 12345;
        auto r{session1->submitShare(s)};
        BOOST_CHECK(r.status == interfaces::StratumShareStatus::STALE);
        BOOST_CHECK_EQUAL(r.reason, "stale-job");
    }

    // Wrong extranonce prefix -> invalid-extranonce-prefix
    {
        auto s{base_share()};
        s.miner_extranonce = resp2.session_extranonce;
        auto r{session1->submitShare(s)};
        BOOST_CHECK(r.status == interfaces::StratumShareStatus::REJECTED);
        BOOST_CHECK_EQUAL(r.reason, "invalid-extranonce-prefix");
    }

    // Disallowed version bit -> invalid-version-mask
    {
        auto s{base_share()};
        s.version = job1->version ^ 0x1U;
        auto r{session1->submitShare(s)};
        BOOST_CHECK(r.status == interfaces::StratumShareStatus::REJECTED);
        BOOST_CHECK_EQUAL(r.reason, "invalid-version-mask");
    }

    // Overclaiming reward -> reward-overclaim
    {
        auto s{base_share()};
        s.miner_vouts = SerializeTxOut(static_cast<CAmount>(job1->unallocated_sats + 1), payout_script);
        auto r{session1->submitShare(s)};
        BOOST_CHECK(r.status == interfaces::StratumShareStatus::REJECTED);
        BOOST_CHECK_EQUAL(r.reason, "reward-overclaim");
    }

    // Valid block solve with version rolling
    const uint32_t rolled_version{job1->version ^ 0x20U};
    const auto legacy_cb{BuildLegacyCoinbase(*job1, extranonce1, graffiti, 1, payout_bytes)};
    const uint256 merkle_root{DeriveMerkleRoot(legacy_cb, job1->merkle_path)};
    uint256 solved_hash;
    const uint32_t winning_nonce{GrindNonce(rolled_version, job1->prev_hash, merkle_root, job1->ntime, job1->nbits, solved_hash)};

    const int height_before{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())};
    {
        auto s{base_share()};
        s.share_id = 7;
        s.nonce = winning_nonce;
        s.version = rolled_version;
        s.coinbase_weight_need = static_cast<uint32_t>(legacy_cb.size() * 4 + 36);
        auto r{session1->submitShare(s)};
        BOOST_CHECK_EQUAL(r.share_id, 7);
        BOOST_CHECK_EQUAL(r.job_id, job1->job_id);
        BOOST_CHECK(r.status == interfaces::StratumShareStatus::ACCEPTED);
        BOOST_CHECK(r.block_found);
        BOOST_CHECK(r.reason.empty());
    }

    const int height_after{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())};
    const uint256 tip_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash())};
    BOOST_CHECK_EQUAL(height_after, height_before + 1);
    BOOST_CHECK(tip_hash == solved_hash);

    // Resubmitting on superseded tip -> stale-prevhash
    {
        auto s{base_share()};
        s.nonce = winning_nonce;
        s.version = rolled_version;
        auto r{session1->submitShare(s)};
        BOOST_CHECK(r.status == interfaces::StratumShareStatus::STALE);
        BOOST_CHECK_EQUAL(r.reason, "stale-prevhash");
    }
}

BOOST_AUTO_TEST_CASE(vardiff_retargeting)
{
    arith_uint256 diff1;
    diff1.SetCompact(0x1d00ffff);
    const arith_uint256 net_prod{diff1 / 1000};       // production network (diff 1000)
    const arith_uint256 cur_diff10{diff1 / 10};       // session at diff 10
    const uint256 cur_u256{ArithToUint256(cur_diff10)};
    const uint256 net_u256{ArithToUint256(net_prod)};

    // In-band (10..20 s) -> no retarget
    BOOST_CHECK(!node::ComputeNextVardiffTarget(cur_u256, net_u256, 10'000).has_value());
    BOOST_CHECK(!node::ComputeNextVardiffTarget(cur_u256, net_u256, 15'000).has_value());
    BOOST_CHECK(!node::ComputeNextVardiffTarget(cur_u256, net_u256, 20'000).has_value());

    // Shares too fast (5 s vs 15 s target) -> target shrinks (~1/3, harder)
    {
        auto next{node::ComputeNextVardiffTarget(cur_u256, net_u256, 5'000)};
        BOOST_REQUIRE(next.has_value());
        BOOST_CHECK(UintToArith256(*next) < cur_diff10);
        BOOST_CHECK(UintToArith256(*next) >= net_prod);
    }

    // Extreme burst (100 ms) -> clamped at 0.25x (4x harder max per step)
    {
        auto next{node::ComputeNextVardiffTarget(cur_u256, net_u256, 100)};
        BOOST_REQUIRE(next.has_value());
        const arith_uint256 expected{(cur_diff10 / 1024) * 256};
        BOOST_CHECK(UintToArith256(*next) == expected);
    }

    // Shares too slow (30 s vs 15 s target) -> target grows (~2x, easier)
    {
        auto next{node::ComputeNextVardiffTarget(cur_u256, net_u256, 30'000)};
        BOOST_REQUIRE(next.has_value());
        BOOST_CHECK(UintToArith256(*next) > cur_diff10);
        BOOST_CHECK(UintToArith256(*next) <= diff1);
    }

    // Network target clamp: never harder than network_target
    {
        const uint256 near_net{ArithToUint256(net_prod * 2)};
        auto next{node::ComputeNextVardiffTarget(near_net, net_u256, 100)};
        BOOST_REQUIRE(next.has_value());
        BOOST_CHECK(UintToArith256(*next) == net_prod);
        // Already at network_target -> no-op
        BOOST_CHECK(!node::ComputeNextVardiffTarget(net_u256, net_u256, 100).has_value());
    }
}

BOOST_AUTO_TEST_CASE(dynamic_coinbase_weight_need_resizing)
{
    auto stratum{interfaces::MakeStratum(m_node, /*wait_loaded=*/false)};
    BOOST_REQUIRE(stratum);

    interfaces::StratumRegisterResponse resp;
    auto session{stratum->registerSession({"pool-worker", "sl-router/0.1.0", 0}, resp)};
    BOOST_REQUIRE(session);

    const auto job_initial{session->getJob(/*cooldown=*/false)};
    BOOST_REQUIRE(job_initial.has_value());
    const uint32_t initial_budget{job_initial->coinbase_weight_budget};

    // Submit a valid share reporting a larger coinbaseWeightNeed (50,000 WU)
    const CScript payout_script{CScript() << OP_TRUE};
    const auto payout_bytes{SerializeTxOut(static_cast<CAmount>(job_initial->unallocated_sats), payout_script)};
    std::vector<uint8_t> en{resp.session_extranonce};
    en.push_back(0x02);
    const auto legacy_cb{BuildLegacyCoinbase(*job_initial, en, {}, 1, payout_bytes)};
    const uint256 merkle_root{DeriveMerkleRoot(legacy_cb, job_initial->merkle_path)};
    uint256 solved_hash;
    const uint32_t nonce{GrindNonce(job_initial->version, job_initial->prev_hash, merkle_root,
                                    job_initial->ntime, job_initial->nbits, solved_hash)};

    interfaces::StratumSubmitShare share;
    share.share_id = 1;
    share.job_id = job_initial->job_id;
    share.nonce = nonce;
    share.ntime = job_initial->ntime;
    share.version = job_initial->version;
    share.miner_extranonce = en;
    share.miner_vout_count = 1;
    share.miner_vouts = payout_bytes;
    share.coinbase_weight_need = 50'000;
    share.target_id = session->getTarget().target_id;

    const auto share_resp{session->submitShare(share)};
    BOOST_CHECK(share_resp.status == interfaces::StratumShareStatus::ACCEPTED);

    // Next job should have a significantly larger coinbaseWeightBudget (~50,000 WU)
    const auto job_raised{session->getJob(/*cooldown=*/false)};
    BOOST_REQUIRE(job_raised.has_value());
    BOOST_CHECK_GT(job_raised->coinbase_weight_budget, initial_budget + 30'000U);

    // Disconnecting the session discards its weight need; next scheduled build returns to default reserve
    session.reset();

    interfaces::StratumRegisterResponse resp2;
    auto session2{stratum->registerSession({"solo-worker", "ESP-Miner/2.15.0", 0}, resp2)};
    BOOST_REQUIRE(session2);

    // Mine a block so a fresh job is built on the new tip without the disconnected session's weight need
    const auto job_before_drop{session2->getJob(/*cooldown=*/false)};
    BOOST_REQUIRE(job_before_drop.has_value());
    const auto payout2{SerializeTxOut(static_cast<CAmount>(job_before_drop->unallocated_sats), payout_script)};
    std::vector<uint8_t> en2{resp2.session_extranonce};
    en2.push_back(0x03);
    const auto legacy_cb2{BuildLegacyCoinbase(*job_before_drop, en2, {}, 1, payout2)};
    const uint256 merkle2{DeriveMerkleRoot(legacy_cb2, job_before_drop->merkle_path)};
    uint256 solved_hash2;
    const uint32_t nonce2{GrindNonce(job_before_drop->version, job_before_drop->prev_hash, merkle2,
                                     job_before_drop->ntime, job_before_drop->nbits, solved_hash2)};

    interfaces::StratumSubmitShare share2;
    share2.share_id = 2;
    share2.job_id = job_before_drop->job_id;
    share2.nonce = nonce2;
    share2.ntime = job_before_drop->ntime;
    share2.version = job_before_drop->version;
    share2.miner_extranonce = en2;
    share2.miner_vout_count = 1;
    share2.miner_vouts = payout2;
    share2.coinbase_weight_need = 1'000;
    share2.target_id = session2->getTarget().target_id;
    BOOST_CHECK(session2->submitShare(share2).status == interfaces::StratumShareStatus::ACCEPTED);

    const auto job_after_drop{session2->getJob(/*cooldown=*/false)};
    BOOST_REQUIRE(job_after_drop.has_value());
    BOOST_CHECK_LT(job_after_drop->coinbase_weight_budget, job_raised->coinbase_weight_budget);
}

BOOST_AUTO_TEST_SUITE_END()
