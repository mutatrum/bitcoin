// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifdef ENABLE_STRATUM_LOCAL

#include <addresstype.h>
#include <arith_uint256.h>
#include <crypto/common.h>
#include <hash.h>
#include <key_io.h>
#include <node/stratum.capnp.h>
#include <node/stratum.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <capnp/message.h>
#include <capnp/serialize.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

int ConnectUnix(const fs::path& path)
{
    const int fd{::socket(AF_UNIX, SOCK_STREAM, 0)};
    BOOST_REQUIRE_GE(fd, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const std::string s{fs::PathToString(path)};
    BOOST_REQUIRE_LT(s.size(), sizeof(addr.sun_path));
    std::memcpy(addr.sun_path, s.c_str(), s.size() + 1);
    BOOST_REQUIRE_EQUAL(::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0);
    return fd;
}

void SendMsg(int fd, capnp::MessageBuilder& builder)
{
    auto flat{capnp::messageToFlatArray(builder)};
    auto bytes{flat.asBytes()};
    size_t sent{0};
    while (sent < bytes.size()) {
        const ssize_t n{::send(fd, bytes.begin() + sent, bytes.size() - sent, MSG_NOSIGNAL)};
        BOOST_REQUIRE_GT(n, 0);
        sent += static_cast<size_t>(n);
    }
}

enum class RecvStatus {
    OK,
    CLOSED,
    TIMEOUT,
};

RecvStatus RecvExactStatus(int fd, uint8_t* dst, size_t len, int timeout_ms = 5000)
{
    size_t got{0};
    while (got < len) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        const int rc{::poll(&p, 1, timeout_ms)};
        if (rc == 0) return RecvStatus::TIMEOUT;
        if (rc < 0) return RecvStatus::CLOSED;
        const ssize_t n{::recv(fd, dst + got, len - got, 0)};
        if (n <= 0) return RecvStatus::CLOSED;
        got += static_cast<size_t>(n);
    }
    return RecvStatus::OK;
}

RecvStatus RecvFrameStatus(int fd, std::vector<capnp::word>& out_words, int timeout_ms = 5000)
{
    uint8_t hdr[8];
    const RecvStatus hdr_status{RecvExactStatus(fd, hdr, 8, timeout_ms)};
    if (hdr_status != RecvStatus::OK) return hdr_status;
    const uint32_t seg_count_minus_1{ReadLE32(hdr)};
    const uint32_t seg0_words{ReadLE32(hdr + 4)};
    BOOST_REQUIRE_EQUAL(seg_count_minus_1, 0U);
    BOOST_REQUIRE_GT(seg0_words, 0U);
    out_words.resize(1 + seg0_words);
    std::memcpy(out_words.data(), hdr, 8);
    return RecvExactStatus(fd, reinterpret_cast<uint8_t*>(out_words.data() + 1), static_cast<size_t>(seg0_words) * 8, timeout_ms);
}

bool RecvFrame(int fd, std::vector<capnp::word>& out_words, int timeout_ms = 5000)
{
    return RecvFrameStatus(fd, out_words, timeout_ms) == RecvStatus::OK;
}

std::vector<uint8_t> BuildLegacyCoinbase(stratum::capnp::MiningJob::Reader job,
                                         const std::vector<uint8_t>& miner_extranonce,
                                         const std::vector<uint8_t>& miner_graffiti,
                                         uint16_t miner_vout_count,
                                         const std::vector<uint8_t>& miner_vouts)
{
    const auto head{job.getScriptSigHead()};
    const auto tgraf{job.getTemplateGraffiti()};
    const auto tail{job.getScriptSigTail()};
    const auto tvouts{job.getTemplateVouts()};

    std::vector<uint8_t> script_sig;
    script_sig.insert(script_sig.end(), head.begin(), head.end());
    script_sig.insert(script_sig.end(), miner_extranonce.begin(), miner_extranonce.end());
    script_sig.insert(script_sig.end(), tgraf.begin(), tgraf.end());
    script_sig.insert(script_sig.end(), miner_graffiti.begin(), miner_graffiti.end());
    script_sig.insert(script_sig.end(), tail.begin(), tail.end());

    DataStream s;
    s << job.getCoinbaseVersion();
    WriteCompactSize(s, 1);
    s << uint256::ZERO;
    s << uint32_t{0xFFFFFFFF};
    WriteCompactSize(s, script_sig.size());
    s.write(std::as_bytes(std::span{script_sig}));
    s << job.getCoinbaseSequence();
    WriteCompactSize(s, static_cast<uint64_t>(miner_vout_count) + job.getTemplateVoutCount());
    s.write(std::as_bytes(std::span{miner_vouts}));
    s.write(std::as_bytes(std::span{tvouts.begin(), tvouts.size()}));
    s << job.getCoinbaseLockTime();

    std::vector<uint8_t> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
}

uint256 DeriveMerkleRoot(const std::vector<uint8_t>& legacy_cb, kj::ArrayPtr<const kj::byte> merkle_path)
{
    BOOST_REQUIRE_EQUAL(merkle_path.size() % 32, 0U);
    uint256 h{Hash(legacy_cb)};
    for (size_t i = 0; i < merkle_path.size(); i += 32) {
        uint256 sibling{std::span<const uint8_t>{merkle_path.begin() + i, 32}};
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

    check(0, {0x00});
    check(127, {0x7F});
    check(128, {0x80, 0x00});
    check(255, {0x80, 0x7F});
    check(256, {0x80, 0x80});
    check(16'511, {0xBF, 0xFF});
    check(16'512, {0xC0, 0x00, 0x00});
    check(2'113'663, {0xDF, 0xFF, 0xFF});
    check(2'113'664, {0xE0, 0x00, 0x00, 0x00});
    check(270'549'119, {0xEF, 0xFF, 0xFF, 0xFF});
    BOOST_CHECK(!node::EncodeHighBitSlot(270'549'120).has_value());
}

BOOST_AUTO_TEST_CASE(vardiff_retargeting)
{
    arith_uint256 diff1;
    diff1.SetCompact(0x1d00ffff);
    const arith_uint256 net_prod{diff1 / 1000};
    const arith_uint256 cur_diff10{diff1 / 10};
    const uint256 cur_u256{ArithToUint256(cur_diff10)};
    const uint256 net_u256{ArithToUint256(net_prod)};

    BOOST_CHECK(!node::ComputeNextVardiffTarget(cur_u256, net_u256, 10'000).has_value());
    BOOST_CHECK(!node::ComputeNextVardiffTarget(cur_u256, net_u256, 15'000).has_value());
    BOOST_CHECK(!node::ComputeNextVardiffTarget(cur_u256, net_u256, 20'000).has_value());

    {
        auto next{node::ComputeNextVardiffTarget(cur_u256, net_u256, 5'000)};
        BOOST_REQUIRE(next.has_value());
        BOOST_CHECK(UintToArith256(*next) < cur_diff10);
        BOOST_CHECK(UintToArith256(*next) >= net_prod);
    }

    {
        auto next{node::ComputeNextVardiffTarget(cur_u256, net_u256, 100)};
        BOOST_REQUIRE(next.has_value());
        const arith_uint256 expected{(cur_diff10 / 1024) * 256};
        BOOST_CHECK(UintToArith256(*next) == expected);
    }

    {
        auto next{node::ComputeNextVardiffTarget(cur_u256, net_u256, 30'000)};
        BOOST_REQUIRE(next.has_value());
        BOOST_CHECK(UintToArith256(*next) > cur_diff10);
        BOOST_CHECK(UintToArith256(*next) <= diff1);
    }

    {
        const uint256 near_net{ArithToUint256(net_prod * 2)};
        auto next{node::ComputeNextVardiffTarget(near_net, net_u256, 100)};
        BOOST_REQUIRE(next.has_value());
        BOOST_CHECK(UintToArith256(*next) == net_prod);
        BOOST_CHECK(!node::ComputeNextVardiffTarget(net_u256, net_u256, 100).has_value());
    }
}

BOOST_AUTO_TEST_CASE(stratum_unix_wire_end_to_end)
{
    const fs::path sock_path{fs::PathFromString(strprintf("/tmp/sl-test-%d.sock", ::getpid()))};
    node::StratumOptions opts;
    opts.bind_addresses = {"unix:" + fs::PathToString(sock_path)};
    opts.server_identity = "test-node";
    opts.template_graffiti = "/Core/";
    opts.max_reserved_weight = 100'000;
    opts.wait_for_ibd = false;

    node::StratumServer server(m_node, std::move(opts));
    std::string err;
    BOOST_REQUIRE_MESSAGE(server.Start(err), err);

    // 1. Over-length userIdentity rejected and connection closed
    {
        const int bad_fd{ConnectUnix(sock_path)};
        capnp::MallocMessageBuilder b;
        auto req{b.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest()};
        req.setUserIdentity(std::string(65, 'x'));
        req.setUserAgent("test/1.0");
        req.setNominalHashRate(1000);
        SendMsg(bad_fd, b);

        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(bad_fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto msg{r.getRoot<stratum::capnp::StratumMessage>()};
        BOOST_REQUIRE(msg.which() == stratum::capnp::StratumMessage::REGISTER_RESPONSE);
        auto resp{msg.getRegisterResponse()};
        BOOST_CHECK(resp.getStatus() == stratum::capnp::RegisterStatus::REJECTED);
        BOOST_CHECK_EQUAL(std::string(resp.getRejectReason().cStr()), "invalid-identity");
        BOOST_CHECK_EQUAL(resp.getSessionExtranonce().size(), 0U);
        ::close(bad_fd);
    }

    // 2. Register valid miner session over stratum-local+unix://
    const int fd{ConnectUnix(sock_path)};
    {
        capnp::MallocMessageBuilder b;
        auto req{b.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest()};
        req.setUserIdentity("axe01");
        req.setUserAgent("ESP-Miner/2.15.0 (Bitaxe)");
        req.setNominalHashRate(500'000'000'000ULL);
        SendMsg(fd, b);
    }

    // Receive RegisterResponse
    std::vector<uint8_t> session_en;
    {
        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto msg{r.getRoot<stratum::capnp::StratumMessage>()};
        BOOST_REQUIRE(msg.which() == stratum::capnp::StratumMessage::REGISTER_RESPONSE);
        auto resp{msg.getRegisterResponse()};
        BOOST_CHECK(resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        BOOST_CHECK_EQUAL(std::string(resp.getServerIdentity().cStr()), "test-node");
        BOOST_CHECK_EQUAL(resp.getNetworkMagic(), 0xDAB5BFFAU); // regtest
        BOOST_CHECK_EQUAL(std::string(resp.getRejectReason().cStr()), "");
        auto en{resp.getSessionExtranonce()};
        BOOST_REQUIRE_GE(en.size(), 1U);
        session_en.assign(en.begin(), en.end());
    }

    // Receive initial SetTarget (nominalHashRate > 0 -> targetId == 1)
    uint8_t active_target_id{0};
    {
        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto msg{r.getRoot<stratum::capnp::StratumMessage>()};
        BOOST_REQUIRE(msg.which() == stratum::capnp::StratumMessage::SET_TARGET);
        auto st{msg.getSetTarget()};
        BOOST_CHECK_EQUAL(st.getTargetId(), 1);
        BOOST_CHECK_EQUAL(st.getTarget().size(), 32U);
        active_target_id = st.getTargetId();
    }

    // Receive active MiningJob
    std::vector<capnp::word> job_words;
    BOOST_REQUIRE(RecvFrame(fd, job_words));
    capnp::FlatArrayMessageReader job_reader(kj::arrayPtr(job_words.data(), job_words.size()));
    auto job_msg{job_reader.getRoot<stratum::capnp::StratumMessage>()};
    BOOST_REQUIRE(job_msg.which() == stratum::capnp::StratumMessage::MINING_JOB);
    auto job{job_msg.getMiningJob()};

    BOOST_CHECK_EQUAL(job.getScriptSigLen(), 0);
    BOOST_CHECK_EQUAL(job.getVersionRollingMask(), 0x1FFFFFE0U);
    BOOST_CHECK_GT(job.getUnallocatedSats(), 0U);
    BOOST_CHECK_GE(job.getTemplateVoutCount(), 1U);
    BOOST_CHECK_GT(job.getTemplateVouts().size(), 0U);
    BOOST_CHECK_GT(job.getCoinbaseWeightBudget(), 0U);
    BOOST_CHECK_GT(job.getGraffitiBudget(), 0U);
    const auto head{job.getScriptSigHead()};
    BOOST_REQUIRE_GE(head.size(), 4U);
    BOOST_CHECK_EQUAL(head[head.size() - 3], 0x53);
    BOOST_CHECK_EQUAL(head[head.size() - 2], 0x4c);
    BOOST_CHECK_EQUAL(head[head.size() - 1], 0xff);

    const uint32_t initial_budget{job.getCoinbaseWeightBudget()};
    const CScript payout_script{CScript() << OP_TRUE};
    const auto payout_bytes{SerializeTxOut(static_cast<CAmount>(job.getUnallocatedSats()), payout_script)};
    std::vector<uint8_t> en1{session_en};
    en1.push_back(0x01);
    const std::vector<uint8_t> graffiti{'/', 'S', 'L', '/'};

    // 3. Negative share checks (wrong extranonce prefix, unallocated funds prohibited, value-bearing OP_RETURN)
    {
        capnp::MallocMessageBuilder b;
        auto sh{b.initRoot<stratum::capnp::StratumMessage>().initSubmitShare()};
        sh.setShareId(1);
        sh.setJobId(job.getJobId());
        sh.setNonce(0);
        sh.setNtime(job.getNtime());
        sh.setVersion(job.getVersion());
        const uint8_t wrong_en[2]{0x7E, 0x01};
        sh.setMinerExtranonce(kj::arrayPtr(wrong_en, 2));
        sh.setMinerVoutCount(1);
        sh.setMinerVouts(kj::arrayPtr(payout_bytes.data(), payout_bytes.size()));
        sh.setCoinbaseWeightNeed(1000);
        sh.setTargetId(active_target_id);
        SendMsg(fd, b);

        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto sr{r.getRoot<stratum::capnp::StratumMessage>().getShareResponse()};
        BOOST_CHECK(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        BOOST_CHECK_EQUAL(std::string(sr.getReason().cStr()), "invalid-extranonce-prefix");
    }

    // 3b. Unallocated funds prohibited by default when minerVoutCount == 0 and unallocatedSats > 0
    {
        capnp::MallocMessageBuilder b;
        auto sh{b.initRoot<stratum::capnp::StratumMessage>().initSubmitShare()};
        sh.setShareId(2);
        sh.setJobId(job.getJobId());
        sh.setNonce(0);
        sh.setNtime(job.getNtime());
        sh.setVersion(job.getVersion());
        sh.setMinerExtranonce(kj::arrayPtr(en1.data(), en1.size()));
        sh.setMinerVoutCount(0);
        sh.setCoinbaseWeightNeed(1000);
        sh.setTargetId(active_target_id);
        SendMsg(fd, b);

        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto sr{r.getRoot<stratum::capnp::StratumMessage>().getShareResponse()};
        BOOST_CHECK(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        BOOST_CHECK_EQUAL(std::string(sr.getReason().cStr()), "unallocated-funds-prohibited");
    }

    // 3c. Value-bearing OP_RETURN rejected (no burning BTC)
    {
        const CScript op_return_script{CScript() << OP_RETURN << std::vector<uint8_t>{0x01, 0x02}};
        const auto bad_opret{SerializeTxOut(static_cast<CAmount>(job.getUnallocatedSats()), op_return_script)};
        capnp::MallocMessageBuilder b;
        auto sh{b.initRoot<stratum::capnp::StratumMessage>().initSubmitShare()};
        sh.setShareId(3);
        sh.setJobId(job.getJobId());
        sh.setNonce(0);
        sh.setNtime(job.getNtime());
        sh.setVersion(job.getVersion());
        sh.setMinerExtranonce(kj::arrayPtr(en1.data(), en1.size()));
        sh.setMinerVoutCount(1);
        sh.setMinerVouts(kj::arrayPtr(bad_opret.data(), bad_opret.size()));
        sh.setCoinbaseWeightNeed(1000);
        sh.setTargetId(active_target_id);
        SendMsg(fd, b);

        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto sr{r.getRoot<stratum::capnp::StratumMessage>().getShareResponse()};
        BOOST_CHECK(sr.getStatus() == stratum::capnp::ShareStatus::REJECTED);
        BOOST_CHECK_EQUAL(std::string(sr.getReason().cStr()), "dust-output");
    }

    // 3d. Rapid register + disconnect with 0 shares recycles prefix immediately (smart quarantine)
    {
        auto quick_reg_and_close = [&]() -> std::vector<uint8_t> {
            const int tmp_fd{ConnectUnix(sock_path)};
            capnp::MallocMessageBuilder b;
            auto req{b.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest()};
            req.setUserIdentity("ephemeral\n\rtest");
            req.setUserAgent("probe/1.0\t\x07");
            req.setNominalHashRate(0);
            SendMsg(tmp_fd, b);

            std::vector<capnp::word> words;
            BOOST_REQUIRE(RecvFrame(tmp_fd, words));
            capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
            auto resp{r.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse()};
            BOOST_REQUIRE(resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
            auto raw{resp.getSessionExtranonce()};
            std::vector<uint8_t> prefix(raw.begin(), raw.end());
            ::close(tmp_fd);
            return prefix;
        };
        const auto first_prefix{quick_reg_and_close()};
        // Poll until server thread cleanup releases the prefix back to the free pool
        bool reused{false};
        const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{2}};
        while (std::chrono::steady_clock::now() < deadline) {
            if (quick_reg_and_close() == first_prefix) {
                reused = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
        BOOST_CHECK(reused);
    }

    // 4. End-to-end valid block solve with version rolling + dynamic coinbaseWeightNeed raise (50,000 WU)
    const uint32_t rolled_version{job.getVersion() ^ 0x20U};
    const auto legacy_cb{BuildLegacyCoinbase(job, en1, graffiti, 1, payout_bytes)};
    const uint256 merkle_root{DeriveMerkleRoot(legacy_cb, job.getMerklePath())};
    const uint256 prev_hash{std::span<const uint8_t>{job.getPrevHash().begin(), 32}};
    uint256 solved_hash;
    const uint32_t winning_nonce{GrindNonce(rolled_version, prev_hash, merkle_root, job.getNtime(), job.getNbits(), solved_hash)};

    const int height_before{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())};
    {
        capnp::MallocMessageBuilder b;
        auto sh{b.initRoot<stratum::capnp::StratumMessage>().initSubmitShare()};
        sh.setShareId(42);
        sh.setJobId(job.getJobId());
        sh.setNonce(winning_nonce);
        sh.setNtime(job.getNtime());
        sh.setVersion(rolled_version);
        sh.setMinerExtranonce(kj::arrayPtr(en1.data(), en1.size()));
        sh.setMinerGraffiti(kj::arrayPtr(graffiti.data(), graffiti.size()));
        sh.setMinerVoutCount(1);
        sh.setMinerVouts(kj::arrayPtr(payout_bytes.data(), payout_bytes.size()));
        sh.setCoinbaseWeightNeed(50'000);
        sh.setTargetId(active_target_id);
        SendMsg(fd, b);
    }

    // Server may push the new MiningJob from the new tip before or after ShareResponse; read both
    bool got_share_resp{false};
    bool got_next_job{false};
    uint32_t next_job_budget{0};
    for (int i = 0; i < 4 && !(got_share_resp && got_next_job); ++i) {
        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto msg{r.getRoot<stratum::capnp::StratumMessage>()};
        if (msg.which() == stratum::capnp::StratumMessage::SHARE_RESPONSE) {
            auto sr{msg.getShareResponse()};
            BOOST_CHECK_EQUAL(sr.getShareId(), 42);
            BOOST_CHECK_EQUAL(sr.getJobId(), job.getJobId());
            BOOST_CHECK(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
            BOOST_CHECK(sr.getBlockFound());
            BOOST_CHECK_EQUAL(std::string(sr.getReason().cStr()), "");
            got_share_resp = true;
        } else if (msg.which() == stratum::capnp::StratumMessage::MINING_JOB) {
            auto nj{msg.getMiningJob()};
            if (nj.getHeight() == job.getHeight() + 1) {
                next_job_budget = nj.getCoinbaseWeightBudget();
                got_next_job = true;
            }
        }
    }
    BOOST_CHECK(got_share_resp);
    BOOST_CHECK(got_next_job);
    // Dynamic coinbaseWeightNeed (50,000 WU) expanded the next job's budget
    BOOST_CHECK_GT(next_job_budget, initial_budget + 30'000U);

    const int height_after{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())};
    const uint256 tip_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash())};
    BOOST_CHECK_EQUAL(height_after, height_before + 1);
    BOOST_CHECK(tip_hash == solved_hash);

    // 5. Out-of-spec coinbaseWeightNeed == 0 closes connection per Section 4.3 / Appendix B.1
    {
        capnp::MallocMessageBuilder b;
        auto sh{b.initRoot<stratum::capnp::StratumMessage>().initSubmitShare()};
        sh.setShareId(99);
        sh.setJobId(job.getJobId());
        sh.setCoinbaseWeightNeed(0);
        SendMsg(fd, b);

        std::vector<capnp::word> words;
        BOOST_CHECK(RecvFrameStatus(fd, words, /*timeout_ms=*/2000) == RecvStatus::CLOSED);
    }

    ::close(fd);
    server.Stop();
}

BOOST_AUTO_TEST_CASE(stratum_options_and_server_payouts)
{
    const fs::path sock_path{fs::PathFromString(strprintf("/tmp/sl-payout-%d.sock", ::getpid()))};
    const std::string regtest_addr{EncodeDestination(WitnessV0KeyHash{uint160{}})};

    // Startup validation rejects invalid options
    auto expect_start_fail = [&](node::StratumOptions bad_opts) {
        bad_opts.bind_addresses = {"unix:" + fs::PathToString(sock_path)};
        bad_opts.wait_for_ibd = false;
        node::StratumServer srv(m_node, std::move(bad_opts));
        std::string err;
        BOOST_CHECK(!srv.Start(err));
        BOOST_CHECK(!err.empty());
    };

    {
        node::StratumOptions o;
        o.template_graffiti = std::string(92, 'g');
        expect_start_fail(std::move(o));
    }
    // Aggregate configured payout weight exceeding max_reserved_weight ceiling must fail startup
    {
        node::StratumOptions o;
        o.payout_specs.assign(100, regtest_addr + ":1%");
        expect_start_fail(std::move(o));
    }
    // BindUnixSocket must refuse to overwrite a regular file
    {
        const fs::path regular_file{fs::PathFromString(strprintf("/tmp/sl-regular-%d.txt", ::getpid()))};
        {
            std::ofstream ofs{regular_file.std_path()};
            ofs << "do-not-delete";
        }
        node::StratumOptions o;
        o.bind_addresses = {"unix:" + fs::PathToString(regular_file)};
        o.wait_for_ibd = false;
        node::StratumServer srv(m_node, std::move(o));
        std::string err;
        BOOST_CHECK(!srv.Start(err));
        BOOST_CHECK(fs::exists(regular_file));
        fs::remove(regular_file);
    }
    // BindUnixSocket must refuse to steal an active listening Unix socket
    {
        node::StratumOptions o1;
        o1.bind_addresses = {"unix:" + fs::PathToString(sock_path)};
        o1.wait_for_ibd = false;
        node::StratumServer srv1(m_node, std::move(o1));
        std::string err1;
        BOOST_REQUIRE_MESSAGE(srv1.Start(err1), err1);

        node::StratumOptions o2;
        o2.bind_addresses = {"unix:" + fs::PathToString(sock_path)};
        o2.wait_for_ibd = false;
        node::StratumServer srv2(m_node, std::move(o2));
        std::string err2;
        BOOST_CHECK(!srv2.Start(err2));
        BOOST_CHECK(fs::exists(sock_path));
        srv1.Stop();
    }
    {
        node::StratumOptions o;
        o.version_mask = 0x20000000; // BIP 9 top bit forbidden
        expect_start_fail(std::move(o));
    }
    {
        node::StratumOptions o;
        o.template_interval_secs = 2; // < 5s
        expect_start_fail(std::move(o));
    }
    {
        node::StratumOptions o;
        o.payout_specs = {regtest_addr + ":60%", regtest_addr + ":50%"}; // > 100%
        expect_start_fail(std::move(o));
    }
    {
        node::StratumOptions o;
        o.payout_specs = {"not-a-valid-address:100%"};
        expect_start_fail(std::move(o));
    }
#ifndef ENABLE_STRATUM_LOCAL_TCP
    {
        node::StratumOptions o;
        o.bind_addresses = {"127.0.0.1:3332"};
        o.wait_for_ibd = false;
        node::StratumServer srv(m_node, std::move(o));
        std::string tcp_err;
        BOOST_CHECK(!srv.Start(tcp_err));
        BOOST_CHECK(tcp_err.find("WITH_STRATUM_LOCAL_TCP") != std::string::npos);
    }
#endif

    // Valid server-managed payout (100% split -> unallocatedSats == 0) + BIP 320 mask
    node::StratumOptions opts;
    opts.bind_addresses = {"unix:" + fs::PathToString(sock_path)};
    opts.payout_specs = {regtest_addr + ":98%", regtest_addr + ":200bps"};
    opts.version_mask = 0x1fffe000; // BIP 320
    opts.max_reserved_weight = 8000; // static ceiling
    opts.wait_for_ibd = false;

    node::StratumServer server(m_node, std::move(opts));
    std::string err;
    BOOST_REQUIRE_MESSAGE(server.Start(err), err);

    const int fd{ConnectUnix(sock_path)};
    {
        capnp::MallocMessageBuilder b;
        auto req{b.initRoot<stratum::capnp::StratumMessage>().initRegisterRequest()};
        req.setUserIdentity("solo01");
        req.setUserAgent("ESP-Miner/2.15.0");
        req.setNominalHashRate(0);
        SendMsg(fd, b);
    }

    // RegisterResponse
    std::vector<uint8_t> en;
    {
        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto resp{r.getRoot<stratum::capnp::StratumMessage>().getRegisterResponse()};
        BOOST_REQUIRE(resp.getStatus() == stratum::capnp::RegisterStatus::ACCEPTED);
        auto raw_en{resp.getSessionExtranonce()};
        en.assign(raw_en.begin(), raw_en.end());
    }

    // MiningJob (nominalHashRate == 0 -> no initial SetTarget)
    std::vector<capnp::word> job_words;
    BOOST_REQUIRE(RecvFrame(fd, job_words));
    capnp::FlatArrayMessageReader job_reader(kj::arrayPtr(job_words.data(), job_words.size()));
    auto job{job_reader.getRoot<stratum::capnp::StratumMessage>().getMiningJob()};
    BOOST_CHECK_EQUAL(job.getUnallocatedSats(), 0U);
    BOOST_CHECK_EQUAL(job.getVersionRollingMask(), 0x1fffe000U);
    // 2 server payout outputs + 1 SegWit witness commitment = 3 templateVouts
    BOOST_CHECK_EQUAL(job.getTemplateVoutCount(), 3U);

    // Solving with 0 minerVouts succeeds and submits a valid block
    en.push_back(0x01);
    const auto legacy_cb{BuildLegacyCoinbase(job, en, {}, 0, {})};
    const uint256 merkle_root{DeriveMerkleRoot(legacy_cb, job.getMerklePath())};
    const uint256 prev_hash{std::span<const uint8_t>{job.getPrevHash().begin(), 32}};
    uint256 solved_hash;
    const uint32_t nonce{GrindNonce(job.getVersion(), prev_hash, merkle_root, job.getNtime(), job.getNbits(), solved_hash)};

    {
        capnp::MallocMessageBuilder b;
        auto sh{b.initRoot<stratum::capnp::StratumMessage>().initSubmitShare()};
        sh.setShareId(1);
        sh.setJobId(job.getJobId());
        sh.setNonce(nonce);
        sh.setNtime(job.getNtime());
        sh.setVersion(job.getVersion());
        sh.setMinerExtranonce(kj::arrayPtr(en.data(), en.size()));
        sh.setMinerVoutCount(0);
        sh.setCoinbaseWeightNeed(50'000); // should be clamped by max_reserved_weight=8000
        sh.setTargetId(0);
        SendMsg(fd, b);
    }

    bool got_accepted{false};
    bool got_next_job{false};
    for (int i = 0; i < 4 && !(got_accepted && got_next_job); ++i) {
        std::vector<capnp::word> words;
        BOOST_REQUIRE(RecvFrame(fd, words));
        capnp::FlatArrayMessageReader r(kj::arrayPtr(words.data(), words.size()));
        auto msg{r.getRoot<stratum::capnp::StratumMessage>()};
        if (msg.which() == stratum::capnp::StratumMessage::SHARE_RESPONSE) {
            auto sr{msg.getShareResponse()};
            BOOST_CHECK(sr.getStatus() == stratum::capnp::ShareStatus::ACCEPTED);
            BOOST_CHECK(sr.getBlockFound());
            got_accepted = true;
        } else if (msg.which() == stratum::capnp::StratumMessage::MINING_JOB) {
            auto nj{msg.getMiningJob()};
            if (nj.getHeight() == job.getHeight() + 1) {
                // Clamped to max_reserved_weight = 8000 WU (budget < 8000)
                BOOST_CHECK_LT(nj.getCoinbaseWeightBudget(), 8000U);
                got_next_job = true;
            }
        }
    }
    BOOST_CHECK(got_accepted);
    BOOST_CHECK(got_next_job);

    ::close(fd);
    server.Stop();
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_STRATUM_LOCAL
