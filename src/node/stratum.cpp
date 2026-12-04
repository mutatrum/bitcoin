// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/stratum.h>

#include <arith_uint256.h>
#include <chainparams.h>
#include <clientversion.h>
#include <common/args.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <hash.h>
#include <interfaces/stratum.h>
#include <logging.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <util/check.h>
#include <util/signalinterrupt.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace node {

namespace {

constexpr uint32_t DEFAULT_VERSION_ROLLING_MASK{0x1fffffe0}; // BIP 323
constexpr size_t MAX_USER_IDENTITY_BYTES{64};
constexpr size_t MAX_USER_AGENT_BYTES{128};
constexpr size_t MAX_MINER_EXTRANONCE_LEN{16};
constexpr size_t DEFAULT_MAX_GRAFFITI_BUDGET{32};
constexpr size_t MIN_SCRIPTSIG_LEN{2};
constexpr size_t MAX_SCRIPTSIG_LEN{100};
constexpr uint32_t MAX_COINBASE_WEIGHT_NEED{MAX_BLOCK_WEIGHT};
constexpr uint32_t HEADER_AND_MAX_TXCOUNT_WEIGHT{332}; // 320 WU header + 12 WU max txCount CompactSize
constexpr int64_t MAX_FUTURE_SHARE_TIME_SECS{7200};
constexpr auto JOB_RETENTION{std::chrono::seconds{120}};
constexpr uint64_t TARGET_SHARE_INTERVAL_SECS{15};
constexpr int64_t VARDIFF_MIN_INTERVAL_MS{10'000};
constexpr int64_t VARDIFF_MAX_INTERVAL_MS{20'000};
constexpr int64_t VARDIFF_FLOOR_INTERVAL_MS{1'000};
constexpr size_t VARDIFF_MIN_SHARES{4};
constexpr size_t VARDIFF_WINDOW_SHARES{8};
constexpr auto VARDIFF_RETARGET_COOLDOWN{std::chrono::seconds{15}};
constexpr auto TARGET_EVICTION_AGE{std::chrono::seconds{60}};

// Open Mode sigop wrapper: OP_3 OP_PUSHDATA1 255 ("SL\xff") per Stratum Local Section 4.1.
constexpr std::array<uint8_t, 3> OPEN_MODE_SIGOP_WRAPPER{0x53, 0x4c, 0xff};

arith_uint256 Diff1Target()
{
    arith_uint256 t;
    t.SetCompact(0x1d00ffff);
    return t;
}

uint256 ComputeInitialTarget(uint64_t nominal_hash_rate, const arith_uint256& network_target)
{
    const arith_uint256 diff1{Diff1Target()};
    arith_uint256 computed{diff1};

    if (nominal_hash_rate > 0) {
        // expected_hashes = nominal_hash_rate * TARGET_SHARE_INTERVAL_SECS (clamped to avoid overflow)
        const uint64_t max_safe_hr{std::numeric_limits<uint64_t>::max() / TARGET_SHARE_INTERVAL_SECS};
        const uint64_t expected_hashes{nominal_hash_rate > max_safe_hr
                                           ? std::numeric_limits<uint64_t>::max()
                                           : nominal_hash_rate * TARGET_SHARE_INTERVAL_SECS};
        // diff1 corresponds to 2^32 hashes. Use (diff1 << 16) / (expected_hashes >> 16) to stay within 256 bits.
        if (expected_hashes > (uint64_t{1} << 32)) {
            const uint64_t divisor{expected_hashes >> 16};
            if (divisor > 0) {
                computed = (diff1 << 16) / arith_uint256{divisor};
            }
        }
    }

    // Never assign a target harder (smaller) than the network target.
    if (computed < network_target) {
        computed = network_target;
    }
    return ArithToUint256(computed);
}

struct CachedJob {
    interfaces::StratumMiningJob job;
    std::shared_ptr<CBlockTemplate> block_template;
    BlockCreateOptions create_options;
    size_t base_coinbase_weight{0};
    size_t reserved_weight{0};
    size_t reserved_sigops{0};
    SteadyClock::time_point created_at;
};

struct QuarantinedPrefix {
    std::vector<uint8_t> prefix;
    SteadyClock::time_point available_at;
};

struct RetainedTarget {
    interfaces::StratumSetTarget set_target;
    SteadyClock::time_point issued_at;
};

} // namespace

std::optional<uint256> ComputeNextVardiffTarget(const uint256& current_target,
                                                const uint256& network_target,
                                                int64_t avg_interval_ms)
{
    if (avg_interval_ms >= VARDIFF_MIN_INTERVAL_MS && avg_interval_ms <= VARDIFF_MAX_INTERVAL_MS) {
        return std::nullopt;
    }

    const double target_ms{static_cast<double>(TARGET_SHARE_INTERVAL_SECS) * 1000.0};
    const double raw_ratio{avg_interval_ms > 0 ? (static_cast<double>(avg_interval_ms) / target_ms) : 0.25};
    const double clamped_ratio{std::clamp(raw_ratio, 0.25, 4.0)};
    const uint64_t scale_num{static_cast<uint64_t>(clamped_ratio * 1024.0)};
    constexpr uint64_t SCALE_DEN{1024};

    const arith_uint256 cur{UintToArith256(current_target)};
    const arith_uint256 net{UintToArith256(network_target)};
    const arith_uint256 max_target{std::max(Diff1Target(), net)};

    // Divide before multiply to prevent 256-bit overflow on large regtest targets.
    arith_uint256 next{(cur / SCALE_DEN) * scale_num};
    if (next == 0) next = arith_uint256{1};
    if (next < net) next = net;
    if (next > max_target) next = max_target;

    if (next == cur) {
        return std::nullopt;
    }
    return ArithToUint256(next);
}

std::optional<std::vector<uint8_t>> EncodeHighBitSlot(uint32_t slot)
{
    unsigned len{1};
    uint32_t cap{1u << 7};
    while (slot >= cap) {
        if (len == 4) return std::nullopt;
        slot -= cap;
        ++len;
        cap <<= 7;
    }
    uint8_t buf[4];
    WriteBE32(buf, slot);
    buf[4 - len] |= static_cast<uint8_t>(0xFF00u >> (len - 1));
    return std::vector<uint8_t>{buf + (4 - len), buf + 4};
}

struct StratumState {
    Mutex m_mutex;

    // Extranonce prefix allocation (High-Bit slots + quarantine)
    uint32_t m_next_slot GUARDED_BY(m_mutex){0};
    std::deque<QuarantinedPrefix> m_quarantined_prefixes GUARDED_BY(m_mutex);

    // Monotonic job ID and job cache
    uint32_t m_next_job_id GUARDED_BY(m_mutex){1};
    uint32_t m_active_job_id GUARDED_BY(m_mutex){0};
    std::map<uint32_t, std::shared_ptr<CachedJob>> m_jobs GUARDED_BY(m_mutex);

    // Duplicate share tracking for the active chain tip
    uint256 m_seen_tip GUARDED_BY(m_mutex);
    std::set<uint256> m_seen_shares GUARDED_BY(m_mutex);

    // Consensus pre-validation cache keyed by (job_id, coinbase_wtxid)
    std::map<std::pair<uint32_t, uint256>, bool> m_preval_cache GUARDED_BY(m_mutex);

    // Dynamic coinbaseWeightNeed tracking per live session (Section 4.3)
    std::map<const void*, uint32_t> m_session_weight_needs GUARDED_BY(m_mutex);

    StratumState()
    {
        const auto now_secs{TicksSinceEpoch<std::chrono::seconds>(SystemClock::now())};
        if (now_secs > 0) {
            m_next_job_id = static_cast<uint32_t>(now_secs);
        }
    }

    std::optional<std::vector<uint8_t>> AllocatePrefix() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        if (!m_quarantined_prefixes.empty() && m_quarantined_prefixes.front().available_at <= SteadyClock::now()) {
            auto prefix{std::move(m_quarantined_prefixes.front().prefix)};
            m_quarantined_prefixes.pop_front();
            return prefix;
        }
        auto prefix{EncodeHighBitSlot(m_next_slot)};
        if (!prefix) return std::nullopt;
        ++m_next_slot;
        return prefix;
    }

    void ReleasePrefix(std::vector<uint8_t> prefix) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_quarantined_prefixes.push_back(QuarantinedPrefix{std::move(prefix), SteadyClock::now() + JOB_RETENTION});
    }

    void UpdateSessionWeightNeed(const void* session_key, uint32_t weight_need) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_session_weight_needs[session_key] = std::min<uint32_t>(weight_need, MAX_COINBASE_WEIGHT_NEED);
    }

    void RemoveSessionWeightNeed(const void* session_key) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_session_weight_needs.erase(session_key);
    }

    size_t ComputeEffectiveReservedWeight(size_t default_reserve, size_t max_block_weight) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        uint32_t max_need{0};
        for (const auto& [_, need] : m_session_weight_needs) {
            max_need = std::max(max_need, need);
        }
        const size_t floor_reserve{std::max<size_t>(default_reserve, MINIMUM_BLOCK_RESERVED_WEIGHT)};
        if (max_need == 0) {
            return std::min(floor_reserve, max_block_weight);
        }
        const size_t desired{static_cast<size_t>(max_need) + HEADER_AND_MAX_TXCOUNT_WEIGHT};
        return std::clamp(desired, floor_reserve, max_block_weight);
    }

    std::shared_ptr<CachedJob> GetActiveJob() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        auto it = m_jobs.find(m_active_job_id);
        if (it == m_jobs.end()) return nullptr;
        return it->second;
    }

    std::shared_ptr<CachedJob> GetJobById(uint32_t job_id) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        auto it = m_jobs.find(job_id);
        if (it == m_jobs.end()) return nullptr;
        return it->second;
    }

    std::shared_ptr<CachedJob> RegisterJob(std::unique_ptr<CBlockTemplate> block_template,
                                           const BlockCreateOptions& create_options,
                                           uint32_t height) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        auto cached{std::make_shared<CachedJob>()};
        cached->create_options = create_options;
        cached->created_at = SteadyClock::now();

        const CBlock& block{block_template->block};
        const CoinbaseTx& cb{block_template->m_coinbase_tx};

        interfaces::StratumMiningJob& job{cached->job};
        job.version_rolling_mask = DEFAULT_VERSION_ROLLING_MASK;
        job.coinbase_version = cb.version;
        job.coinbase_sequence = cb.sequence;
        job.coinbase_lock_time = cb.lock_time;

        // Open Mode scriptSigHead = BIP 34 height push || sigop wrapper ("SL\xff")
        job.script_sig_head.assign(cb.script_sig_prefix.begin(), cb.script_sig_prefix.end());
        job.script_sig_head.insert(job.script_sig_head.end(), OPEN_MODE_SIGOP_WRAPPER.begin(), OPEN_MODE_SIGOP_WRAPPER.end());

        // Serialize required template outputs verbatim
        DataStream vout_stream;
        uint64_t template_vout_value_sum{0};
        for (const CTxOut& txout : cb.required_outputs) {
            vout_stream << txout;
            if (txout.nValue > 0) {
                template_vout_value_sum += static_cast<uint64_t>(txout.nValue);
            }
        }
        job.template_vout_count = static_cast<uint16_t>(cb.required_outputs.size());
        job.template_vouts.resize(vout_stream.size());
        if (!vout_stream.empty()) {
            std::memcpy(job.template_vouts.data(), vout_stream.data(), vout_stream.size());
        }

        // Merkle path: contiguous concatenation of 32-byte sibling hashes in internal byte order
        const std::vector<uint256> merkle_branch{TransactionMerklePath(block, 0)};
        job.merkle_path.reserve(merkle_branch.size() * 32);
        for (const uint256& h : merkle_branch) {
            job.merkle_path.insert(job.merkle_path.end(), h.begin(), h.end());
        }

        // Block header consensus fields
        job.version = static_cast<uint32_t>(block.nVersion);
        job.prev_hash = block.hashPrevBlock;
        job.ntime = block.nTime;
        job.nbits = block.nBits;

        // Telemetry & budgets
        job.height = height;
        job.total_sats = cb.block_reward_remaining > 0 ? static_cast<uint64_t>(cb.block_reward_remaining) : 0;
        job.unallocated_sats = job.total_sats >= template_vout_value_sum ? (job.total_sats - template_vout_value_sum) : 0;
        job.tx_count = static_cast<uint16_t>(block.vtx.size());

        // Compute exact base coinbase weight (including BIP 141 witness reserved value if present)
        CMutableTransaction base_cb;
        base_cb.version = cb.version;
        base_cb.vin.resize(1);
        base_cb.vin[0].prevout.SetNull();
        base_cb.vin[0].nSequence = cb.sequence;
        base_cb.vin[0].scriptSig.assign(job.script_sig_head.begin(), job.script_sig_head.end());
        if (cb.witness) {
            base_cb.vin[0].scriptWitness.stack.emplace_back(cb.witness->begin(), cb.witness->end());
        }
        base_cb.vout = cb.required_outputs;
        base_cb.nLockTime = cb.lock_time;

        cached->base_coinbase_weight = static_cast<size_t>(GetTransactionWeight(CTransaction(base_cb)));
        cached->reserved_weight = create_options.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT);
        cached->reserved_sigops = create_options.coinbase_output_max_additional_sigops;

        const size_t header_and_txcount_wu{320 + GetSizeOfCompactSize(job.tx_count) * WITNESS_SCALE_FACTOR};
        const size_t base_overhead{header_and_txcount_wu + cached->base_coinbase_weight};
        job.coinbase_weight_budget = cached->reserved_weight > base_overhead
                                         ? static_cast<uint32_t>(cached->reserved_weight - base_overhead)
                                         : 0;

        const size_t static_scriptsig_plus_max_en{
            job.script_sig_head.size() + MAX_MINER_EXTRANONCE_LEN +
            job.template_graffiti.size() + job.script_sig_tail.size()};
        const size_t graffiti_headroom{static_scriptsig_plus_max_en < MAX_SCRIPTSIG_LEN
                                           ? (MAX_SCRIPTSIG_LEN - static_scriptsig_plus_max_en)
                                           : 0};
        job.graffiti_budget = static_cast<uint8_t>(std::min(DEFAULT_MAX_GRAFFITI_BUDGET, graffiti_headroom));
        job.script_sig_len = 0; // Open Mode

        cached->block_template = std::shared_ptr<CBlockTemplate>(std::move(block_template));

        LOCK(m_mutex);
        // Ensure monotonic jobId even across clock ticks
        uint32_t assigned_id{m_next_job_id++};
        if (assigned_id == 0) assigned_id = m_next_job_id++;
        job.job_id = assigned_id;

        if (m_seen_tip != job.prev_hash) {
            m_seen_tip = job.prev_hash;
            m_seen_shares.clear();
        }

        m_jobs.emplace(assigned_id, cached);
        m_active_job_id = assigned_id;

        // Evict expired jobs older than JOB_RETENTION (always keeping the active job)
        const auto cutoff{cached->created_at - JOB_RETENTION};
        for (auto it = m_jobs.begin(); it != m_jobs.end();) {
            if (it->first != m_active_job_id && it->second->created_at < cutoff) {
                const uint32_t evicted_id{it->first};
                it = m_jobs.erase(it);
                for (auto pit = m_preval_cache.lower_bound({evicted_id, uint256::ZERO});
                     pit != m_preval_cache.end() && pit->first.first == evicted_id;) {
                    pit = m_preval_cache.erase(pit);
                }
            } else {
                ++it;
            }
        }
        return cached;
    }
};

namespace {

StratumState& GetOrCreateStratumState(NodeContext& node)
{
    static Mutex g_init_mutex;
    LOCK(g_init_mutex);
    if (!node.stratum_state) {
        node.stratum_state = std::make_shared<StratumState>();
    }
    return *node.stratum_state;
}

class StratumSessionImpl : public interfaces::StratumSession
{
public:
    StratumSessionImpl(NodeContext& node,
                       StratumState& state,
                       std::vector<uint8_t> session_extranonce,
                       uint64_t nominal_hash_rate)
        : m_node(node),
          m_state(state),
          m_session_extranonce(std::move(session_extranonce)),
          m_nominal_hash_rate(nominal_hash_rate)
    {
        // Determine initial target from current tip nBits (or genesis/powLimit if no tip yet)
        arith_uint256 net_target{UintToArith256(chainman().GetParams().GetConsensus().powLimit)};
        {
            LOCK(::cs_main);
            if (const CBlockIndex* tip = chainman().ActiveChain().Tip()) {
                net_target.SetCompact(tip->nBits);
            }
        }
        const uint8_t initial_target_id{m_nominal_hash_rate > 0 ? uint8_t{1} : uint8_t{0}};
        const uint256 initial_target{ComputeInitialTarget(m_nominal_hash_rate, net_target)};
        const auto now{SteadyClock::now()};
        m_targets.push_back(RetainedTarget{interfaces::StratumSetTarget{initial_target, initial_target_id}, now});
        m_last_retarget = now;
    }

    ~StratumSessionImpl() override
    {
        m_state.RemoveSessionWeightNeed(this);
        m_state.ReleasePrefix(m_session_extranonce);
    }

    interfaces::StratumSetTarget getTarget() override
    {
        LOCK(m_session_mutex);
        return m_targets.back().set_target;
    }

    std::optional<interfaces::StratumMiningJob> getJob(bool cooldown) override
    {
        // If an active job already matches the current tip, return it immediately
        if (auto current = m_state.GetActiveJob()) {
            if (auto tip = GetTip(chainman()); tip && tip->hash == current->job.prev_hash) {
                return current->job;
            }
        }
        auto built{BuildNewJob(cooldown)};
        if (!built) return std::nullopt;
        return built->job;
    }

    std::optional<interfaces::StratumMiningJob> waitNextJob(uint32_t last_job_id,
                                                            interfaces::StratumJobWaitOptions options) override
    {
        // Fast path: if the shared state already has a newer job on the active tip, return it
        if (auto current = m_state.GetActiveJob()) {
            if (current->job.job_id != last_job_id) {
                if (auto tip = GetTip(chainman()); tip && tip->hash == current->job.prev_hash) {
                    return current->job;
                }
            }
        }

        // Ensure we have a baseline template to wait on
        auto baseline{m_state.GetActiveJob()};
        if (!baseline) {
            baseline = BuildNewJob(/*cooldown=*/false);
            if (!baseline) return std::nullopt;
            if (baseline->job.job_id != last_job_id) {
                return baseline->job;
            }
        }

        BlockWaitOptions wait_opts;
        wait_opts.timeout = options.timeout;
        wait_opts.fee_threshold = options.fee_threshold;

        // Refresh create options so scheduled builds adopt dynamic coinbaseWeightNeed lowers/raises
        BlockCreateOptions next_options{baseline->create_options};
        const size_t default_reserve{m_node.mining_args.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT)};
        const size_t max_weight{next_options.block_max_weight.value_or(DEFAULT_BLOCK_MAX_WEIGHT)};
        next_options.block_reserved_weight = m_state.ComputeEffectiveReservedWeight(default_reserve, max_weight);

        // WaitAndCreateNewBlock takes a const std::unique_ptr<CBlockTemplate>&
        auto template_copy{std::make_unique<CBlockTemplate>(*baseline->block_template)};
        auto next_template{WaitAndCreateNewBlock(chainman(),
                                                 notifications(),
                                                 m_node.mempool.get(),
                                                 template_copy,
                                                 wait_opts,
                                                 next_options,
                                                 m_interrupt_wait)};
        if (!next_template) return std::nullopt;

        const auto tip{GetTip(chainman())};
        const uint32_t next_height{tip ? static_cast<uint32_t>(tip->height + 1) : baseline->job.height};
        auto registered{m_state.RegisterJob(std::move(next_template), next_options, next_height)};
        return registered->job;
    }

    interfaces::StratumShareResponse submitShare(const interfaces::StratumSubmitShare& share) override
    {
        auto make_resp = [&](interfaces::StratumShareStatus status, std::string reason, bool block_found = false) {
            return interfaces::StratumShareResponse{
                .share_id = share.share_id,
                .job_id = share.job_id,
                .status = status,
                .block_found = block_found,
                .reason = std::move(reason),
            };
        };

        // 1. Validate coinbaseWeightNeed wire bounds (1 .. 4,000,000 WU)
        if (share.coinbase_weight_need == 0 || share.coinbase_weight_need > MAX_COINBASE_WEIGHT_NEED) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "x-invalid-coinbase-weight-need");
        }

        // 2. Look up job in retention cache
        const auto cached{m_state.GetJobById(share.job_id)};
        if (!cached) {
            return make_resp(interfaces::StratumShareStatus::STALE, "stale-job");
        }
        const interfaces::StratumMiningJob& job{cached->job};

        // 3. Check chain tip freshness
        if (const auto tip = GetTip(chainman()); !tip || tip->hash != job.prev_hash) {
            return make_resp(interfaces::StratumShareStatus::STALE, "stale-prevhash");
        }

        // 4. Timestamp policy (Section 2.2)
        if (share.ntime < job.ntime) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "time-too-old");
        }
        const int64_t now_secs{TicksSinceEpoch<std::chrono::seconds>(NodeClock::now())};
        if (static_cast<int64_t>(share.ntime) > now_secs + MAX_FUTURE_SHARE_TIME_SECS) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "time-too-new");
        }

        // 5. Version rolling mask (Section 2.4)
        if (((share.version ^ job.version) & ~job.version_rolling_mask) != 0) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "invalid-version-mask");
        }

        // 6. Extranonce bounds & session prefix check (Section 4.1 / 4.2)
        if (share.miner_extranonce.empty() ||
            share.miner_extranonce.size() > MAX_MINER_EXTRANONCE_LEN ||
            share.miner_extranonce.size() < m_session_extranonce.size() ||
            !std::equal(m_session_extranonce.begin(), m_session_extranonce.end(), share.miner_extranonce.begin())) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "invalid-extranonce-prefix");
        }

        // 7. Graffiti budget (Section 4.1)
        if (share.miner_graffiti.size() > job.graffiti_budget) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "graffiti-budget-exceeded");
        }

        // 8. Total scriptSig length bounds (Section 4.1)
        const size_t total_scriptsig_len{
            job.script_sig_head.size() +
            share.miner_extranonce.size() +
            job.template_graffiti.size() +
            share.miner_graffiti.size() +
            job.script_sig_tail.size()};
        if (job.script_sig_len == 0) {
            if (total_scriptsig_len < MIN_SCRIPTSIG_LEN || total_scriptsig_len > MAX_SCRIPTSIG_LEN) {
                return make_resp(interfaces::StratumShareStatus::REJECTED, "invalid-scriptsig-length");
            }
        } else if (total_scriptsig_len != job.script_sig_len) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "invalid-scriptsig-length");
        }

        // 9. Parse & validate minerVouts (Section 4.3 / Appendix B)
        if (share.miner_vout_count == 0 && !share.miner_vouts.empty()) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "unexpected-miner-vouts");
        }

        std::vector<CTxOut> miner_txouts;
        miner_txouts.reserve(share.miner_vout_count);
        uint64_t miner_value_sum{0};
        if (share.miner_vout_count > 0) {
            SpanReader reader{std::as_bytes(std::span{share.miner_vouts})};
            for (uint16_t i = 0; i < share.miner_vout_count; ++i) {
                CTxOut txout;
                try {
                    reader >> txout;
                } catch (const std::exception&) {
                    return make_resp(interfaces::StratumShareStatus::REJECTED, "malformed-payout-output");
                }
                if (txout.scriptPubKey.empty()) {
                    return make_resp(interfaces::StratumShareStatus::REJECTED, "script0-prohibited");
                }
                if (txout.nValue < 0 || !MoneyRange(txout.nValue)) {
                    return make_resp(interfaces::StratumShareStatus::REJECTED, "malformed-payout-output");
                }
                if (txout.scriptPubKey[0] == OP_RETURN) {
                    if (!txout.scriptPubKey.IsPushOnly(txout.scriptPubKey.begin() + 1)) {
                        return make_resp(interfaces::StratumShareStatus::REJECTED, "malformed-payout-script");
                    }
                }
                const uint64_t val{static_cast<uint64_t>(txout.nValue)};
                if (val > job.unallocated_sats || miner_value_sum > job.unallocated_sats - val) {
                    return make_resp(interfaces::StratumShareStatus::REJECTED, "reward-overclaim");
                }
                miner_value_sum += val;
                miner_txouts.push_back(std::move(txout));
            }
            if (!reader.empty()) {
                return make_resp(interfaces::StratumShareStatus::REJECTED, "payout-output-size-mismatch");
            }
        }

        // 10. Assemble candidate coinbase transaction (Section 3.1 & 3.2)
        const CoinbaseTx& tpl_cb{cached->block_template->m_coinbase_tx};
        CMutableTransaction coinbase_tx;
        coinbase_tx.version = job.coinbase_version;
        coinbase_tx.vin.resize(1);
        coinbase_tx.vin[0].prevout.SetNull();
        coinbase_tx.vin[0].nSequence = job.coinbase_sequence;

        std::vector<uint8_t> script_sig;
        script_sig.reserve(total_scriptsig_len);
        script_sig.insert(script_sig.end(), job.script_sig_head.begin(), job.script_sig_head.end());
        script_sig.insert(script_sig.end(), share.miner_extranonce.begin(), share.miner_extranonce.end());
        script_sig.insert(script_sig.end(), job.template_graffiti.begin(), job.template_graffiti.end());
        script_sig.insert(script_sig.end(), share.miner_graffiti.begin(), share.miner_graffiti.end());
        script_sig.insert(script_sig.end(), job.script_sig_tail.begin(), job.script_sig_tail.end());
        coinbase_tx.vin[0].scriptSig.assign(script_sig.begin(), script_sig.end());

        if (tpl_cb.witness) {
            coinbase_tx.vin[0].scriptWitness.stack.emplace_back(tpl_cb.witness->begin(), tpl_cb.witness->end());
        }

        coinbase_tx.vout.reserve(miner_txouts.size() + tpl_cb.required_outputs.size());
        for (CTxOut& txout : miner_txouts) {
            coinbase_tx.vout.push_back(std::move(txout));
        }
        for (const CTxOut& txout : tpl_cb.required_outputs) {
            coinbase_tx.vout.push_back(txout);
        }
        coinbase_tx.nLockTime = job.coinbase_lock_time;

        CTransactionRef coinbase_ref{MakeTransactionRef(std::move(coinbase_tx))};

        // 11. Exact coinbase weight & ceiling verification (Section 4.3)
        const size_t cb_weight{static_cast<size_t>(GetTransactionWeight(*coinbase_ref))};
        const size_t cb_ceiling{cached->reserved_weight > HEADER_AND_MAX_TXCOUNT_WEIGHT
                                    ? (cached->reserved_weight - HEADER_AND_MAX_TXCOUNT_WEIGHT)
                                    : 0};
        if (cb_weight > cb_ceiling || cb_weight > cached->base_coinbase_weight + job.coinbase_weight_budget) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "coinbase-weight-exceeded");
        }

        // 12. Legacy sigops check (Security Considerations 3)
        const int64_t sigops_cost{static_cast<int64_t>(GetLegacySigOpCount(*coinbase_ref)) * WITNESS_SCALE_FACTOR};
        if (sigops_cost > static_cast<int64_t>(cached->reserved_sigops)) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "coinbase-sigops-exceeded");
        }

        // 13. Derive Merkle root & 80-byte block header hash (Section 3.4 & 3.5)
        uint256 merkle_root{coinbase_ref->GetHash().ToUint256()};
        const size_t branch_count{job.merkle_path.size() / 32};
        for (size_t i = 0; i < branch_count; ++i) {
            uint256 sibling{std::span<const uint8_t>{job.merkle_path.data() + i * 32, 32}};
            merkle_root = Hash(merkle_root, sibling);
        }

        CBlockHeader header;
        header.nVersion = static_cast<int32_t>(share.version);
        header.hashPrevBlock = job.prev_hash;
        header.hashMerkleRoot = merkle_root;
        header.nTime = share.ntime;
        header.nBits = job.nbits;
        header.nNonce = share.nonce;

        const uint256 header_hash{header.GetHash()};
        const arith_uint256 header_arith{UintToArith256(header_hash)};
        arith_uint256 network_target;
        network_target.SetCompact(job.nbits);
        const bool meets_network{header_arith <= network_target};

        // 14. Target lookup, PoW check, and target purging (Section 5)
        {
            LOCK(m_session_mutex);
            const auto now{SteadyClock::now()};
            // Backstop eviction of superseded targets older than TARGET_EVICTION_AGE (60 s)
            while (m_targets.size() > 1 && (now - m_targets.front().issued_at) > TARGET_EVICTION_AGE) {
                m_targets.pop_front();
            }
            auto it = std::find_if(m_targets.begin(), m_targets.end(), [&](const RetainedTarget& t) {
                return t.set_target.target_id == share.target_id;
            });
            if (it == m_targets.end()) {
                if (!meets_network) {
                    return make_resp(interfaces::StratumShareStatus::STALE, "stale-target");
                }
            } else {
                const arith_uint256 effective_target{std::max(UintToArith256(it->set_target.target), network_target)};
                if (!meets_network && header_arith > effective_target) {
                    return make_resp(interfaces::StratumShareStatus::REJECTED, "low-difficulty");
                }
                // Purge targets older than the acknowledged targetId
                m_targets.erase(m_targets.begin(), it);
            }
        }

        // 15. Duplicate check on active tip
        {
            LOCK(m_state.m_mutex);
            if (m_state.m_seen_tip == job.prev_hash && m_state.m_seen_shares.contains(header_hash)) {
                return make_resp(interfaces::StratumShareStatus::REJECTED, "duplicate");
            }
        }

        // 16. Consensus pre-validation (cached per (job_id, coinbase wtxid))
        const uint256 cb_wtxid{coinbase_ref->GetWitnessHash().ToUint256()};
        std::optional<bool> cached_valid;
        {
            LOCK(m_state.m_mutex);
            if (auto it = m_state.m_preval_cache.find({share.job_id, cb_wtxid}); it != m_state.m_preval_cache.end()) {
                cached_valid = it->second;
            }
        }

        CBlock candidate_block;
        bool block_assembled{false};
        auto assemble_block = [&]() {
            if (block_assembled) return;
            candidate_block = cached->block_template->block;
            AddMerkleRootAndCoinbase(candidate_block, coinbase_ref, share.version, share.ntime, share.nonce);
            block_assembled = true;
        };

        if (!cached_valid.has_value()) {
            assemble_block();
            BlockValidationState val_state;
            {
                LOCK(chainman().GetMutex());
                val_state = TestBlockValidity(chainman().ActiveChainstate(),
                                              candidate_block,
                                              /*check_pow=*/false,
                                              /*check_merkle_root=*/true);
            }
            cached_valid = val_state.IsValid();
            {
                LOCK(m_state.m_mutex);
                m_state.m_preval_cache.emplace(std::make_pair(share.job_id, cb_wtxid), *cached_valid);
            }
            if (!*cached_valid) {
                LogDebug(BCLog::IPC, "stratum: consensus pre-validation failed for job %u: %s\n",
                         share.job_id, val_state.ToString());
            }
        }

        if (!*cached_valid) {
            return make_resp(interfaces::StratumShareStatus::REJECTED, "consensus-invalid");
        }

        // Record accepted share hash for duplicate detection
        {
            LOCK(m_state.m_mutex);
            if (m_state.m_seen_tip == job.prev_hash) {
                m_state.m_seen_shares.insert(header_hash);
            }
        }

        // 16b. Update dynamic vardiff cadence and dynamic coinbaseWeightNeed reservation
        MaybeRetarget(ArithToUint256(network_target));
        m_state.UpdateSessionWeightNeed(this, share.coinbase_weight_need);

        // 17. Relay winning block to the node if it meets network nBits (Section 3.2)
        if (meets_network) {
            assemble_block();
            const bool processed{chainman().ProcessNewBlock(
                std::make_shared<const CBlock>(std::move(candidate_block)),
                /*force_processing=*/true,
                /*min_pow_checked=*/true,
                /*new_block=*/nullptr)};
            LogInfo("stratum: block candidate %s submitted for job %u (processed=%s)\n",
                    header_hash.GetHex(), share.job_id, processed ? "true" : "false");
            return make_resp(interfaces::StratumShareStatus::ACCEPTED, "", /*block_found=*/true);
        }

        // Promptly rebuild template if this PoW-valid share raised required coinbase weight above active reserve
        if (auto active = m_state.GetActiveJob()) {
            const BlockCreateOptions check_opts{MergeMiningOptions({}, m_node.mining_args)};
            const size_t default_reserve{check_opts.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT)};
            const size_t max_weight{check_opts.block_max_weight.value_or(DEFAULT_BLOCK_MAX_WEIGHT)};
            const size_t effective_reserve{m_state.ComputeEffectiveReservedWeight(default_reserve, max_weight)};
            if (effective_reserve > active->reserved_weight) {
                BuildNewJob(/*cooldown=*/false);
            }
        }

        return make_resp(interfaces::StratumShareStatus::ACCEPTED, "", /*block_found=*/false);
    }

    void interruptWait() override
    {
        InterruptWait(notifications(), m_interrupt_wait);
    }

private:
    std::shared_ptr<CachedJob> BuildNewJob(bool cooldown)
    {
        MillisecondsDouble max_timeout{MillisecondsDouble::max()};
        std::optional<BlockRef> maybe_tip{WaitTipChanged(chainman(), notifications(), uint256::ZERO,
                                                         max_timeout, m_interrupt_wait)};
        if (!maybe_tip) return nullptr;

        if (cooldown) {
            while (chainman().IsInitialBlockDownload()) {
                MillisecondsDouble one_sec{1000};
                maybe_tip = WaitTipChanged(chainman(), notifications(), maybe_tip->hash, one_sec, m_interrupt_wait);
                if (!maybe_tip || chainman().m_interrupt ||
                    WITH_LOCK(notifications().m_tip_block_mutex, return m_interrupt_wait)) {
                    return nullptr;
                }
            }
            if (!CooldownIfHeadersAhead(chainman(), notifications(), *maybe_tip, m_interrupt_wait)) {
                return nullptr;
            }
        }

        BlockCreateOptions create_options{MergeMiningOptions({}, m_node.mining_args)};
        // Stratum appends the Open Mode sigop wrapper and minerExtranonce to scriptSig,
        // so the raw dummy coinbase from BlockAssembler may be 1 byte at height <= 16.
        create_options.test_block_validity = false;
        const size_t default_reserve{create_options.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT)};
        const size_t max_weight{create_options.block_max_weight.value_or(DEFAULT_BLOCK_MAX_WEIGHT)};
        create_options.block_reserved_weight = m_state.ComputeEffectiveReservedWeight(default_reserve, max_weight);
        auto block_template{BlockAssembler{chainman().ActiveChainstate(), m_node.mempool.get(), create_options}.CreateNewBlock()};
        if (!block_template) return nullptr;

        const uint32_t next_height{static_cast<uint32_t>(maybe_tip->height + 1)};
        return m_state.RegisterJob(std::move(block_template), create_options, next_height);
    }

    void MaybeRetarget(const uint256& network_target) EXCLUSIVE_LOCKS_REQUIRED(!m_session_mutex)
    {
        LOCK(m_session_mutex);
        const auto now{SteadyClock::now()};
        m_share_times.push_back(now);
        while (m_share_times.size() > VARDIFF_WINDOW_SHARES) {
            m_share_times.pop_front();
        }
        if (m_share_times.size() < VARDIFF_MIN_SHARES) return;

        const auto elapsed_ms{std::chrono::duration_cast<std::chrono::milliseconds>(
                                  m_share_times.back() - m_share_times.front())
                                  .count()};
        const int64_t avg_ms{elapsed_ms / static_cast<int64_t>(m_share_times.size() - 1)};
        const bool fast_burst{avg_ms < VARDIFF_FLOOR_INTERVAL_MS};
        const bool cooldown_ok{(now - m_last_retarget) >= VARDIFF_RETARGET_COOLDOWN};
        if (!fast_burst && !cooldown_ok) return;

        const auto& current{m_targets.back().set_target};
        auto next_target{ComputeNextVardiffTarget(current.target, network_target, avg_ms)};
        if (!next_target) return;

        const uint8_t next_id{current.target_id == 255 ? uint8_t{1} : static_cast<uint8_t>(current.target_id + 1)};
        m_targets.push_back(RetainedTarget{interfaces::StratumSetTarget{*next_target, next_id}, now});
        m_share_times.clear();
        m_last_retarget = now;

        LogDebug(BCLog::IPC, "stratum: vardiff retarget targetId=%u avg_ms=%lld\n",
                 next_id, static_cast<long long>(avg_ms));
    }

    ChainstateManager& chainman() { return *Assert(m_node.chainman); }
    KernelNotifications& notifications() { return *Assert(m_node.notifications); }

    NodeContext& m_node;
    StratumState& m_state;
    const std::vector<uint8_t> m_session_extranonce;
    const uint64_t m_nominal_hash_rate;

    Mutex m_session_mutex;
    std::deque<RetainedTarget> m_targets GUARDED_BY(m_session_mutex);
    std::deque<SteadyClock::time_point> m_share_times GUARDED_BY(m_session_mutex);
    SteadyClock::time_point m_last_retarget GUARDED_BY(m_session_mutex);

    bool m_interrupt_wait{false};
};

class StratumImpl : public interfaces::Stratum
{
public:
    explicit StratumImpl(NodeContext& node) : m_node(node), m_state(GetOrCreateStratumState(node)) {}

    std::unique_ptr<interfaces::StratumSession> registerSession(const interfaces::StratumRegisterRequest& request,
                                                                interfaces::StratumRegisterResponse& response) override
    {
        const auto& msg_start{chainman().GetParams().MessageStart()};
        response.server_identity = "bitcoin-node";
        response.server_agent = strprintf("BitcoinCore/%s", FormatFullVersion());
        response.network_magic = ReadLE32(msg_start.data());
        response.session_extranonce.clear();
        response.reject_reason.clear();

        if (request.user_identity.size() > MAX_USER_IDENTITY_BYTES) {
            response.status = interfaces::StratumRegisterStatus::REJECTED;
            response.reject_reason = "invalid-identity";
            return nullptr;
        }

        // Truncate over-length userAgent for logging per Appendix B.1 (do not reject).
        const std::string_view logged_ua{request.user_agent.data(),
                                         std::min(request.user_agent.size(), MAX_USER_AGENT_BYTES)};

        auto prefix{m_state.AllocatePrefix()};
        if (!prefix) {
            response.status = interfaces::StratumRegisterStatus::REJECTED;
            response.reject_reason = "extranonce-exhausted";
            return nullptr;
        }

        response.status = interfaces::StratumRegisterStatus::ACCEPTED;
        response.session_extranonce = *prefix;

        LogDebug(BCLog::IPC, "stratum: registered session prefix_len=%zu identity='%s' agent='%s' hashrate=%llu\n",
                 prefix->size(), request.user_identity, logged_ua, static_cast<unsigned long long>(request.nominal_hash_rate));

        return std::make_unique<StratumSessionImpl>(m_node, m_state, std::move(*prefix), request.nominal_hash_rate);
    }

    void interrupt() override
    {
        InterruptWait(notifications(), m_interrupt_stratum);
    }

private:
    ChainstateManager& chainman() { return *Assert(m_node.chainman); }
    KernelNotifications& notifications() { return *Assert(m_node.notifications); }

    NodeContext& m_node;
    StratumState& m_state;
    bool m_interrupt_stratum{false};
};

} // namespace
} // namespace node

namespace interfaces {

std::unique_ptr<Stratum> MakeStratum(node::NodeContext& context, bool wait_loaded)
{
    if (wait_loaded) {
        node::KernelNotifications& kernel_notifications(*Assert(context.notifications));
        util::SignalInterrupt& interrupt(*Assert(context.shutdown_signal));
        WAIT_LOCK(kernel_notifications.m_tip_block_mutex, lock);
        kernel_notifications.m_tip_block_cv.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(kernel_notifications.m_tip_block_mutex) {
            return kernel_notifications.m_state.chainstate_loaded || interrupt;
        });
        if (interrupt) return nullptr;
    }
    return std::make_unique<node::StratumImpl>(context);
}

} // namespace interfaces
