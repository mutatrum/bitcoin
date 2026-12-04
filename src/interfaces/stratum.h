// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INTERFACES_STRATUM_H
#define BITCOIN_INTERFACES_STRATUM_H

#include <consensus/amount.h>
#include <uint256.h>
#include <util/time.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace node {
struct NodeContext;
} // namespace node

namespace interfaces {

//! Registration outcome status (Stratum Local RegisterStatus).
enum class StratumRegisterStatus : uint16_t {
    ACCEPTED = 0,
    UNAUTHORIZED = 1,
    REJECTED = 2,
};

//! Share validation outcome status (Stratum Local ShareStatus).
enum class StratumShareStatus : uint16_t {
    ACCEPTED = 0,
    STALE = 1,
    REJECTED = 2,
};

//! Registration handshake request (Stratum Local RegisterRequest).
struct StratumRegisterRequest {
    std::string user_identity;
    std::string user_agent;
    uint64_t nominal_hash_rate{0};
};

//! Registration handshake response (Stratum Local RegisterResponse).
struct StratumRegisterResponse {
    StratumRegisterStatus status{StratumRegisterStatus::ACCEPTED};
    std::string server_identity;
    std::string server_agent;
    uint32_t network_magic{0};
    std::vector<uint8_t> session_extranonce;
    std::string reject_reason;
};

//! Broadcast-identical candidate mining job (Stratum Local MiningJob).
struct StratumMiningJob {
    // Job Control & Dispatch
    uint32_t job_id{0};
    uint32_t version_rolling_mask{0};

    // Candidate Coinbase Template
    uint32_t coinbase_version{0};
    uint32_t coinbase_sequence{0};
    uint32_t coinbase_lock_time{0};

    // scriptSig Template
    std::vector<uint8_t> script_sig_head;
    std::vector<uint8_t> template_graffiti;
    std::vector<uint8_t> script_sig_tail;

    // Outputs Template
    uint16_t template_vout_count{0};
    std::vector<uint8_t> template_vouts;

    // Merkle Root Construction (concatenated 32-byte sibling hashes in internal order)
    std::vector<uint8_t> merkle_path;

    // Block Header Consensus Fields (80-Byte Block Header)
    uint32_t version{0};
    uint256 prev_hash;
    uint32_t ntime{0};
    uint32_t nbits{0};

    // Block Template Telemetry & Resource Budgets
    uint32_t height{0};
    uint64_t total_sats{0};
    uint64_t unallocated_sats{0};
    uint16_t tx_count{0};
    uint32_t coinbase_weight_budget{0};
    uint8_t graffiti_budget{0};
    uint8_t script_sig_len{0};
};

//! Share submission (Stratum Local SubmitShare).
struct StratumSubmitShare {
    uint8_t share_id{0};
    uint32_t job_id{0};

    // Solved Block Header Fields
    uint32_t nonce{0};
    uint32_t ntime{0};
    uint32_t version{0};

    // Miner's Coinbase Solution
    std::vector<uint8_t> miner_extranonce;
    std::vector<uint8_t> miner_graffiti;
    uint16_t miner_vout_count{0};
    std::vector<uint8_t> miner_vouts;

    // Submitter's Coinbase Requirement & Active Target
    uint32_t coinbase_weight_need{0};
    uint8_t target_id{0};
};

//! Share validation response (Stratum Local ShareResponse).
struct StratumShareResponse {
    uint8_t share_id{0};
    uint32_t job_id{0};
    StratumShareStatus status{StratumShareStatus::ACCEPTED};
    bool block_found{false};
    std::string reason;
};

//! Difficulty target update (Stratum Local SetTarget).
struct StratumSetTarget {
    uint256 target;
    uint8_t target_id{0};
};

//! Wait options for waitNextJob().
struct StratumJobWaitOptions {
    MillisecondsDouble timeout{MillisecondsDouble::max()};
    CAmount fee_threshold{MAX_MONEY};
};

//! Per-connection Stratum session with an allocated sessionExtranonce prefix
//! and session-scoped difficulty targets.
class StratumSession
{
public:
    virtual ~StratumSession() = default;

    //! Return the session's current difficulty target.
    virtual StratumSetTarget getTarget() = 0;

    //! Return the current active MiningJob, building one if needed.
    //! Returns std::nullopt if the node is shutting down or interrupted.
    virtual std::optional<StratumMiningJob> getJob(bool cooldown = true) = 0;

    //! Wait for a newer MiningJob than last_job_id (new chain tip, fee rise, or timeout).
    //! Returns std::nullopt on timeout, interrupt, or node shutdown.
    virtual std::optional<StratumMiningJob> waitNextJob(uint32_t last_job_id, StratumJobWaitOptions options = {}) = 0;

    //! Validate a submitted share against session target and consensus rules,
    //! and relay to the node if it meets the network target (nbits).
    virtual StratumShareResponse submitShare(const StratumSubmitShare& share) = 0;

    //! Interrupt any blocking getJob / waitNextJob call on this session.
    virtual void interruptWait() = 0;
};

//! Stratum Local IPC interface for registering mining sessions and obtaining
//! broadcast-identical MiningJobs without exposing internal node details.
class Stratum
{
public:
    virtual ~Stratum() = default;

    //! Register a mining client or intermediary, assigning a unique prefix-free
    //! sessionExtranonce on acceptance. Returns nullptr if status != ACCEPTED.
    virtual std::unique_ptr<StratumSession> registerSession(const StratumRegisterRequest& request,
                                                            StratumRegisterResponse& response) = 0;

    //! Interrupt blocking operations created by this Stratum interface handle.
    virtual void interrupt() = 0;
};

//! Return implementation of the Stratum IPC interface.
//!
//! @param[in] wait_loaded waits for chainstate data to be loaded before
//!                        returning, matching MakeMining.
std::unique_ptr<Stratum> MakeStratum(node::NodeContext& node, bool wait_loaded = true);

} // namespace interfaces

#endif // BITCOIN_INTERFACES_STRATUM_H
