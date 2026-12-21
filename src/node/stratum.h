// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_STRATUM_H
#define BITCOIN_NODE_STRATUM_H

#include <consensus/amount.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace node {

struct NodeContext;

//! Maximum Stratum Local wire frame size (1 MiB, Section 1.1).
inline constexpr size_t STRATUM_MAX_FRAME_SIZE{1024 * 1024};

//! Default Direct Framed TCP port for stratum-local:// (Section 1.1).
inline constexpr uint16_t STRATUM_DEFAULT_PORT{3332};

//! Default BIP 323 version rolling mask (bits 5..28).
inline constexpr uint32_t STRATUM_DEFAULT_VERSION_MASK{0x1fffffe0};

//! Default coinbase reserved weight ceiling (matches sl-server blockreservedweightmax).
inline constexpr uint64_t STRATUM_DEFAULT_MAX_RESERVED_WEIGHT{8000};

//! Default mempool fee increase threshold (sats) to trigger an immediate template refresh.
inline constexpr CAmount STRATUM_DEFAULT_FEE_THRESHOLD{50'000};

//! Default template refresh interval in seconds (valid range: 5..60).
inline constexpr uint32_t STRATUM_DEFAULT_TEMPLATE_INTERVAL_SECS{25};

//! Default consensus pre-validation cache capacity.
inline constexpr size_t STRATUM_DEFAULT_VAL_CACHE_SIZE{1000};

//! Configuration options for the in-node Stratum Local server.
struct StratumOptions {
    std::vector<std::string> bind_addresses;
    std::vector<std::string> payout_specs;
    std::string server_identity{"bitcoin-node"};
    std::string template_graffiti;
    uint64_t max_reserved_weight{STRATUM_DEFAULT_MAX_RESERVED_WEIGHT};
    uint32_t version_mask{STRATUM_DEFAULT_VERSION_MASK};
    CAmount fee_threshold{STRATUM_DEFAULT_FEE_THRESHOLD};
    uint32_t template_interval_secs{STRATUM_DEFAULT_TEMPLATE_INTERVAL_SECS};
    size_t val_cache_size{STRATUM_DEFAULT_VAL_CACHE_SIZE};
    size_t max_connections{0}; // 0 = auto-cap below RLIMIT_NOFILE
    bool allow_unallocated{false};
    bool wait_for_ibd{true};
};

//! Encode a 0-based session slot into a self-describing, prefix-free High-Bit
//! byte sequence per Stratum Local Section 4.2 (1 to 4 bytes).
//! Returns std::nullopt if slot > 270,549,119 (Tier 3 ceiling).
std::optional<std::vector<uint8_t>> EncodeHighBitSlot(uint32_t slot);

//! Compute a retargeted 256-bit difficulty target from the current target,
//! active network target, and measured average share interval (ms).
//! Returns std::nullopt if the interval is within the 10..20 s target band
//! or the clamped target would not change.
std::optional<uint256> ComputeNextVardiffTarget(const uint256& current_target,
                                                const uint256& network_target,
                                                int64_t avg_interval_ms);

//! Native Stratum Local server speaking unpacked single-segment Cap'n Proto
//! StratumMessage streams over Unix domain sockets (stratum-local+unix://)
//! and/or Direct Framed TCP (stratum-local://).
#ifdef ENABLE_STRATUM_LOCAL
class StratumServer
{
public:
    StratumServer(NodeContext& node, StratumOptions options);
    ~StratumServer();

    StratumServer(const StratumServer&) = delete;
    StratumServer& operator=(const StratumServer&) = delete;

    //! Validate options, bind all configured listeners, and start background threads.
    bool Start(std::string& error);

    //! Interrupt background waits, close all sockets, and join worker threads.
    void Stop();

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};
#else
class StratumServer
{
public:
    ~StratumServer() = default;
};
#endif

} // namespace node

#endif // BITCOIN_NODE_STRATUM_H
