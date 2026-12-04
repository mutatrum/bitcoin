// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_STRATUM_H
#define BITCOIN_NODE_STRATUM_H

#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

namespace node {

struct StratumState;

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

} // namespace node

#endif // BITCOIN_NODE_STRATUM_H
