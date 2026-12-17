# Copyright (c) 2026 The Stratum Local Authors
# SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

@0xbf812c39e2a4a701;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("stratum::capnp");

# ==============================================================================
# Top-Level Envelope (Single-Port Message Framing)
# ==============================================================================

struct StratumMessage {
    union {
        registerRequest       @0 :RegisterRequest;
        registerResponse      @1 :RegisterResponse;
        miningJob             @2 :MiningJob;
        submitShare           @3 :SubmitShare;
        shareResponse         @4 :ShareResponse;
        setTarget             @5 :SetTarget;
    }
}

# ==============================================================================
# Registration (Section 2.1: Worker Handshake & ScriptSig Partition Negotiation)
# ==============================================================================

struct RegisterRequest {
    userIdentity       @0 :Text;     # Application-defined worker or account identifier (e.g. "axe01")
    userAgent          @1 :Text;     # Client, proxy, or server software/firmware/hardware identifier (BIP 14 format recommended,
                                     # e.g. "ESP-Miner/2.15.0 (Bitaxe Gamma 801; BM1370)", "sl-router/0.1.0")
    nominalHashRate    @2 :UInt64;   # Declared physical device hashrate in Hashes/sec (0 for proxies)
}

struct RegisterResponse {
    status             @0 :RegisterStatus;
    serverIdentity     @1 :Text;     # Logical server, node, or proxy identifier (e.g. "home-node", "umbrel")
    serverAgent        @2 :Text;     # Server software/version banner (BIP 14 format recommended, e.g. "sl-server/0.1.0")
    networkMagic       @3 :UInt32;   # 4-byte Bitcoin P2P message start in consensus wire order (LE: 0xD9B4BEF9 = mainnet)
    sessionExtranonce  @4 :Data;     # Unique extranonce prefix assigned per session (e.g. 1 to 4 bytes in consensus order)
    rejectReason       @5 :Text;     # Diagnostic explanation if status != accepted (empty on accept)
}

enum RegisterStatus {
    accepted           @0;           # Handshake accepted; session active
    unauthorized       @1;           # Authentication failed (miner should NOT retry with same credentials)
    rejected           @2;           # Generic or policy rejection (miner inspects rejectReason)
}

# ==============================================================================
# Work Distribution (Section 2.2: Candidate Block Template)
# ==============================================================================

struct MiningJob {
    # --- Job Control & Dispatch ---
    jobId                 @0 :UInt32;      # Monotonic job sequence ID
    versionRollingMask    @1 :UInt32;      # Allowed rollable version bits (BIP 323 extra nonce; supersedes BIP 320)

    # --- Candidate Coinbase Template ---
    coinbaseVersion       @2 :UInt32;      # Coinbase transaction nVersion (LE; e.g. 2)
    coinbaseSequence      @3 :UInt32;      # Coinbase input nSequence (LE; e.g. 0xFFFFFFFF, or 0xFFFFFFFE for BIP 54)
    coinbaseLockTime      @4 :UInt32;      # Coinbase transaction nLockTime (LE; e.g. 0)

    # scriptSig Template
    scriptSigHead         @5 :Data;        # Leading scriptSig bytes (BIP 34 block height push when active, + upstream/session prefix)
    templateGraffiti      @6 :Data;        # Server/node graffiti tag (e.g. "/HomeNode/")
    scriptSigTail         @7 :Data;        # Optional trailing scriptSig bytes (coinb2 in closed mode)

    # Outputs Template
    templateVoutCount     @8 :UInt16;      # Number of serialized TxOuts in templateVouts
    templateVouts         @9 :Data;        # Server-supplied outputs serialized verbatim as contiguous TxOuts
                                           # (e.g. SegWit commitment: OP_RETURN 0xaa21a9ed..., server-configured payouts)

    # --- Merkle Root Construction ---
    merklePath            @10 :Data;       # Contiguous concatenation of 32-byte intermediate transaction hashes in internal SHA256d order
                                           # (Ordered from the sibling of the coinbase leaf upward toward the Merkle root;
                                           #  branch count is len(merklePath) / 32)

    # --- Block Header Consensus Fields (80-Byte Block Header) ---
    version               @11 :UInt32;     # Base block version (little-endian)
    prevHash              @12 :Data;       # 32-byte previous block hash in consensus wire order (LE)
    ntime                 @13 :UInt32;     # Base block header timestamp in seconds since Unix epoch (LE)
    nbits                 @14 :UInt32;     # Network difficulty target in compact format (LE)

    # --- Block Template Telemetry & Resource Budgets ---
    height                @15 :UInt32;     # Block height being mined
    totalSats             @16 :UInt64;     # Total candidate block reward in satoshis (subsidy + fees = coinbasevalue)
    unallocatedSats       @17 :UInt64;     # Remaining satoshis available for miner's minerVouts
                                           # (Invariant: unallocatedSats + sum(templateVouts[i].nValue) <= totalSats)
                                           # If 0: server manages payouts; miner submits empty minerVouts or 0-sat OP_RETURN output(s)
                                           # If > 0: miner specifies minerVouts up to this budget
    txCount               @18 :UInt16;     # Total transactions in the candidate block, including the coinbase
    coinbaseWeightBudget  @19 :UInt32;     # Remaining BIP 141 Weight Units (WU) available for miner additions (Section 4.3)
    graffitiBudget        @20 :UInt8;      # Global byte headroom for SubmitShare.minerGraffiti (0 = disabled)
    scriptSigLen          @21 :UInt8;      # 0 = dynamic open mode (total length 2..100); 2..100 = exact closed mode
}

# ==============================================================================
# Share Submission (Section 2.3: Proof-of-Work Verification)
# ==============================================================================

struct SubmitShare {
    shareId           @0 :UInt8;       # Client sequence ID for ACK correlation
    jobId             @1 :UInt32;      # References MiningJob.jobId this solve was built upon
    
    # --- Solved Block Header Fields ---
    nonce             @2 :UInt32;      # Winning 32-bit nonce discovered by ASIC (0..0xFFFFFFFF)
    ntime             @3 :UInt32;      # Block timestamp in Unix epoch seconds (>= job.ntime, LE)
    version           @4 :UInt32;      # Full 32-bit candidate header version (LE) conforming to versionRollingMask

    # --- Miner's Coinbase Solution ---
    minerExtranonce   @5 :Data;        # Session prefix + ASIC rolled counter (width chosen by miner firmware)
    minerGraffiti     @6 :Data;        # Miner's optional vanity text (length <= graffitiBudget)
    minerVoutCount    @7 :UInt16;      # Number of serialized TxOuts in minerVouts (0 if minerVouts is empty)
    minerVouts        @8 :Data;        # Serialized Bitcoin TxOuts (miner payouts and/or 0-sat OP_RETURN outputs)
                                       # (Sum of values must be <= unallocatedSats; if unallocatedSats == 0,
                                       #  only empty or 0-sat OP_RETURN outputs are permitted within coinbaseWeightBudget)

    # --- Submitter's Coinbase Requirement ---
    coinbaseWeightNeed @9 :UInt32;     # Total coinbase weight (WU) this submitter's job needs to fit every
                                       # intended payout output, including the received base coinbase and
                                       # every output this submitter or an upstream hop already added.
                                       # Restated on every submission; MUST be > 0.
    targetId          @10 :UInt8;      # Echoes SetTarget.targetId this share was mined against (0 = initial default target)
}

# ==============================================================================
# Share Feedback & Telemetry (Section 2.3)
# ==============================================================================

struct ShareResponse {
    shareId           @0 :UInt8;       # Echoes SubmitShare.shareId
    jobId             @1 :UInt32;      # Echoes SubmitShare.jobId
    status            @2 :ShareStatus;
    blockFound        @3 :Bool;        # True if share met network nBits and was relayed as a block!
    reason            @4 :Text;        # Diagnostic explanation if status != accepted (empty on accept)
}

enum ShareStatus {
    accepted          @0;              # Valid share accepted for accounting (reason is empty)
    stale             @1;              # Share references superseded chain tip or unknown/expired job (network latency)
    rejected          @2;              # Share rejected (diagnostic details provided in reason string)
}

# ==============================================================================
# Difficulty Management (Section 5: Vardiff)
# ==============================================================================

struct SetTarget {
    target            @0 :Data;        # Exact 32-byte difficulty boundary (LE)
    targetId          @1 :UInt8;       # Session-scoped target identifier (0 = implicit default; emitted SetTarget starts at 1)
}

