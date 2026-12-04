# Copyright (c) 2026 The Stratum Local Authors
# SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

@0xbf812c39e2a4a701;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("stratum::capnp");

# Top-Level Multiplexing Envelope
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

# Registration (Section 2.1: Worker Handshake & ScriptSig Partition Negotiation)
struct RegisterRequest {
    userIdentity      @0 :Text;
    userAgent         @1 :Text;
    nominalHashRate   @2 :UInt64;
}

struct RegisterResponse {
    status             @0 :RegisterStatus;
    serverIdentity     @1 :Text;
    serverAgent        @2 :Text;
    networkMagic       @3 :UInt32;
    sessionExtranonce  @4 :Data;
    rejectReason       @5 :Text;
}

enum RegisterStatus {
    accepted          @0;
    unauthorized      @1;
    rejected          @2;
}

# Candidate Job Distribution (Section 2.2)
struct MiningJob {
    jobId                 @0 :UInt32;
    versionRollingMask    @1 :UInt32;

    coinbaseVersion       @2 :UInt32;
    coinbaseSequence      @3 :UInt32;
    coinbaseLockTime      @4 :UInt32;

    scriptSigHead         @5 :Data;
    templateGraffiti      @6 :Data;
    scriptSigTail         @7 :Data;

    templateVoutCount     @8 :UInt16;
    templateVouts         @9 :Data;

    merklePath            @10 :Data;

    version               @11 :UInt32;
    prevHash              @12 :Data;
    ntime                 @13 :UInt32;
    nbits                 @14 :UInt32;

    height                @15 :UInt32;
    totalSats             @16 :UInt64;
    unallocatedSats       @17 :UInt64;
    txCount               @18 :UInt16;
    coinbaseWeightBudget  @19 :UInt32;
    graffitiBudget        @20 :UInt8;
    scriptSigLen          @21 :UInt8;
}

# Share Submission (Section 2.3)
struct SubmitShare {
    shareId           @0 :UInt8;
    jobId             @1 :UInt32;

    nonce             @2 :UInt32;
    ntime             @3 :UInt32;
    version           @4 :UInt32;

    minerExtranonce   @5 :Data;
    minerGraffiti     @6 :Data;
    minerVoutCount    @7 :UInt16;
    minerVouts        @8 :Data;

    coinbaseWeightNeed @9 :UInt32;
    targetId          @10 :UInt8;
}

# Share Feedback & Telemetry (Section 2.3)
struct ShareResponse {
    shareId           @0 :UInt8;
    jobId             @1 :UInt32;
    status            @2 :ShareStatus;
    blockFound        @3 :Bool;
    reason            @4 :Text;
}

enum ShareStatus {
    accepted          @0;
    stale             @1;
    rejected          @2;
}

# Difficulty Management (Section 5: Vardiff)
struct SetTarget {
    target            @0 :Data;
    targetId          @1 :UInt8;
}
