# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

@0x9c4e71a2d5f08b31;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("ipc::capnp::messages");

using Proxy = import "/mp/proxy.capnp";
$Proxy.include("interfaces/stratum.h");
$Proxy.includeTypes("ipc/capnp/stratum-types.h");

interface Stratum $Proxy.wrap("interfaces::Stratum") {
    destroy @0 (context :Proxy.Context) -> ();
    registerSession @1 (context :Proxy.Context, request :RegisterRequest) -> (response :RegisterResponse, result :StratumSession);
    interrupt @2 () -> ();
}

interface StratumSession $Proxy.wrap("interfaces::StratumSession") {
    destroy @0 (context :Proxy.Context) -> ();
    getTarget @1 (context :Proxy.Context) -> (result :SetTarget);
    getJob @2 (context :Proxy.Context, cooldown :Bool = true) -> (result :MiningJob, hasResult :Bool);
    waitNextJob @3 (context :Proxy.Context, lastJobId :UInt32, options :JobWaitOptions) -> (result :MiningJob, hasResult :Bool);
    submitShare @4 (context :Proxy.Context, share :SubmitShare) -> (result :ShareResponse);
    interruptWait @5 () -> ();
}

enum RegisterStatus {
    accepted @0;
    unauthorized @1;
    rejected @2;
}

enum ShareStatus {
    accepted @0;
    stale @1;
    rejected @2;
}

struct RegisterRequest $Proxy.wrap("interfaces::StratumRegisterRequest") {
    userIdentity @0 :Text $Proxy.name("user_identity");
    userAgent @1 :Text $Proxy.name("user_agent");
    nominalHashRate @2 :UInt64 $Proxy.name("nominal_hash_rate");
}

struct RegisterResponse $Proxy.wrap("interfaces::StratumRegisterResponse") {
    status @0 :RegisterStatus $Proxy.name("status");
    serverIdentity @1 :Text $Proxy.name("server_identity");
    serverAgent @2 :Text $Proxy.name("server_agent");
    networkMagic @3 :UInt32 $Proxy.name("network_magic");
    sessionExtranonce @4 :Data $Proxy.name("session_extranonce");
    rejectReason @5 :Text $Proxy.name("reject_reason");
}

struct MiningJob $Proxy.wrap("interfaces::StratumMiningJob") {
    jobId @0 :UInt32 $Proxy.name("job_id");
    versionRollingMask @1 :UInt32 $Proxy.name("version_rolling_mask");
    coinbaseVersion @2 :UInt32 $Proxy.name("coinbase_version");
    coinbaseSequence @3 :UInt32 $Proxy.name("coinbase_sequence");
    coinbaseLockTime @4 :UInt32 $Proxy.name("coinbase_lock_time");
    scriptSigHead @5 :Data $Proxy.name("script_sig_head");
    templateGraffiti @6 :Data $Proxy.name("template_graffiti");
    scriptSigTail @7 :Data $Proxy.name("script_sig_tail");
    templateVoutCount @8 :UInt16 $Proxy.name("template_vout_count");
    templateVouts @9 :Data $Proxy.name("template_vouts");
    merklePath @10 :Data $Proxy.name("merkle_path");
    version @11 :UInt32 $Proxy.name("version");
    prevHash @12 :Data $Proxy.name("prev_hash");
    ntime @13 :UInt32 $Proxy.name("ntime");
    nbits @14 :UInt32 $Proxy.name("nbits");
    height @15 :UInt32 $Proxy.name("height");
    totalSats @16 :UInt64 $Proxy.name("total_sats");
    unallocatedSats @17 :UInt64 $Proxy.name("unallocated_sats");
    txCount @18 :UInt16 $Proxy.name("tx_count");
    coinbaseWeightBudget @19 :UInt32 $Proxy.name("coinbase_weight_budget");
    graffitiBudget @20 :UInt8 $Proxy.name("graffiti_budget");
    scriptSigLen @21 :UInt8 $Proxy.name("script_sig_len");
}

struct SubmitShare $Proxy.wrap("interfaces::StratumSubmitShare") {
    shareId @0 :UInt8 $Proxy.name("share_id");
    jobId @1 :UInt32 $Proxy.name("job_id");
    nonce @2 :UInt32 $Proxy.name("nonce");
    ntime @3 :UInt32 $Proxy.name("ntime");
    version @4 :UInt32 $Proxy.name("version");
    minerExtranonce @5 :Data $Proxy.name("miner_extranonce");
    minerGraffiti @6 :Data $Proxy.name("miner_graffiti");
    minerVoutCount @7 :UInt16 $Proxy.name("miner_vout_count");
    minerVouts @8 :Data $Proxy.name("miner_vouts");
    coinbaseWeightNeed @9 :UInt32 $Proxy.name("coinbase_weight_need");
    targetId @10 :UInt8 $Proxy.name("target_id");
}

struct ShareResponse $Proxy.wrap("interfaces::StratumShareResponse") {
    shareId @0 :UInt8 $Proxy.name("share_id");
    jobId @1 :UInt32 $Proxy.name("job_id");
    status @2 :ShareStatus $Proxy.name("status");
    blockFound @3 :Bool $Proxy.name("block_found");
    reason @4 :Text $Proxy.name("reason");
}

struct SetTarget $Proxy.wrap("interfaces::StratumSetTarget") {
    target @0 :Data $Proxy.name("target");
    targetId @1 :UInt8 $Proxy.name("target_id");
}

struct JobWaitOptions $Proxy.wrap("interfaces::StratumJobWaitOptions") {
    timeout @0 :Float64 = 1.7976931348623157e308 $Proxy.name("timeout");
    feeThreshold @1 :Int64 = 2100000000000000 $Proxy.name("fee_threshold");
}
