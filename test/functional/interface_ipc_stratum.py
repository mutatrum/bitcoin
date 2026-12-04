#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the IPC (multiprocess) Stratum Local interface."""
import asyncio
import struct
from contextlib import AsyncExitStack

from test_framework.messages import (
    CBlockHeader,
    CTxOut,
    hash256,
    ser_compact_size,
    uint256_from_compact,
)
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
)
from test_framework.wallet import MiniWallet
from test_framework.ipc_util import (
    destroying,
    load_capnp_modules,
    make_capnp_init_ctx,
    wait_and_do,
)

try:
    import capnp  # type: ignore[import] # noqa: F401
except ModuleNotFoundError:
    pass


def build_legacy_coinbase(job, miner_extranonce, miner_graffiti, miner_vout_count, miner_vouts):
    """Assemble candidate legacy coinbase per Stratum Local Section 3.1."""
    script_sig = (
        job.scriptSigHead
        + miner_extranonce
        + job.templateGraffiti
        + miner_graffiti
        + job.scriptSigTail
    )
    parts = [
        struct.pack("<I", job.coinbaseVersion),
        b"\x01",  # vin count = 1
        b"\x00" * 32,  # prevout hash
        struct.pack("<I", 0xFFFFFFFF),  # prevout index
        ser_compact_size(len(script_sig)),
        script_sig,
        struct.pack("<I", job.coinbaseSequence),
        ser_compact_size(miner_vout_count + job.templateVoutCount),
        miner_vouts,
        job.templateVouts,
        struct.pack("<I", job.coinbaseLockTime),
    ]
    return b"".join(parts)


def derive_merkle_root(legacy_coinbase, merkle_path):
    """Fold coinbase txid with merklePath per Stratum Local Section 3.4."""
    assert_equal(len(merkle_path) % 32, 0)
    h = hash256(legacy_coinbase)
    for i in range(0, len(merkle_path), 32):
        h = hash256(h + merkle_path[i : i + 32])
    return h


def grind_header_nonce(version, prev_hash, merkle_root, ntime, nbits):
    """Find a nonce satisfying nbits on regtest."""
    target = uint256_from_compact(nbits)
    header = CBlockHeader()
    header.nVersion = version
    header.hashPrevBlock = int.from_bytes(prev_hash, "little")
    header.hashMerkleRoot = int.from_bytes(merkle_root, "little")
    header.nTime = ntime
    header.nBits = nbits
    for nonce in range(0x100000):
        header.nNonce = nonce
        h = int.from_bytes(hash256(header.serialize()), "little")
        if h <= target:
            return nonce, header.hash_hex
    raise AssertionError("Failed to find valid regtest nonce")


class IPCStratumTest(BitcoinTestFramework):
    def skip_test_if_missing_module(self):
        self.skip_if_no_ipc()
        self.skip_if_no_py_capnp()

    def set_test_params(self):
        self.num_nodes = 1

    def setup_nodes(self):
        self.extra_init = [{"ipcbind": True}]
        super().setup_nodes()
        self.capnp_modules = load_capnp_modules(self.config)

    def run_test(self):
        miniwallet = MiniWallet(self.nodes[0])
        # Ensure we have a transaction in mempool so merklePath is non-empty
        miniwallet.send_self_transfer(from_node=self.nodes[0])

        async def async_routine():
            async with AsyncExitStack() as stack:
                ctx, init = await make_capnp_init_ctx(self)
                stratum = await stack.enter_async_context(
                    destroying((await init.makeStratum(ctx)).result, ctx)
                )

                # 1. Registration validation: reject over-length userIdentity (> 64 bytes)
                bad_req = self.capnp_modules["stratum"].RegisterRequest.new_message(
                    userIdentity="x" * 65,
                    userAgent="test-miner/0.1.0",
                    nominalHashRate=1_000_000,
                )
                bad_reg = await stratum.registerSession(ctx, bad_req)
                assert_equal(str(bad_reg.response.status), "rejected")
                assert_equal(bad_reg.response.rejectReason, "invalid-identity")
                assert not bad_reg._has("result")

                # 2. Register two valid sessions (miner + proxy with nominalHashRate=0)
                req1 = self.capnp_modules["stratum"].RegisterRequest.new_message(
                    userIdentity="axe01",
                    userAgent="ESP-Miner/2.15.0 (Bitaxe)",
                    nominalHashRate=500_000_000_000,
                )
                reg1 = await stratum.registerSession(ctx, req1)
                assert_equal(str(reg1.response.status), "accepted")
                assert_equal(reg1.response.serverIdentity, "bitcoin-node")
                assert_equal(reg1.response.networkMagic, 0xDAB5BFFA)  # regtest
                assert_equal(reg1.response.rejectReason, "")
                en1 = reg1.response.sessionExtranonce
                assert_greater_than_or_equal(len(en1), 1)
                session1 = await stack.enter_async_context(destroying(reg1.result, ctx))

                req2 = self.capnp_modules["stratum"].RegisterRequest.new_message(
                    userIdentity="proxy01",
                    userAgent="sl-router/0.1.0",
                    nominalHashRate=0,
                )
                reg2 = await stratum.registerSession(ctx, req2)
                assert_equal(str(reg2.response.status), "accepted")
                en2 = reg2.response.sessionExtranonce
                assert en1 != en2
                assert not en1.startswith(en2) and not en2.startswith(en1)
                session2 = await stack.enter_async_context(destroying(reg2.result, ctx))

                # 3. Verify initial targets
                t1 = (await session1.getTarget(ctx)).result
                assert_equal(t1.targetId, 1)
                assert_equal(len(t1.target), 32)

                t2 = (await session2.getTarget(ctx)).result
                assert_equal(t2.targetId, 0)
                assert_equal(len(t2.target), 32)

                # 4. Broadcast-identical MiningJob across sessions
                job1_res = await session1.getJob(ctx, cooldown=False)
                assert job1_res.hasResult
                job1 = job1_res.result

                job2_res = await session2.getJob(ctx, cooldown=False)
                assert job2_res.hasResult
                job2 = job2_res.result

                assert_equal(job1.jobId, job2.jobId)
                assert_equal(job1.prevHash, job2.prevHash)
                assert_equal(job1.scriptSigHead, job2.scriptSigHead)
                assert_equal(job1.templateVouts, job2.templateVouts)
                assert_equal(job1.merklePath, job2.merklePath)
                assert_equal(job1.scriptSigLen, 0)  # Open Mode
                assert_equal(job1.versionRollingMask, 0x1FFFFFE0)
                assert job1.scriptSigHead.endswith(b"SL\xff")
                assert_greater_than(job1.unallocatedSats, 0)
                assert_greater_than(job1.coinbaseWeightBudget, 0)
                assert_greater_than(job1.graffitiBudget, 0)
                assert_greater_than_or_equal(job1.txCount, 2)
                assert_greater_than(len(job1.merklePath), 0)

                # 5. Negative share validation checks
                payout = CTxOut(job1.unallocatedSats, miniwallet.get_output_script())
                payout_bytes = payout.serialize()
                extranonce1 = en1 + b"\x00\x00\x00\x01"
                graffiti = b"/StratumIPC/"

                def make_share(**overrides):
                    fields = dict(
                        shareId=1,
                        jobId=job1.jobId,
                        nonce=0,
                        ntime=job1.ntime,
                        version=job1.version,
                        minerExtranonce=extranonce1,
                        minerGraffiti=graffiti,
                        minerVoutCount=1,
                        minerVouts=payout_bytes,
                        coinbaseWeightNeed=1000,
                        targetId=t1.targetId,
                    )
                    fields.update(overrides)
                    return self.capnp_modules["stratum"].SubmitShare.new_message(**fields)

                # Unknown jobId -> stale-job
                r = (await session1.submitShare(ctx, make_share(jobId=job1.jobId + 999))).result
                assert_equal(str(r.status), "stale")
                assert_equal(r.reason, "stale-job")

                # Wrong extranonce prefix -> invalid-extranonce-prefix
                r = (await session1.submitShare(ctx, make_share(minerExtranonce=en2 + b"\x01"))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "invalid-extranonce-prefix")

                # Version bit outside versionRollingMask -> invalid-version-mask
                r = (await session1.submitShare(ctx, make_share(version=job1.version ^ 0x1))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "invalid-version-mask")

                # Timestamp older than job.ntime -> time-too-old
                r = (await session1.submitShare(ctx, make_share(ntime=job1.ntime - 1))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "time-too-old")

                # Graffiti exceeding graffitiBudget -> graffiti-budget-exceeded
                r = (await session1.submitShare(ctx, make_share(minerGraffiti=b"a" * (job1.graffitiBudget + 1)))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "graffiti-budget-exceeded")

                # Reward overclaim -> reward-overclaim
                over_payout = CTxOut(job1.unallocatedSats + 1, miniwallet.get_output_script()).serialize()
                r = (await session1.submitShare(ctx, make_share(minerVouts=over_payout))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "reward-overclaim")

                # Unexpected minerVouts with count 0 -> unexpected-miner-vouts
                r = (await session1.submitShare(ctx, make_share(minerVoutCount=0, minerVouts=b"\x01"))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "unexpected-miner-vouts")

                # Empty scriptPubKey -> script0-prohibited
                empty_script_payout = CTxOut(job1.unallocatedSats, CScript()).serialize()
                r = (await session1.submitShare(ctx, make_share(minerVouts=empty_script_payout))).result
                assert_equal(str(r.status), "rejected")
                assert_equal(r.reason, "script0-prohibited")

                # 6. End-to-end valid block solve with version rolling + custom payout + graffiti
                rolled_version = job1.version ^ 0x20  # bit 5 is allowed by 0x1fffffe0
                legacy_cb = build_legacy_coinbase(job1, extranonce1, graffiti, 1, payout_bytes)
                merkle_root = derive_merkle_root(legacy_cb, job1.merklePath)
                winning_nonce, expected_block_hash = grind_header_nonce(
                    rolled_version, job1.prevHash, merkle_root, job1.ntime, job1.nbits
                )

                height_before = self.nodes[0].getblockcount()
                cb_weight_need = len(legacy_cb) * 4 + 36
                win_res = (
                    await session1.submitShare(
                        ctx,
                        make_share(
                            shareId=42,
                            nonce=winning_nonce,
                            version=rolled_version,
                            coinbaseWeightNeed=cb_weight_need,
                        ),
                    )
                ).result
                assert_equal(win_res.shareId, 42)
                assert_equal(win_res.jobId, job1.jobId)
                assert_equal(str(win_res.status), "accepted")
                assert_equal(win_res.blockFound, True)
                assert_equal(win_res.reason, "")

                assert_equal(self.nodes[0].getblockcount(), height_before + 1)
                assert_equal(self.nodes[0].getbestblockhash(), expected_block_hash)

                # Submitting again for superseded tip -> stale-prevhash
                stale_res = (
                    await session1.submitShare(
                        ctx,
                        make_share(
                            shareId=43,
                            nonce=winning_nonce,
                            version=rolled_version,
                            coinbaseWeightNeed=cb_weight_need,
                        ),
                    )
                ).result
                assert_equal(str(stale_res.status), "stale")
                assert_equal(stale_res.reason, "stale-prevhash")

                # 7. waitNextJob() wakes up when a new block arrives
                job_after = (await session1.getJob(ctx, cooldown=False)).result
                assert_greater_than(job_after.jobId, job1.jobId)
                assert_equal(job_after.height, height_before + 2)

                wait_opts = self.capnp_modules["stratum"].JobWaitOptions.new_message(
                    timeout=5000.0,
                )
                next_job_res = await wait_and_do(
                    session1.waitNextJob(ctx, job_after.jobId, wait_opts),
                    lambda: self.generate(self.nodes[0], 1),
                )
                assert next_job_res.hasResult
                assert_greater_than(next_job_res.result.jobId, job_after.jobId)
                assert_equal(next_job_res.result.height, job_after.height + 1)

        asyncio.run(capnp.run(async_routine()))


if __name__ == "__main__":
    IPCStratumTest(__file__).main()
