// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/stratum.h>

#include <addresstype.h>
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
#include <interfaces/types.h>
#include <key_io.h>
#include <logging.h>
#ifdef ENABLE_STRATUM_LOCAL_TCP
#include <netaddress.h>
#endif
#include <netbase.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <node/mining_args.h>
#include <node/stratum.capnp.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/signalinterrupt.h>
#include <util/sock.h>
#include <util/strencodings.h>
#include <util/threadnames.h>
#include <util/time.h>
#include <validation.h>
#include <versionbits.h>

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/array.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#ifdef ENABLE_STRATUM_LOCAL_TCP
#include <netinet/in.h>
#include <netinet/tcp.h>
#endif
#include <optional>
#include <set>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

namespace node {

namespace {

constexpr size_t MAX_USER_IDENTITY_BYTES{64};
constexpr size_t MAX_USER_AGENT_BYTES{128};
// Open Mode sigop wrapper: OP_3 OP_PUSHDATA1 255 ("SL\xff") per Stratum Local Section 4.1.
constexpr std::array<uint8_t, 3> OPEN_MODE_SIGOP_WRAPPER{0x53, 0x4c, 0xff};
constexpr size_t MAX_BIP34_HEIGHT_PUSH_BYTES{5};
constexpr size_t MIN_SESSION_EXTRANONCE_BYTES{1};
constexpr size_t MAX_MINER_EXTRANONCE_LEN{16};
constexpr size_t DEFAULT_MAX_GRAFFITI_BUDGET{32};
constexpr size_t MIN_SCRIPTSIG_LEN{2};
constexpr size_t MAX_SCRIPTSIG_LEN{100};
// Leave room for BIP 34 height push (up to 5B), sigop wrapper (3B), and minimum extranonce (1B) within 100B scriptSig.
constexpr size_t MAX_TEMPLATE_GRAFFITI_BYTES{
    MAX_SCRIPTSIG_LEN - MAX_BIP34_HEIGHT_PUSH_BYTES - OPEN_MODE_SIGOP_WRAPPER.size() - MIN_SESSION_EXTRANONCE_BYTES};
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
constexpr auto VARDIFF_DROUGHT_INTERVAL{std::chrono::seconds{60}};
constexpr auto TARGET_EVICTION_AGE{std::chrono::seconds{60}};
constexpr size_t MAX_RETAINED_TARGETS{16};
constexpr auto HANDSHAKE_TIMEOUT{std::chrono::seconds{10}};
constexpr auto FRAME_READ_TIMEOUT{std::chrono::seconds{10}};
constexpr auto CLIENT_SEND_TIMEOUT{std::chrono::seconds{2}};
constexpr auto PREFIX_QUARANTINE_MIN_AGE{std::chrono::seconds{2}};
constexpr auto CAP_WARN_INTERVAL{std::chrono::seconds{10}};
constexpr size_t MAX_SEEN_SHARES{65'536};
constexpr size_t MAX_CACHED_JOBS{32};
constexpr uint32_t MIN_TEMPLATE_INTERVAL_SECS{5};
constexpr uint32_t MAX_TEMPLATE_INTERVAL_SECS{60};
constexpr uint64_t PPM_SCALE{1'000'000};
constexpr size_t MAX_AUTO_CONNECTIONS{65'536};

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

//! Serialize a single-segment unpacked Cap'n Proto message into wire bytes
//! starting with the 8-byte stream header [0x00000000 LE][seg0_words LE].
std::vector<uint8_t> SerializeSingleSegment(capnp::MessageBuilder& builder)
{
    auto segments{builder.getSegmentsForOutput()};
    if (segments.size() != 1) {
        return {};
    }
    auto flat{capnp::messageToFlatArray(builder)};
    auto bytes{flat.asBytes()};
    if (bytes.size() > STRATUM_MAX_FRAME_SIZE) {
        return {};
    }
    return std::vector<uint8_t>{bytes.begin(), bytes.end()};
}

std::vector<uint8_t> BuildRegisterResponseFrame(stratum::capnp::RegisterStatus status,
                                                const std::string& server_identity,
                                                const std::string& server_agent,
                                                uint32_t network_magic,
                                                const std::vector<uint8_t>& session_extranonce,
                                                const std::string& reject_reason)
{
    capnp::MallocMessageBuilder builder(256);
    auto msg{builder.initRoot<stratum::capnp::StratumMessage>()};
    auto resp{msg.initRegisterResponse()};
    resp.setStatus(status);
    resp.setServerIdentity(server_identity);
    resp.setServerAgent(server_agent);
    resp.setNetworkMagic(network_magic);
    if (!session_extranonce.empty()) {
        resp.setSessionExtranonce(kj::arrayPtr(session_extranonce.data(), session_extranonce.size()));
    }
    if (!reject_reason.empty()) {
        resp.setRejectReason(reject_reason);
    }
    return SerializeSingleSegment(builder);
}

std::vector<uint8_t> BuildSetTargetFrame(const uint256& target, uint8_t target_id)
{
    capnp::MallocMessageBuilder builder(64);
    auto msg{builder.initRoot<stratum::capnp::StratumMessage>()};
    auto st{msg.initSetTarget()};
    st.setTarget(kj::arrayPtr(target.data(), target.size()));
    st.setTargetId(target_id);
    return SerializeSingleSegment(builder);
}

std::vector<uint8_t> BuildShareResponseFrame(uint8_t share_id,
                                             uint32_t job_id,
                                             stratum::capnp::ShareStatus status,
                                             bool block_found,
                                             const std::string& reason)
{
    capnp::MallocMessageBuilder builder(128);
    auto msg{builder.initRoot<stratum::capnp::StratumMessage>()};
    auto sr{msg.initShareResponse()};
    sr.setShareId(share_id);
    sr.setJobId(job_id);
    sr.setStatus(status);
    sr.setBlockFound(block_found);
    if (!reason.empty()) {
        sr.setReason(reason);
    }
    return SerializeSingleSegment(builder);
}

bool WriteAll(const Sock& sock, std::span<const uint8_t> data)
{
    size_t written{0};
    while (written < data.size()) {
        const ssize_t n{sock.Send(data.data() + written, data.size() - written, MSG_NOSIGNAL)};
        if (n > 0) {
            written += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::string SanitizeLogString(std::string_view input, size_t max_len)
{
    const size_t len{std::min(input.size(), max_len)};
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        const unsigned char c{static_cast<unsigned char>(input[i])};
        out.push_back((c < 0x20 || c == 0x7f) ? '?' : static_cast<char>(c));
    }
    return out;
}

bool ReadExact(const Sock& sock, uint8_t* dst, size_t len, const std::atomic<bool>& stop, SteadyClock::time_point deadline)
{
    size_t got{0};
    while (got < len) {
        if (stop.load(std::memory_order_relaxed)) return false;
        const auto now{SteadyClock::now()};
        if (now >= deadline) return false;
        const auto remaining{std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)};
        const auto wait_dur{std::min(std::chrono::milliseconds{250}, std::max(std::chrono::milliseconds{1}, remaining))};
        Sock::Event occurred{0};
        if (!sock.Wait(wait_dur, Sock::RecvEvent, &occurred)) {
            return false;
        }
        if (occurred == 0) continue;
        if ((occurred & Sock::ErrorEvent) && !(occurred & Sock::RecvEvent)) return false;
        const ssize_t n{sock.Recv(dst + got, len - got, 0)};
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

enum class ReadFrameResult {
    OK,
    TIMEOUT,
    CLOSED_OR_INVALID,
};

//! Wait up to timeout_ms for a single-segment unpacked StratumMessage frame.
//! Enforces fail-closed 8-byte header validation (Section 1.1) before allocating Segment 0,
//! and bounds total frame read time by frame_timeout to prevent Slowloris stalls.
ReadFrameResult ReadFrame(const Sock& sock,
                          int timeout_ms,
                          std::chrono::milliseconds frame_timeout,
                          const std::atomic<bool>& stop,
                          std::vector<capnp::word>& out_words)
{
    Sock::Event occurred{0};
    if (!sock.Wait(std::chrono::milliseconds{timeout_ms}, Sock::RecvEvent, &occurred)) {
        return ReadFrameResult::CLOSED_OR_INVALID;
    }
    if (occurred == 0) return ReadFrameResult::TIMEOUT;
    if ((occurred & Sock::ErrorEvent) && !(occurred & Sock::RecvEvent)) {
        return ReadFrameResult::CLOSED_OR_INVALID;
    }

    const auto deadline{SteadyClock::now() + frame_timeout};
    uint8_t header[8];
    if (!ReadExact(sock, header, sizeof(header), stop, deadline)) {
        return ReadFrameResult::CLOSED_OR_INVALID;
    }

    const uint32_t seg_count_minus_1{ReadLE32(header)};
    const uint32_t seg0_words{ReadLE32(header + 4)};
    if (seg_count_minus_1 != 0 || seg0_words == 0) {
        return ReadFrameResult::CLOSED_OR_INVALID;
    }
    const uint64_t total_bytes{uint64_t{8} + uint64_t{seg0_words} * 8};
    if (total_bytes > STRATUM_MAX_FRAME_SIZE) {
        return ReadFrameResult::CLOSED_OR_INVALID;
    }

    out_words.resize(1 + static_cast<size_t>(seg0_words));
    std::memcpy(out_words.data(), header, sizeof(header));
    uint8_t* payload_dst{reinterpret_cast<uint8_t*>(out_words.data() + 1)};
    if (!ReadExact(sock, payload_dst, static_cast<size_t>(seg0_words) * 8, stop, deadline)) {
        return ReadFrameResult::CLOSED_OR_INVALID;
    }
    return ReadFrameResult::OK;
}

CMutableTransaction BuildCoinbaseTx(const CoinbaseTx& cb, std::span<const uint8_t> script_sig, std::vector<CTxOut> vouts)
{
    CMutableTransaction tx;
    tx.version = cb.version;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vin[0].nSequence = cb.sequence;
    tx.vin[0].scriptSig.assign(script_sig.begin(), script_sig.end());
    if (cb.witness) {
        tx.vin[0].scriptWitness = CScriptWitness{{std::vector<unsigned char>(cb.witness->begin(), cb.witness->end())}};
    }
    tx.vout = std::move(vouts);
    tx.nLockTime = cb.lock_time;
    return tx;
}

uint256 ComputePayoutScriptKey(std::span<const CTxOut> vouts)
{
    HashWriter hasher;
    for (const CTxOut& txout : vouts) {
        hasher << txout.scriptPubKey;
    }
    return hasher.GetHash();
}

struct PayoutRule {
    CScript script_pubkey;
    uint64_t ppm{PPM_SCALE}; // Parts per million (1,000,000 = 100%)
};

bool ParsePayoutRules(const std::vector<std::string>& specs, std::vector<PayoutRule>& out, std::string& error)
{
    out.clear();
    uint64_t total_ppm{0};
    for (const std::string& spec : specs) {
        std::string addr_str{spec};
        uint64_t ppm{PPM_SCALE};
        const auto colon{spec.rfind(':')};
        if (colon != std::string::npos) {
            addr_str = spec.substr(0, colon);
            const std::string share_str{spec.substr(colon + 1)};
            if (share_str.ends_with("bps") || share_str.ends_with("ppm")) {
                const bool is_bps{share_str.ends_with("bps")};
                const uint64_t limit{is_bps ? uint64_t{10'000} : PPM_SCALE};
                const auto val{ToIntegral<uint64_t>(share_str.substr(0, share_str.size() - 3))};
                if (!val || *val == 0 || *val > limit) {
                    error = strprintf("Invalid -stratumpayout %s value in '%s'", is_bps ? "bps" : "ppm", spec);
                    return false;
                }
                ppm = is_bps ? (*val * 100) : *val;
            } else if (share_str.ends_with('%')) {
                const std::string num_str{share_str.substr(0, share_str.size() - 1)};
                char* endptr{nullptr};
                const double pct{std::strtod(num_str.c_str(), &endptr)};
                if (endptr == num_str.c_str() || *endptr != '\0' || !std::isfinite(pct) || pct <= 0.0 || pct > 100.0) {
                    error = strprintf("Invalid -stratumpayout percentage in '%s'", spec);
                    return false;
                }
                ppm = static_cast<uint64_t>(std::llround(pct * 10'000.0));
                if (ppm == 0 || ppm > PPM_SCALE) {
                    error = strprintf("Invalid -stratumpayout percentage in '%s'", spec);
                    return false;
                }
            } else {
                error = strprintf("Invalid -stratumpayout share suffix in '%s' (expected %%, bps, or ppm)", spec);
                return false;
            }
        }

        std::string decode_err;
        const CTxDestination dest{DecodeDestination(addr_str, decode_err)};
        if (!IsValidDestination(dest)) {
            error = strprintf("Invalid -stratumpayout address '%s': %s", addr_str, decode_err);
            return false;
        }
        if (ppm > PPM_SCALE - total_ppm) {
            error = strprintf("-stratumpayout allocations exceed 100%% at '%s'", spec);
            return false;
        }
        total_ppm += ppm;
        out.push_back(PayoutRule{GetScriptForDestination(dest), ppm});
    }
    return true;
}

size_t DeriveCoinbaseSigopsReserve(size_t block_reserved_weight)
{
    const size_t max_cb_wu{block_reserved_weight > HEADER_AND_MAX_TXCOUNT_WEIGHT
                               ? (block_reserved_weight - HEADER_AND_MAX_TXCOUNT_WEIGHT)
                               : 0};
    const uint64_t p2pkh_bound{(static_cast<uint64_t>(max_cb_wu) / 136ULL + 1ULL) * WITNESS_SCALE_FACTOR};
    return static_cast<size_t>(std::clamp<uint64_t>(p2pkh_bound, 400ULL, MAX_BLOCK_SIGOPS_COST));
}

size_t ResolveMaxConnections(size_t configured)
{
    if (configured > 0) return configured;
    rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        const size_t safe_cap{rl.rlim_cur > 128 ? static_cast<size_t>(rl.rlim_cur - 128) : 64};
        return std::clamp<size_t>(safe_cap, 64, MAX_AUTO_CONNECTIONS);
    }
    return 1024;
}

struct CachedJob {
    uint32_t job_id{0};
    uint32_t height{0};
    uint32_t version_rolling_mask{STRATUM_DEFAULT_VERSION_MASK};
    std::vector<uint8_t> script_sig_head;
    std::vector<uint8_t> template_graffiti;
    std::vector<uint8_t> merkle_path;
    std::vector<CTxOut> template_outputs; // Server-managed payouts followed by required_outputs (witness commitment last)
    uint64_t unallocated_sats{0};
    uint32_t coinbase_weight_budget{0};
    uint8_t graffiti_budget{0};

    std::shared_ptr<const std::vector<uint8_t>> wire_frame;
    std::shared_ptr<CBlockTemplate> block_template;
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
    uint256 target;
    uint8_t target_id{0};
    std::optional<SteadyClock::time_point> superseded_at;
};

struct ListenerSocket {
    std::shared_ptr<Sock> sock;
    std::optional<fs::path> unix_path;
    dev_t unix_dev{0};
    ino_t unix_ino{0};
    bool has_unix_id{false};
};

void UnlinkOwnedUnixSocket(const fs::path& path, dev_t expected_dev, ino_t expected_ino)
{
    const std::string path_str{fs::PathToString(path)};
    struct stat st{};
    if (::lstat(path_str.c_str(), &st) != 0) return;
    if (!S_ISSOCK(st.st_mode)) return;
    if (st.st_dev != expected_dev || st.st_ino != expected_ino) return;
    ::unlink(path_str.c_str());
}

bool BindUnixSocket(const fs::path& path, ListenerSocket& out, std::string& error)
{
    const std::string path_str{fs::PathToString(path)};
    sockaddr_un addr{};
    if (path_str.empty() || path_str.size() >= sizeof(addr.sun_path)) {
        error = strprintf("Unix socket path '%s' is empty or exceeds maximum length", path_str);
        return false;
    }

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path_str.c_str(), path_str.size() + 1);

    struct stat existing_st{};
    if (::lstat(path_str.c_str(), &existing_st) == 0) {
        if (!S_ISSOCK(existing_st.st_mode)) {
            error = strprintf("Refusing to overwrite non-socket file '%s'", path_str);
            return false;
        }
        auto probe{CreateSock(AF_UNIX, SOCK_STREAM, 0)};
        if (!probe) {
            error = strprintf("socket(AF_UNIX) probe failed: %s", std::strerror(errno));
            return false;
        }
        const int probe_res{probe->Connect(reinterpret_cast<const sockaddr*>(&addr), sizeof(addr))};
        const int probe_err{errno};
        probe.reset();
        if (probe_res == 0 || probe_err == EINPROGRESS || probe_err == EAGAIN || probe_err == EWOULDBLOCK) {
            error = strprintf("Unix socket '%s' is already in use by an active listener", path_str);
            return false;
        }
        if (probe_err != ECONNREFUSED) {
            error = strprintf("Cannot probe existing Unix socket '%s': %s", path_str, std::strerror(probe_err));
            return false;
        }
        UnlinkOwnedUnixSocket(path, existing_st.st_dev, existing_st.st_ino);
    } else if (errno != ENOENT) {
        error = strprintf("lstat(%s) failed: %s", path_str, std::strerror(errno));
        return false;
    }

    auto sock{CreateSock(AF_UNIX, SOCK_STREAM, 0)};
    if (!sock) {
        error = strprintf("socket(AF_UNIX) failed: %s", std::strerror(errno));
        return false;
    }

    const mode_t old_mask{::umask(0117)};
    const int bind_res{sock->Bind(reinterpret_cast<const sockaddr*>(&addr), sizeof(addr))};
    ::umask(old_mask);
    if (bind_res != 0) {
        error = strprintf("bind(%s) failed: %s", path_str, std::strerror(errno));
        return false;
    }

    struct stat bound_st{};
    const bool have_bound_id{::lstat(path_str.c_str(), &bound_st) == 0 && S_ISSOCK(bound_st.st_mode)};

    if (sock->Listen(128) != 0) {
        error = strprintf("listen(%s) failed: %s", path_str, std::strerror(errno));
        if (have_bound_id) {
            UnlinkOwnedUnixSocket(path, bound_st.st_dev, bound_st.st_ino);
        }
        return false;
    }

    out.sock = std::move(sock);
    out.unix_path = path;
    out.unix_dev = have_bound_id ? bound_st.st_dev : 0;
    out.unix_ino = have_bound_id ? bound_st.st_ino : 0;
    out.has_unix_id = have_bound_id;
    return true;
}

#ifdef ENABLE_STRATUM_LOCAL_TCP
bool BindTcpSocket(const std::string& bind_spec, ListenerSocket& out, std::string& error)
{
    const auto addr{Lookup(bind_spec, STRATUM_DEFAULT_PORT, /*fAllowLookup=*/true)};
    if (!addr) {
        error = strprintf("Unable to resolve TCP bind address '%s'", bind_spec);
        return false;
    }

    sockaddr_storage ss{};
    socklen_t ss_len{sizeof(ss)};
    if (!addr->GetSockAddr(reinterpret_cast<sockaddr*>(&ss), &ss_len)) {
        error = strprintf("Unsupported address family for '%s'", bind_spec);
        return false;
    }

    auto sock{CreateSock(ss.ss_family, SOCK_STREAM, IPPROTO_TCP)};
    if (!sock) {
        error = strprintf("socket() failed for '%s': %s", bind_spec, std::strerror(errno));
        return false;
    }

    int one{1};
    (void)sock->SetSockOpt(SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (sock->Bind(reinterpret_cast<const sockaddr*>(&ss), ss_len) != 0 || sock->Listen(128) != 0) {
        error = strprintf("bind/listen('%s') failed: %s", bind_spec, std::strerror(errno));
        return false;
    }

    out.sock = std::move(sock);
    out.unix_path = std::nullopt;
    return true;
}
#endif

} // namespace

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

struct StratumServer::Impl {
    struct Session {
        std::unique_ptr<Sock> sock;
        bool registered{false};
        SteadyClock::time_point registered_at{};
        std::vector<uint8_t> session_extranonce;
        uint64_t nominal_hash_rate{0};

        Mutex m_write_mutex;
        bool m_failed GUARDED_BY(m_write_mutex){false};
        uint32_t m_last_sent_job_id GUARDED_BY(m_write_mutex){0};
        Mutex m_target_mutex;
        std::deque<RetainedTarget> m_targets GUARDED_BY(m_target_mutex);
        std::deque<SteadyClock::time_point> m_share_times GUARDED_BY(m_target_mutex);
        arith_uint256 m_window_max_hash GUARDED_BY(m_target_mutex){0};
        SteadyClock::time_point m_last_retarget GUARDED_BY(m_target_mutex);
        SteadyClock::time_point m_last_share_at GUARDED_BY(m_target_mutex);
        uint64_t m_accepted_shares GUARDED_BY(m_target_mutex){0};

        uint8_t CommitTargetLocked(const uint256& target, SteadyClock::time_point now) EXCLUSIVE_LOCKS_REQUIRED(m_target_mutex)
        {
            uint8_t next_id{1};
            if (!m_targets.empty()) {
                next_id = m_targets.back().target_id == 255 ? uint8_t{1} : static_cast<uint8_t>(m_targets.back().target_id + 1);
                if (!m_targets.back().superseded_at.has_value()) {
                    m_targets.back().superseded_at = now;
                }
            }
            m_targets.push_back(RetainedTarget{target, next_id, std::nullopt});
            while (m_targets.size() > MAX_RETAINED_TARGETS) {
                m_targets.pop_front();
            }
            m_share_times.clear();
            m_window_max_hash = arith_uint256{0};
            m_last_retarget = now;
            return next_id;
        }

        //! Search newest-to-oldest for target_id (BIP Section 5 rule 3).
        std::deque<RetainedTarget>::iterator FindTargetLocked(uint8_t target_id) EXCLUSIVE_LOCKS_REQUIRED(m_target_mutex)
        {
            auto rit = std::find_if(m_targets.rbegin(), m_targets.rend(), [&](const RetainedTarget& t) {
                return t.target_id == target_id;
            });
            return rit == m_targets.rend() ? m_targets.end() : std::prev(rit.base());
        }

        void MarkFailedLocked() EXCLUSIVE_LOCKS_REQUIRED(m_write_mutex)
        {
            m_failed = true;
        }

        void CloseSocket() EXCLUSIVE_LOCKS_REQUIRED(!m_write_mutex)
        {
            LOCK(m_write_mutex);
            MarkFailedLocked();
        }

        bool IsFailed() EXCLUSIVE_LOCKS_REQUIRED(!m_write_mutex)
        {
            LOCK(m_write_mutex);
            return m_failed;
        }

        bool SendFrames(std::initializer_list<std::span<const uint8_t>> frames) EXCLUSIVE_LOCKS_REQUIRED(!m_write_mutex)
        {
            LOCK(m_write_mutex);
            if (m_failed || !sock) return false;
            for (const auto& f : frames) {
                if (f.empty() || !WriteAll(*sock, f)) {
                    MarkFailedLocked();
                    return false;
                }
            }
            return true;
        }

        bool SendFrame(std::span<const uint8_t> frame) EXCLUSIVE_LOCKS_REQUIRED(!m_write_mutex)
        {
            return SendFrames({frame});
        }

        bool SendJobFrame(uint32_t job_id, std::span<const uint8_t> frame) EXCLUSIVE_LOCKS_REQUIRED(!m_write_mutex)
        {
            LOCK(m_write_mutex);
            if (m_failed || !sock) return false;
            if (m_last_sent_job_id != 0 && static_cast<int32_t>(job_id - m_last_sent_job_id) <= 0) {
                return true;
            }
            if (frame.empty() || !WriteAll(*sock, frame)) {
                MarkFailedLocked();
                return false;
            }
            m_last_sent_job_id = job_id;
            return true;
        }
    };

    NodeContext& m_node;
    StratumOptions m_options;
    std::string m_server_agent;
    std::vector<uint8_t> m_template_graffiti;
    std::vector<PayoutRule> m_payout_rules;
    uint64_t m_total_payout_ppm{0};
    size_t m_configured_payout_floor_wu{0};
    size_t m_max_connections{1024};
    std::chrono::seconds m_job_retention{JOB_RETENTION};

    std::atomic<bool> m_stop{false};
    std::vector<ListenerSocket> m_listeners;

    Mutex m_job_publish_mutex;
    Mutex m_state_mutex;
    uint32_t m_next_slot GUARDED_BY(m_state_mutex){0};
    std::deque<std::vector<uint8_t>> m_free_prefixes GUARDED_BY(m_state_mutex);
    std::deque<QuarantinedPrefix> m_quarantined_prefixes GUARDED_BY(m_state_mutex);
    uint32_t m_next_job_id GUARDED_BY(m_state_mutex){1};
    uint32_t m_active_job_id GUARDED_BY(m_state_mutex){0};
    std::map<uint32_t, std::shared_ptr<CachedJob>> m_jobs GUARDED_BY(m_state_mutex);
    uint256 m_seen_tip GUARDED_BY(m_state_mutex);
    std::set<uint256> m_seen_shares GUARDED_BY(m_state_mutex);
    std::deque<uint256> m_seen_shares_fifo GUARDED_BY(m_state_mutex);
    std::map<std::tuple<uint32_t, uint32_t, uint256>, bool> m_preval_cache GUARDED_BY(m_state_mutex);
    std::map<const void*, uint32_t> m_session_weight_needs GUARDED_BY(m_state_mutex);
    std::set<std::shared_ptr<Session>> m_sessions GUARDED_BY(m_state_mutex);

    bool m_interrupt_job_wait{false};
    std::thread m_job_thread;
    std::thread m_accept_thread;

    struct ClientThread {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };
    Mutex m_threads_mutex;
    std::vector<ClientThread> m_client_threads GUARDED_BY(m_threads_mutex);

    Impl(NodeContext& node, StratumOptions options)
        : m_node(node),
          m_options(std::move(options)),
          m_server_agent(strprintf("BitcoinCore/%s", FormatFullVersion())),
          m_template_graffiti(m_options.template_graffiti.begin(), m_options.template_graffiti.end())
    {
        const auto now_secs{TicksSinceEpoch<std::chrono::seconds>(SystemClock::now())};
        if (now_secs > 0) {
            LOCK(m_state_mutex);
            m_next_job_id = static_cast<uint32_t>(now_secs);
        }
    }

    ChainstateManager& chainman() { return *Assert(m_node.chainman); }
    KernelNotifications& notifications() { return *Assert(m_node.notifications); }

    std::optional<std::vector<uint8_t>> AllocatePrefix() EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        if (!m_free_prefixes.empty()) {
            auto prefix{std::move(m_free_prefixes.front())};
            m_free_prefixes.pop_front();
            return prefix;
        }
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

    void ReleasePrefix(std::vector<uint8_t> prefix, bool quarantine) EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        if (quarantine) {
            m_quarantined_prefixes.push_back(QuarantinedPrefix{std::move(prefix), SteadyClock::now() + m_job_retention});
        } else {
            m_free_prefixes.push_back(std::move(prefix));
        }
    }

    void UpdateSessionWeightNeed(const void* key, uint32_t need) EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        m_session_weight_needs[key] = std::min<uint32_t>(need, MAX_COINBASE_WEIGHT_NEED);
    }

    void RemoveSessionWeightNeed(const void* key) EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        m_session_weight_needs.erase(key);
    }

    size_t ComputeEffectiveReservedWeight(size_t default_reserve, size_t max_block_weight) EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        uint32_t max_need{0};
        for (const auto& [_, need] : m_session_weight_needs) {
            max_need = std::max(max_need, need);
        }
        const size_t floor_reserve{std::min(
            std::max<size_t>(std::max<size_t>(default_reserve, MINIMUM_BLOCK_RESERVED_WEIGHT),
                             m_configured_payout_floor_wu),
            max_block_weight)};
        if (max_need == 0) {
            return floor_reserve;
        }
        const size_t desired{static_cast<size_t>(max_need) + HEADER_AND_MAX_TXCOUNT_WEIGHT};
        return std::clamp(desired, floor_reserve, max_block_weight);
    }

    std::shared_ptr<CachedJob> GetJobById(uint32_t job_id) EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        auto it = m_jobs.find(job_id);
        return it == m_jobs.end() ? nullptr : it->second;
    }

    std::shared_ptr<CachedJob> GetActiveJob() EXCLUSIVE_LOCKS_REQUIRED(!m_state_mutex)
    {
        LOCK(m_state_mutex);
        auto it = m_jobs.find(m_active_job_id);
        return it == m_jobs.end() ? nullptr : it->second;
    }

    void BroadcastJob(const std::shared_ptr<CachedJob>& cached)
    {
        if (!cached || !cached->wire_frame || cached->wire_frame->empty()) return;
        std::vector<std::shared_ptr<Session>> targets;
        {
            LOCK(m_state_mutex);
            targets.reserve(m_sessions.size());
            for (const auto& s : m_sessions) {
                if (s->registered) targets.push_back(s);
            }
        }
        for (const auto& s : targets) {
            s->SendJobFrame(cached->job_id, *cached->wire_frame);
        }
    }

    std::shared_ptr<CachedJob> RegisterAndBroadcastJob(std::unique_ptr<CBlockTemplate> block_template,
                                                       const BlockCreateOptions& create_options)
    {
        auto cached{std::make_shared<CachedJob>()};
        cached->created_at = SteadyClock::now();

        const CBlock& block{block_template->block};
        const CoinbaseTx& cb{block_template->m_coinbase_tx};

        cached->version_rolling_mask = m_options.version_mask;
        // Open Mode scriptSigHead = BIP 34 height push || sigop wrapper ("SL\xff")
        cached->script_sig_head.assign(cb.script_sig_prefix.begin(), cb.script_sig_prefix.end());
        cached->script_sig_head.insert(cached->script_sig_head.end(), OPEN_MODE_SIGOP_WRAPPER.begin(), OPEN_MODE_SIGOP_WRAPPER.end());
        cached->template_graffiti = m_template_graffiti;

        const uint64_t total_sats{cb.block_reward_remaining > 0 ? static_cast<uint64_t>(cb.block_reward_remaining) : 0};

        // Build template_outputs: server-managed payouts first, then required_outputs (keeping witness commitment last)
        uint64_t template_vout_value_sum{0};
        if (!m_payout_rules.empty() && total_sats > 0) {
            for (const PayoutRule& rule : m_payout_rules) {
                const uint64_t share{static_cast<uint64_t>((static_cast<__uint128_t>(total_sats) * rule.ppm) / PPM_SCALE)};
                if (share > 0) {
                    cached->template_outputs.emplace_back(static_cast<CAmount>(share), rule.script_pubkey);
                    template_vout_value_sum += share;
                }
            }
            // If configured payouts sum to 100%, assign any rounding dust to the first payout so unallocatedSats == 0
            if (m_total_payout_ppm == PPM_SCALE && template_vout_value_sum < total_sats && !cached->template_outputs.empty()) {
                const uint64_t remainder{total_sats - template_vout_value_sum};
                cached->template_outputs.front().nValue += static_cast<CAmount>(remainder);
                template_vout_value_sum += remainder;
            }
        }
        for (const CTxOut& txout : cb.required_outputs) {
            cached->template_outputs.push_back(txout);
            if (txout.nValue > 0) {
                template_vout_value_sum += static_cast<uint64_t>(txout.nValue);
            }
        }
        // Serialize template_outputs verbatim (may be empty on pre-SegWit chains, spec v0.4.0)
        DataStream vout_stream;
        for (const CTxOut& txout : cached->template_outputs) {
            vout_stream << txout;
        }
        const uint16_t template_vout_count{static_cast<uint16_t>(cached->template_outputs.size())};

        // Merkle path: contiguous 32-byte sibling hashes in internal SHA256d order
        const std::vector<uint256> merkle_branch{TransactionMerklePath(block, 0)};
        cached->merkle_path.reserve(merkle_branch.size() * 32);
        for (const uint256& h : merkle_branch) {
            cached->merkle_path.insert(cached->merkle_path.end(), h.begin(), h.end());
        }

        cached->unallocated_sats = total_sats >= template_vout_value_sum ? (total_sats - template_vout_value_sum) : 0;
        const uint16_t tx_count{static_cast<uint16_t>(block.vtx.size())};

        // Compute exact base coinbase weight (including BIP 141 witness reserved value and server payouts)
        std::vector<uint8_t> base_scriptsig{cached->script_sig_head};
        base_scriptsig.insert(base_scriptsig.end(), cached->template_graffiti.begin(), cached->template_graffiti.end());
        const CMutableTransaction base_cb{BuildCoinbaseTx(cb, base_scriptsig, cached->template_outputs)};

        cached->base_coinbase_weight = static_cast<size_t>(GetTransactionWeight(CTransaction(base_cb)));
        cached->reserved_weight = create_options.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT);
        cached->reserved_sigops = create_options.coinbase_output_max_additional_sigops;

        // Use HEADER_AND_MAX_TXCOUNT_WEIGHT (332 WU) consistently in both budget and ceiling checks (Section 4.3).
        const size_t base_overhead{HEADER_AND_MAX_TXCOUNT_WEIGHT + cached->base_coinbase_weight};
        cached->coinbase_weight_budget = cached->reserved_weight > base_overhead
                                             ? static_cast<uint32_t>(cached->reserved_weight - base_overhead)
                                             : 0;

        const size_t static_scriptsig_plus_max_en{
            cached->script_sig_head.size() + MAX_MINER_EXTRANONCE_LEN + cached->template_graffiti.size()};
        const size_t graffiti_headroom{static_scriptsig_plus_max_en < MAX_SCRIPTSIG_LEN
                                           ? (MAX_SCRIPTSIG_LEN - static_scriptsig_plus_max_en)
                                           : 0};
        cached->graffiti_budget = static_cast<uint8_t>(std::min(DEFAULT_MAX_GRAFFITI_BUDGET, graffiti_headroom));

        const uint256 prev_hash{block.hashPrevBlock};
        cached->block_template = std::shared_ptr<CBlockTemplate>(std::move(block_template));

        {
            LOCK(m_job_publish_mutex);
            const auto current_tip{GetTip(chainman())};
            if (!current_tip || current_tip->hash != prev_hash) {
                return GetActiveJob();
            }
            const BlockCreateOptions fresh_opts{MakeCreateOptions()};
            const size_t required_reserve{fresh_opts.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT)};
            if (cached->reserved_weight < required_reserve) {
                return GetActiveJob();
            }
            const uint32_t tip_height{static_cast<uint32_t>(current_tip->height + 1)};
            cached->height = tip_height;

            LOCK(m_state_mutex);
            uint32_t assigned_id{m_next_job_id++};
            if (assigned_id == 0) assigned_id = m_next_job_id++;
            cached->job_id = assigned_id;

            // Serialize MiningJob directly into a single-segment unpacked frame,
            // preserving Segment 0 blob order (Section 1.1): scriptSig slices before templateVouts, merklePath after.
            const size_t est_bytes{512 + cached->script_sig_head.size() + cached->template_graffiti.size() +
                                   vout_stream.size() + cached->merkle_path.size() + 32};
            const uint32_t initial_words{static_cast<uint32_t>(
                std::max<size_t>(1024, (est_bytes / sizeof(capnp::word)) + 128))};
            capnp::MallocMessageBuilder builder(initial_words);
            auto j{builder.initRoot<stratum::capnp::StratumMessage>().initMiningJob()};
            j.setJobId(assigned_id);
            j.setVersionRollingMask(cached->version_rolling_mask);
            j.setCoinbaseVersion(cb.version);
            j.setCoinbaseSequence(cb.sequence);
            j.setCoinbaseLockTime(cb.lock_time);
            j.setTemplateVoutCount(template_vout_count);
            j.setVersion(static_cast<uint32_t>(block.nVersion));
            j.setNtime(block.nTime);
            j.setNbits(block.nBits);
            j.setHeight(tip_height);
            j.setTotalSats(total_sats);
            j.setUnallocatedSats(cached->unallocated_sats);
            j.setTxCount(tx_count);
            j.setCoinbaseWeightBudget(cached->coinbase_weight_budget);
            j.setGraffitiBudget(cached->graffiti_budget);
            j.setScriptSigLen(0); // Open Mode

            if (!cached->script_sig_head.empty()) {
                j.setScriptSigHead(kj::arrayPtr(cached->script_sig_head.data(), cached->script_sig_head.size()));
            }
            if (!cached->template_graffiti.empty()) {
                j.setTemplateGraffiti(kj::arrayPtr(cached->template_graffiti.data(), cached->template_graffiti.size()));
            }
            j.setPrevHash(kj::arrayPtr(prev_hash.data(), prev_hash.size()));
            if (!vout_stream.empty()) {
                j.setTemplateVouts(kj::arrayPtr(reinterpret_cast<const kj::byte*>(vout_stream.data()), vout_stream.size()));
            }
            if (!cached->merkle_path.empty()) {
                j.setMerklePath(kj::arrayPtr(cached->merkle_path.data(), cached->merkle_path.size()));
            }
            cached->wire_frame = std::make_shared<const std::vector<uint8_t>>(SerializeSingleSegment(builder));

            if (m_seen_tip != prev_hash) {
                m_seen_tip = prev_hash;
                m_seen_shares.clear();
                m_seen_shares_fifo.clear();
            }

            m_jobs.emplace(assigned_id, cached);
            m_active_job_id = assigned_id;

            auto evict_job_preval = [&](uint32_t evicted_id) EXCLUSIVE_LOCKS_REQUIRED(m_state_mutex) {
                for (auto pit = m_preval_cache.lower_bound({evicted_id, 0U, uint256::ZERO});
                     pit != m_preval_cache.end() && std::get<0>(pit->first) == evicted_id;) {
                    pit = m_preval_cache.erase(pit);
                }
            };

            const auto cutoff{cached->created_at - m_job_retention};
            for (auto it = m_jobs.begin(); it != m_jobs.end();) {
                if (it->first != m_active_job_id && it->second->created_at < cutoff) {
                    const uint32_t evicted_id{it->first};
                    it = m_jobs.erase(it);
                    evict_job_preval(evicted_id);
                } else {
                    ++it;
                }
            }
            while (m_jobs.size() > MAX_CACHED_JOBS) {
                auto oldest = m_jobs.end();
                for (auto it = m_jobs.begin(); it != m_jobs.end(); ++it) {
                    if (it->first == m_active_job_id) continue;
                    if (oldest == m_jobs.end() || it->second->created_at < oldest->second->created_at) {
                        oldest = it;
                    }
                }
                if (oldest == m_jobs.end()) break;
                const uint32_t evicted_id{oldest->first};
                m_jobs.erase(oldest);
                evict_job_preval(evicted_id);
            }
        }

        BroadcastJob(cached);
        return cached;
    }

    BlockCreateOptions MakeCreateOptions()
    {
        BlockCreateOptions create_options{MergeMiningOptions({}, m_node.mining_args)};
        create_options.test_block_validity = false;
        const size_t max_weight{create_options.block_max_weight.value_or(DEFAULT_BLOCK_MAX_WEIGHT)};
        const size_t ceiling{std::min<size_t>(m_options.max_reserved_weight, max_weight)};
        const size_t default_reserve{std::min<size_t>(
            create_options.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT), ceiling)};
        const size_t effective_reserve{ComputeEffectiveReservedWeight(default_reserve, ceiling)};
        create_options.block_reserved_weight = effective_reserve;
        create_options.coinbase_output_max_additional_sigops = std::max(
            create_options.coinbase_output_max_additional_sigops,
            DeriveCoinbaseSigopsReserve(effective_reserve));
        return create_options;
    }

    std::shared_ptr<CachedJob> BuildAndBroadcastJob()
    {
        if (!GetTip(chainman())) return nullptr;
        const BlockCreateOptions create_options{MakeCreateOptions()};
        auto block_template{BlockAssembler{chainman().ActiveChainstate(), m_node.mempool.get(), create_options}.CreateNewBlock()};
        if (!block_template) return nullptr;
        return RegisterAndBroadcastJob(std::move(block_template), create_options);
    }

    void JobWatcherLoop()
    {
        util::ThreadRename("stratum-jobs");

        MillisecondsDouble max_timeout{MillisecondsDouble::max()};
        std::optional<BlockRef> maybe_tip{WaitTipChanged(chainman(), notifications(), uint256::ZERO,
                                                         max_timeout, m_interrupt_job_wait)};
        if (!maybe_tip || m_stop.load()) return;

        if (m_options.wait_for_ibd) {
            while (!m_stop.load() && chainman().IsInitialBlockDownload()) {
                MillisecondsDouble one_sec{1000};
                maybe_tip = WaitTipChanged(chainman(), notifications(), maybe_tip->hash, one_sec, m_interrupt_job_wait);
                if (!maybe_tip || chainman().m_interrupt || m_stop.load()) return;
            }
            if (!CooldownIfHeadersAhead(chainman(), notifications(), *maybe_tip, m_interrupt_job_wait)) {
                return;
            }
        }

        auto active{BuildAndBroadcastJob()};
        while (!m_stop.load()) {
            if (!active) {
                active = BuildAndBroadcastJob();
                if (!active) {
                    std::this_thread::sleep_for(std::chrono::milliseconds{200});
                    continue;
                }
            }

            BlockWaitOptions wait_opts;
            wait_opts.timeout = MillisecondsDouble{static_cast<double>(m_options.template_interval_secs) * 1000.0};
            wait_opts.fee_threshold = m_options.fee_threshold > 0 ? m_options.fee_threshold : MAX_MONEY;

            const BlockCreateOptions next_opts{MakeCreateOptions()};
            auto template_copy{std::make_unique<CBlockTemplate>(*active->block_template)};
            auto next_template{WaitAndCreateNewBlock(chainman(),
                                                     notifications(),
                                                     m_node.mempool.get(),
                                                     template_copy,
                                                     wait_opts,
                                                     next_opts,
                                                     m_interrupt_job_wait)};
            if (m_stop.load()) break;
            if (next_template) {
                const BlockCreateOptions fresh_opts{MakeCreateOptions()};
                if (fresh_opts.block_reserved_weight > next_opts.block_reserved_weight) {
                    active = BuildAndBroadcastJob();
                } else {
                    active = RegisterAndBroadcastJob(std::move(next_template), next_opts);
                }
            } else {
                // Check if a reserve-driven rebuild replaced active while we waited,
                // otherwise perform a periodic watchdog refresh to keep ntime fresh.
                if (auto latest = GetActiveJob(); latest && latest->job_id != active->job_id) {
                    active = std::move(latest);
                } else if ((SteadyClock::now() - active->created_at) >= std::chrono::seconds{m_options.template_interval_secs}) {
                    if (auto refreshed = BuildAndBroadcastJob()) {
                        active = std::move(refreshed);
                    }
                }
            }
        }
    }

    std::optional<std::vector<uint8_t>> MaybeRetarget(Session& session,
                                                      const uint256& network_target,
                                                      const arith_uint256& share_hash_arith)
    {
        LOCK(session.m_target_mutex);
        const auto now{SteadyClock::now()};
        session.m_last_share_at = now;
        ++session.m_accepted_shares;
        session.m_share_times.push_back(now);
        while (session.m_share_times.size() > VARDIFF_WINDOW_SHARES) {
            session.m_share_times.pop_front();
        }
        if (share_hash_arith > session.m_window_max_hash) {
            session.m_window_max_hash = share_hash_arith;
        }
        if (session.m_share_times.size() < VARDIFF_MIN_SHARES) return std::nullopt;

        const auto elapsed_ms{std::chrono::duration_cast<std::chrono::milliseconds>(
                                  session.m_share_times.back() - session.m_share_times.front())
                                  .count()};
        const int64_t avg_ms{elapsed_ms / static_cast<int64_t>(session.m_share_times.size() - 1)};
        const bool fast_burst{avg_ms < VARDIFF_FLOOR_INTERVAL_MS};
        const bool cooldown_ok{(now - session.m_last_retarget) >= VARDIFF_RETARGET_COOLDOWN};
        if (!fast_burst && !cooldown_ok) return std::nullopt;

        const auto& current{session.m_targets.back()};
        auto next_target{ComputeNextVardiffTarget(current.target, network_target, avg_ms)};

        // Unbiased Pareto floor estimator for filtering intermediaries (nominalHashRate == 0,
        // BIP Section 6.1): E[min(H_i)] = D_down * N / (N - 1) => T_floor = (N / (N - 1)) * max(hash_i).
        // Ramp when T_floor <= current_target / 2.5 (i.e. observed floor >= 2.5x current difficulty).
        if (session.nominal_hash_rate == 0 && session.m_window_max_hash > 0 && session.m_share_times.size() > 1) {
            const uint64_t n{static_cast<uint64_t>(session.m_share_times.size())};
            arith_uint256 floor_target{(session.m_window_max_hash / (n - 1)) * n};
            if (floor_target == 0) floor_target = arith_uint256{1};
            const arith_uint256 net_arith{UintToArith256(network_target)};
            if (floor_target < net_arith) floor_target = net_arith;

            const arith_uint256 cur_arith{UintToArith256(current.target)};
            if (floor_target <= (cur_arith / 5) * 2) {
                if (!next_target || floor_target < UintToArith256(*next_target)) {
                    if (floor_target != cur_arith) {
                        next_target = ArithToUint256(floor_target);
                    }
                }
            }
        }
        if (!next_target) return std::nullopt;

        const uint8_t next_id{session.CommitTargetLocked(*next_target, now)};
        LogDebug(BCLog::IPC, "stratum: vardiff retarget targetId=%u avg_ms=%lld\n",
                 next_id, static_cast<long long>(avg_ms));
        return BuildSetTargetFrame(*next_target, next_id);
    }

    void MaybeDroughtStepDown(Session& session)
    {
        const auto active{GetActiveJob()};
        if (!active) return;
        arith_uint256 net_target;
        net_target.SetCompact(active->block_template->block.nBits);

        std::optional<std::vector<uint8_t>> frame;
        {
            LOCK(session.m_target_mutex);
            if (session.nominal_hash_rate == 0 && session.m_accepted_shares == 0) {
                return;
            }
            const auto now{SteadyClock::now()};
            if ((now - session.m_last_share_at) < VARDIFF_DROUGHT_INTERVAL ||
                (now - session.m_last_retarget) < VARDIFF_DROUGHT_INTERVAL) {
                return;
            }
            const auto elapsed_ms{std::chrono::duration_cast<std::chrono::milliseconds>(now - session.m_last_share_at).count()};
            auto next_target{ComputeNextVardiffTarget(session.m_targets.back().target, ArithToUint256(net_target), elapsed_ms)};
            if (!next_target) return;
            frame = BuildSetTargetFrame(*next_target, session.CommitTargetLocked(*next_target, now));
        }
        if (frame) {
            session.SendFrame(*frame);
        }
    }

    bool HandleRegister(Session& session, stratum::capnp::RegisterRequest::Reader req)
    {
        const uint32_t network_magic{ReadLE32(chainman().GetParams().MessageStart().data())};
        auto reject_reg = [&](const std::string& reason) {
            session.SendFrame(BuildRegisterResponseFrame(
                stratum::capnp::RegisterStatus::REJECTED, m_options.server_identity, m_server_agent, network_magic, {}, reason));
            return false;
        };

        const auto id_txt{req.getUserIdentity()};
        if (id_txt.size() > MAX_USER_IDENTITY_BYTES) {
            return reject_reg("invalid-identity");
        }

        const auto ua_txt{req.getUserAgent()};
        const std::string logged_id{SanitizeLogString({id_txt.cStr(), id_txt.size()}, MAX_USER_IDENTITY_BYTES)};
        const std::string logged_ua{SanitizeLogString({ua_txt.cStr(), ua_txt.size()}, MAX_USER_AGENT_BYTES)};
        const uint64_t nominal_hr{req.getNominalHashRate()};

        auto prefix{AllocatePrefix()};
        if (!prefix) {
            return reject_reg("extranonce-exhausted");
        }

        session.session_extranonce = *prefix;
        session.nominal_hash_rate = nominal_hr;

        // Compute initial session target
        arith_uint256 net_target{UintToArith256(chainman().GetParams().GetConsensus().powLimit)};
        {
            LOCK(::cs_main);
            if (const CBlockIndex* tip = chainman().ActiveChain().Tip()) {
                net_target.SetCompact(tip->nBits);
            }
        }
        const uint8_t initial_target_id{nominal_hr > 0 ? uint8_t{1} : uint8_t{0}};
        const uint256 initial_target{ComputeInitialTarget(nominal_hr, net_target)};
        const auto now{SteadyClock::now()};
        {
            LOCK(session.m_target_mutex);
            session.m_targets.push_back(RetainedTarget{initial_target, initial_target_id, std::nullopt});
            session.m_last_retarget = now;
            session.m_last_share_at = now;
        }

        auto reg_frame{BuildRegisterResponseFrame(stratum::capnp::RegisterStatus::ACCEPTED,
                                                  m_options.server_identity, m_server_agent,
                                                  network_magic, *prefix, "")};
        if (!session.SendFrame(reg_frame)) return false;

        if (nominal_hr > 0) {
            auto target_frame{BuildSetTargetFrame(initial_target, initial_target_id)};
            if (!session.SendFrame(target_frame)) return false;
        }

        std::shared_ptr<CachedJob> active;
        {
            LOCK(m_state_mutex);
            session.registered = true;
            session.registered_at = SteadyClock::now();
            auto it = m_jobs.find(m_active_job_id);
            if (it != m_jobs.end()) {
                active = it->second;
            }
        }
        if (!active && !(m_options.wait_for_ibd && chainman().IsInitialBlockDownload())) {
            active = BuildAndBroadcastJob();
        }
        if (active && active->wire_frame) {
            if (!session.SendJobFrame(active->job_id, *active->wire_frame)) return false;
        }

        LogDebug(BCLog::IPC, "stratum: registered identity='%s' agent='%s' hashrate=%llu prefix_len=%zu\n",
                 logged_id, logged_ua, static_cast<unsigned long long>(nominal_hr), prefix->size());
        return true;
    }

    //! Handle SubmitShare. Returns false if the connection MUST be closed (out-of-spec wire frame).
    bool HandleSubmitShare(Session& session, stratum::capnp::SubmitShare::Reader share)
    {
        const uint8_t share_id{share.getShareId()};
        const uint32_t job_id{share.getJobId()};
        const uint32_t cb_weight_need{share.getCoinbaseWeightNeed()};

        // 1. Out-of-spec coinbaseWeightNeed (0 or > 4,000,000 WU) -> reject frame and close connection (Section 4.3 / B.1)
        if (cb_weight_need == 0 || cb_weight_need > MAX_COINBASE_WEIGHT_NEED) {
            return false;
        }

        auto send_resp = [&](stratum::capnp::ShareStatus status, const std::string& reason, bool block_found = false) {
            auto frame{BuildShareResponseFrame(share_id, job_id, status, block_found, reason)};
            return session.SendFrame(frame);
        };

        // 2. Look up job in retention cache
        const auto cached{GetJobById(job_id)};
        if (!cached) {
            return send_resp(stratum::capnp::ShareStatus::STALE, "stale-job");
        }
        {
            LOCK(m_state_mutex);
            if (cached->job_id != m_active_job_id && (SteadyClock::now() - cached->created_at) > m_job_retention) {
                return send_resp(stratum::capnp::ShareStatus::STALE, "stale-job");
            }
        }
        const CBlock& tpl_block{cached->block_template->block};
        const CoinbaseTx& tpl_cb{cached->block_template->m_coinbase_tx};
        const uint256& job_prev_hash{tpl_block.hashPrevBlock};
        const uint32_t job_version{static_cast<uint32_t>(tpl_block.nVersion)};
        const uint32_t job_ntime{tpl_block.nTime};
        const uint32_t job_nbits{tpl_block.nBits};

        // 3. Check chain tip freshness
        if (const auto tip = GetTip(chainman()); !tip || tip->hash != job_prev_hash) {
            return send_resp(stratum::capnp::ShareStatus::STALE, "stale-prevhash");
        }

        // 4. Timestamp policy (Section 2.2)
        const uint32_t share_ntime{share.getNtime()};
        if (share_ntime < job_ntime) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "time-too-old");
        }
        const int64_t now_secs{TicksSinceEpoch<std::chrono::seconds>(NodeClock::now())};
        if (static_cast<int64_t>(share_ntime) > now_secs + MAX_FUTURE_SHARE_TIME_SECS) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "time-too-new");
        }

        // 5. Version rolling mask (Section 2.4)
        const uint32_t share_version{share.getVersion()};
        if (((share_version ^ job_version) & ~cached->version_rolling_mask) != 0) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "invalid-version-mask");
        }

        // 6. Extranonce bounds & session prefix check (Section 4.1 / 4.2)
        const auto en_data{share.getMinerExtranonce()};
        if (en_data.size() == 0 ||
            en_data.size() > MAX_MINER_EXTRANONCE_LEN ||
            en_data.size() < session.session_extranonce.size() ||
            !std::equal(session.session_extranonce.begin(), session.session_extranonce.end(), en_data.begin())) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "invalid-extranonce-prefix");
        }

        // 7. Graffiti budget (Section 4.1)
        const auto graf_data{share.getMinerGraffiti()};
        if (graf_data.size() > cached->graffiti_budget) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "graffiti-budget-exceeded");
        }

        // 8. Total scriptSig length bounds (Section 4.1, Open Mode)
        const size_t total_scriptsig_len{
            cached->script_sig_head.size() +
            en_data.size() +
            cached->template_graffiti.size() +
            graf_data.size()};
        if (total_scriptsig_len < MIN_SCRIPTSIG_LEN || total_scriptsig_len > MAX_SCRIPTSIG_LEN) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "invalid-scriptsig-length");
        }

        // 9. Parse & validate minerVouts (Section 4.3 / Appendix B)
        const uint16_t miner_vout_count{share.getMinerVoutCount()};
        const auto mvouts_data{share.getMinerVouts()};
        if (miner_vout_count == 0 && mvouts_data.size() > 0) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "unexpected-miner-vouts");
        }

        std::vector<CTxOut> miner_txouts;
        miner_txouts.reserve(miner_vout_count);
        uint64_t miner_value_sum{0};
        if (miner_vout_count > 0) {
            const CFeeRate dust_relay_fee{DUST_RELAY_TX_FEE};
            SpanReader reader{std::as_bytes(std::span{mvouts_data.begin(), mvouts_data.size()})};
            for (uint16_t i = 0; i < miner_vout_count; ++i) {
                CTxOut txout;
                try {
                    reader >> txout;
                } catch (const std::exception&) {
                    return send_resp(stratum::capnp::ShareStatus::REJECTED, "malformed-payout-output");
                }
                if (txout.scriptPubKey.empty()) {
                    return send_resp(stratum::capnp::ShareStatus::REJECTED, "script0-prohibited");
                }
                if (txout.nValue < 0 || !MoneyRange(txout.nValue)) {
                    return send_resp(stratum::capnp::ShareStatus::REJECTED, "malformed-payout-output");
                }
                if (txout.scriptPubKey[0] == OP_RETURN) {
                    if (txout.nValue != 0) {
                        return send_resp(stratum::capnp::ShareStatus::REJECTED, "dust-output");
                    }
                    if (!txout.scriptPubKey.IsPushOnly(txout.scriptPubKey.begin() + 1)) {
                        return send_resp(stratum::capnp::ShareStatus::REJECTED, "malformed-payout-script");
                    }
                } else if (IsDust(txout, dust_relay_fee)) {
                    return send_resp(stratum::capnp::ShareStatus::REJECTED, "dust-output");
                }
                const uint64_t val{static_cast<uint64_t>(txout.nValue)};
                if (val > cached->unallocated_sats || miner_value_sum > cached->unallocated_sats - val) {
                    return send_resp(stratum::capnp::ShareStatus::REJECTED, "reward-overclaim");
                }
                miner_value_sum += val;
                miner_txouts.push_back(std::move(txout));
            }
            if (!reader.empty()) {
                return send_resp(stratum::capnp::ShareStatus::REJECTED, "payout-output-size-mismatch");
            }
        }
        if (miner_txouts.empty() && cached->template_outputs.empty()) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "empty-coinbase-vouts");
        }
        if (!m_options.allow_unallocated && miner_value_sum < cached->unallocated_sats) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "unallocated-funds-prohibited");
        }

        // 10. Assemble candidate coinbase transaction (Section 3.1 & 3.2)
        std::vector<uint8_t> script_sig;
        script_sig.reserve(total_scriptsig_len);
        script_sig.insert(script_sig.end(), cached->script_sig_head.begin(), cached->script_sig_head.end());
        script_sig.insert(script_sig.end(), en_data.begin(), en_data.end());
        script_sig.insert(script_sig.end(), cached->template_graffiti.begin(), cached->template_graffiti.end());
        script_sig.insert(script_sig.end(), graf_data.begin(), graf_data.end());

        miner_txouts.insert(miner_txouts.end(), cached->template_outputs.begin(), cached->template_outputs.end());
        CTransactionRef coinbase_ref{MakeTransactionRef(BuildCoinbaseTx(tpl_cb, script_sig, std::move(miner_txouts)))};

        // 11. Derive Merkle root & 80-byte block header hash (Section 3.4 & 3.5)
        uint256 merkle_root{coinbase_ref->GetHash().ToUint256()};
        for (size_t off = 0; off + 32 <= cached->merkle_path.size(); off += 32) {
            merkle_root = Hash(merkle_root, uint256{std::span<const uint8_t>{cached->merkle_path.data() + off, 32}});
        }

        const uint32_t share_nonce{share.getNonce()};
        CBlockHeader header;
        header.nVersion = static_cast<int32_t>(share_version);
        header.hashPrevBlock = job_prev_hash;
        header.hashMerkleRoot = merkle_root;
        header.nTime = share_ntime;
        header.nBits = job_nbits;
        header.nNonce = share_nonce;

        const uint256 header_hash{header.GetHash()};
        const arith_uint256 header_arith{UintToArith256(header_hash)};
        arith_uint256 network_target;
        network_target.SetCompact(job_nbits);
        const bool meets_network{header_arith <= network_target};
        const uint8_t share_target_id{share.getTargetId()};

        auto maybe_rebuild_for_reserve = [&]() {
            if (auto active = GetActiveJob()) {
                const BlockCreateOptions check_opts{MakeCreateOptions()};
                if (check_opts.block_reserved_weight.value_or(DEFAULT_BLOCK_RESERVED_WEIGHT) > active->reserved_weight) {
                    BuildAndBroadcastJob();
                }
            }
        };

        // 12. Exact coinbase weight & ceiling verification (Section 4.3, consistent 332 WU overhead)
        const size_t cb_weight{static_cast<size_t>(GetTransactionWeight(*coinbase_ref))};
        const size_t cb_ceiling{cached->reserved_weight > HEADER_AND_MAX_TXCOUNT_WEIGHT
                                    ? (cached->reserved_weight - HEADER_AND_MAX_TXCOUNT_WEIGHT)
                                    : 0};
        if (cb_weight > cb_ceiling || cb_weight > cached->base_coinbase_weight + cached->coinbase_weight_budget) {
            // Even when rejecting for weight, if PoW is valid, record the observed need so the next template expands.
            bool pow_valid{meets_network};
            if (!pow_valid) {
                LOCK(session.m_target_mutex);
                if (auto it = session.FindTargetLocked(share_target_id); it != session.m_targets.end()) {
                    pow_valid = (header_arith <= std::max(UintToArith256(it->target), network_target));
                }
            }
            if (pow_valid) {
                const uint32_t observed_need{static_cast<uint32_t>(
                    std::min<size_t>(std::max<size_t>(cb_weight_need, cb_weight), MAX_COINBASE_WEIGHT_NEED))};
                UpdateSessionWeightNeed(&session, observed_need);
            }
            const bool sent{send_resp(stratum::capnp::ShareStatus::REJECTED, "coinbase-weight-exceeded")};
            if (sent && pow_valid) maybe_rebuild_for_reserve();
            return sent;
        }

        // 13. Legacy sigops check (Security Considerations 3)
        if (static_cast<int64_t>(GetLegacySigOpCount(*coinbase_ref)) * WITNESS_SCALE_FACTOR >
            static_cast<int64_t>(cached->reserved_sigops)) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "coinbase-sigops-exceeded");
        }

        // 14. Target lookup, PoW check, backstop eviction, and target purging (Section 5)
        {
            LOCK(session.m_target_mutex);
            const auto now{SteadyClock::now()};
            while (session.m_targets.size() > 1 &&
                   session.m_targets.front().superseded_at.has_value() &&
                   (now - *session.m_targets.front().superseded_at) > TARGET_EVICTION_AGE) {
                session.m_targets.pop_front();
            }
            if (auto it = session.FindTargetLocked(share_target_id); it == session.m_targets.end()) {
                if (!meets_network) {
                    return send_resp(stratum::capnp::ShareStatus::STALE, "stale-target");
                }
            } else {
                if (!meets_network && header_arith > std::max(UintToArith256(it->target), network_target)) {
                    return send_resp(stratum::capnp::ShareStatus::REJECTED, "low-difficulty");
                }
                session.m_targets.erase(session.m_targets.begin(), it);
            }
        }

        // 15. Duplicate check on active tip
        {
            LOCK(m_state_mutex);
            if (m_seen_tip == job_prev_hash && m_seen_shares.contains(header_hash)) {
                return send_resp(stratum::capnp::ShareStatus::REJECTED, "duplicate");
            }
        }

        // 16. Consensus pre-validation (cached per (job_id, ntime, miner payout scriptPubKeys))
        const uint256 payout_key{ComputePayoutScriptKey(
            std::span<const CTxOut>{coinbase_ref->vout.data(), miner_vout_count})};
        std::optional<bool> cached_valid;
        {
            LOCK(m_state_mutex);
            if (auto it = m_preval_cache.find({job_id, share_ntime, payout_key}); it != m_preval_cache.end()) {
                cached_valid = it->second;
            }
        }

        CBlock candidate_block;
        bool block_assembled{false};
        auto assemble_block = [&]() {
            if (block_assembled) return;
            candidate_block = cached->block_template->block;
            AddMerkleRootAndCoinbase(candidate_block, coinbase_ref, share_version, share_ntime, share_nonce);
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
                                              /*check_merkle_root=*/false);
            }
            cached_valid = val_state.IsValid();
            if (m_options.val_cache_size > 0) {
                LOCK(m_state_mutex);
                if (m_preval_cache.size() >= m_options.val_cache_size) {
                    m_preval_cache.erase(m_preval_cache.begin());
                }
                m_preval_cache.emplace(std::make_tuple(job_id, share_ntime, payout_key), *cached_valid);
            }
            if (!*cached_valid) {
                LogDebug(BCLog::IPC, "stratum: consensus pre-validation failed for job %u: %s\n",
                         job_id, val_state.ToString());
            }
        }

        if (!*cached_valid) {
            return send_resp(stratum::capnp::ShareStatus::REJECTED, "consensus-invalid");
        }

        // Record accepted share hash for bounded duplicate detection
        {
            LOCK(m_state_mutex);
            if (m_seen_tip == job_prev_hash) {
                if (m_seen_shares.insert(header_hash).second) {
                    m_seen_shares_fifo.push_back(header_hash);
                    while (m_seen_shares.size() > MAX_SEEN_SHARES && !m_seen_shares_fifo.empty()) {
                        m_seen_shares.erase(m_seen_shares_fifo.front());
                        m_seen_shares_fifo.pop_front();
                    }
                }
            }
        }

        // Update dynamic vardiff & dynamic coinbaseWeightNeed reservation
        auto new_target_frame{MaybeRetarget(session, ArithToUint256(network_target), header_arith)};
        const uint32_t observed_need{static_cast<uint32_t>(
            std::min<size_t>(std::max<size_t>(cb_weight_need, cb_weight), MAX_COINBASE_WEIGHT_NEED))};
        UpdateSessionWeightNeed(&session, observed_need);

        // 17. Relay winning block if it meets network nBits (Section 3.2)
        bool block_found{false};
        if (meets_network) {
            assemble_block();
            std::string submit_reason;
            std::string submit_debug;
            const bool accepted{SubmitBlock(chainman(),
                                            std::make_shared<const CBlock>(std::move(candidate_block)),
                                            submit_reason,
                                            submit_debug)};
            if (accepted) {
                LogInfo("stratum: block %s accepted for job %u\n", header_hash.GetHex(), job_id);
            } else {
                LogWarning("stratum: block %s rejected for job %u: %s (%s)\n",
                           header_hash.GetHex(), job_id, submit_reason, submit_debug);
            }
            block_found = accepted;
        }

        // Emit SetTarget immediately before ShareResponse if vardiff retargeted (Section 5)
        auto resp_frame{BuildShareResponseFrame(share_id, job_id, stratum::capnp::ShareStatus::ACCEPTED, block_found, "")};
        bool sent_ok{new_target_frame ? session.SendFrames({*new_target_frame, resp_frame})
                                      : session.SendFrame(resp_frame)};
        if (!sent_ok) return false;

        // Promptly rebuild & broadcast template if this PoW-valid share raised required reserve (Section 4.3)
        if (!block_found) {
            maybe_rebuild_for_reserve();
        }
        return true;
    }

    void RunClientSession(std::shared_ptr<Session> session, std::shared_ptr<std::atomic<bool>> done)
    {
        util::ThreadRename("stratum-client");
        std::vector<capnp::word> frame_words;
        const auto connected_at{SteadyClock::now()};

        while (!m_stop.load() && !session->IsFailed()) {
            std::chrono::milliseconds frame_timeout{FRAME_READ_TIMEOUT};
            if (!session->registered) {
                const auto elapsed{SteadyClock::now() - connected_at};
                if (elapsed >= HANDSHAKE_TIMEOUT) {
                    break;
                }
                frame_timeout = std::chrono::duration_cast<std::chrono::milliseconds>(HANDSHAKE_TIMEOUT - elapsed);
            }
            const ReadFrameResult res{ReadFrame(*session->sock, /*timeout_ms=*/250, frame_timeout, m_stop, frame_words)};
            if (res == ReadFrameResult::TIMEOUT) {
                if (!session->registered) {
                    if ((SteadyClock::now() - connected_at) > HANDSHAKE_TIMEOUT) {
                        break;
                    }
                } else {
                    MaybeDroughtStepDown(*session);
                    if (session->IsFailed()) break;
                }
                continue;
            }
            if (res == ReadFrameResult::CLOSED_OR_INVALID) {
                break;
            }

            try {
                kj::ArrayPtr<const capnp::word> words_ptr(frame_words.data(), frame_words.size());
                capnp::FlatArrayMessageReader reader(words_ptr);
                auto msg{reader.getRoot<stratum::capnp::StratumMessage>()};

                if (!session->registered) {
                    if (msg.which() != stratum::capnp::StratumMessage::REGISTER_REQUEST) {
                        break;
                    }
                    if (!HandleRegister(*session, msg.getRegisterRequest())) {
                        break;
                    }
                } else {
                    if (msg.which() != stratum::capnp::StratumMessage::SUBMIT_SHARE) {
                        // Mid-session RegisterRequest or unknown/server-only union tag -> close connection (Section 1.2 / 2.1)
                        break;
                    }
                    if (!HandleSubmitShare(*session, msg.getSubmitShare())) {
                        break;
                    }
                }
            } catch (const kj::Exception& e) {
                LogDebug(BCLog::IPC, "stratum: malformed frame, closing connection: %s\n", e.getDescription().cStr());
                break;
            }
        }

        // Cleanup session state, discard coinbaseWeightNeed, quarantine sessionExtranonce if active
        bool should_quarantine{false};
        {
            LOCK(session->m_target_mutex);
            should_quarantine = (session->m_accepted_shares > 0);
        }
        {
            LOCK(m_state_mutex);
            if (session->registered && (SteadyClock::now() - session->registered_at) >= PREFIX_QUARANTINE_MIN_AGE) {
                should_quarantine = true;
            }
            m_sessions.erase(session);
        }
        RemoveSessionWeightNeed(session.get());
        if (!session->session_extranonce.empty()) {
            ReleasePrefix(session->session_extranonce, should_quarantine);
        }
        session->CloseSocket();
        done->store(true, std::memory_order_release);
    }

    void ReapFinishedThreads() EXCLUSIVE_LOCKS_REQUIRED(!m_threads_mutex)
    {
        std::vector<std::thread> to_join;
        {
            LOCK(m_threads_mutex);
            for (auto it = m_client_threads.begin(); it != m_client_threads.end();) {
                if (it->done->load(std::memory_order_acquire)) {
                    to_join.push_back(std::move(it->thread));
                    it = m_client_threads.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
    }

    void AcceptLoop()
    {
        util::ThreadRename("stratum-accept");
        if (m_listeners.empty()) return;

        SteadyClock::time_point last_cap_warn{};
        while (!m_stop.load()) {
            ReapFinishedThreads();
            Sock::EventsPerSock events_per_sock;
            for (const auto& l : m_listeners) {
                events_per_sock.emplace(l.sock, Sock::Events{Sock::RecvEvent});
            }
            if (!m_listeners.front().sock->WaitMany(std::chrono::milliseconds{250}, events_per_sock)) {
                continue;
            }

            for (const auto& l : m_listeners) {
                const auto it{events_per_sock.find(l.sock)};
                if (it == events_per_sock.end() || !(it->second.occurred & Sock::RecvEvent)) continue;
                auto client_sock{l.sock->Accept(nullptr, nullptr)};
                if (!client_sock) continue;

                {
                    LOCK(m_state_mutex);
                    if (m_sessions.size() >= m_max_connections) {
                        const auto now{SteadyClock::now()};
                        if (last_cap_warn == SteadyClock::time_point{} || (now - last_cap_warn) >= CAP_WARN_INTERVAL) {
                            last_cap_warn = now;
                            LogWarning("stratum: connection cap (%zu) reached, rejecting incoming connection\n", m_max_connections);
                        }
                        continue;
                    }
                }

                // Bound blocking sends so a stalled client cannot stall BroadcastJob() for other miners.
                timeval snd_tv{};
                snd_tv.tv_sec = std::chrono::duration_cast<std::chrono::seconds>(CLIENT_SEND_TIMEOUT).count();
                (void)client_sock->SetSockOpt(SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));

#ifdef ENABLE_STRATUM_LOCAL_TCP
                if (!l.unix_path.has_value()) {
                    int one{1};
                    (void)client_sock->SetSockOpt(IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    (void)client_sock->SetSockOpt(SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
                }
#endif

                auto session{std::make_shared<Session>()};
                session->sock = std::move(client_sock);
                auto done{std::make_shared<std::atomic<bool>>(false)};
                {
                    LOCK(m_state_mutex);
                    m_sessions.insert(session);
                }
                try {
                    LOCK(m_threads_mutex);
                    m_client_threads.reserve(m_client_threads.size() + 1);
                    m_client_threads.push_back(ClientThread{
                        std::thread([this, session, done]() { RunClientSession(session, done); }),
                        done,
                    });
                } catch (const std::exception& e) {
                    LogWarning("stratum: failed to spawn client thread: %s\n", e.what());
                    {
                        LOCK(m_state_mutex);
                        m_sessions.erase(session);
                    }
                    session->CloseSocket();
                    continue;
                }
            }
        }
    }

    bool Start(std::string& error)
    {
        if (m_options.template_graffiti.size() > MAX_TEMPLATE_GRAFFITI_BYTES) {
            error = strprintf("-stratumgraffiti exceeds maximum length of %zu bytes", MAX_TEMPLATE_GRAFFITI_BYTES);
            return false;
        }
        if ((m_options.version_mask & static_cast<uint32_t>(VERSIONBITS_TOP_MASK)) != 0) {
            error = strprintf("-stratumversionmask (0x%08x) must not set BIP 9 top bits (29..31)", m_options.version_mask);
            return false;
        }
        if (m_options.template_interval_secs < MIN_TEMPLATE_INTERVAL_SECS ||
            m_options.template_interval_secs > MAX_TEMPLATE_INTERVAL_SECS) {
            error = strprintf("-stratumtemplateinterval (%u) must be between %u and %u seconds",
                              m_options.template_interval_secs, MIN_TEMPLATE_INTERVAL_SECS, MAX_TEMPLATE_INTERVAL_SECS);
            return false;
        }
        if (m_options.fee_threshold < 0) {
            error = "-stratumfeethreshold must be non-negative";
            return false;
        }
        const BlockCreateOptions node_opts{MergeMiningOptions({}, m_node.mining_args)};
        const uint64_t node_max_weight{node_opts.block_max_weight.value_or(DEFAULT_BLOCK_MAX_WEIGHT)};
        if (m_options.max_reserved_weight < MINIMUM_BLOCK_RESERVED_WEIGHT ||
            m_options.max_reserved_weight > node_max_weight) {
            error = strprintf("-stratummaxreservedweight (%llu) must be between %u and %llu WU",
                              static_cast<unsigned long long>(m_options.max_reserved_weight),
                              MINIMUM_BLOCK_RESERVED_WEIGHT,
                              static_cast<unsigned long long>(node_max_weight));
            return false;
        }
        if (!ParsePayoutRules(m_options.payout_specs, m_payout_rules, error)) {
            return false;
        }
        m_total_payout_ppm = 0;
        size_t payout_bytes{0};
        for (const auto& rule : m_payout_rules) {
            m_total_payout_ppm += rule.ppm;
            payout_bytes += 8 + GetSizeOfCompactSize(rule.script_pubkey.size()) + rule.script_pubkey.size();
        }
        m_configured_payout_floor_wu = m_payout_rules.empty()
                                           ? 0
                                           : (120 + m_template_graffiti.size() + payout_bytes +
                                              GetSizeOfCompactSize(m_payout_rules.size() + 2)) *
                                                     WITNESS_SCALE_FACTOR +
                                                 36 + 244 + HEADER_AND_MAX_TXCOUNT_WEIGHT;
        const size_t effective_ceiling{std::min<size_t>(m_options.max_reserved_weight, node_max_weight)};
        if (m_configured_payout_floor_wu > effective_ceiling) {
            error = strprintf("Configured -stratumpayout outputs require %zu WU, exceeding -stratummaxreservedweight ceiling (%zu WU)",
                              m_configured_payout_floor_wu, effective_ceiling);
            return false;
        }
        m_max_connections = ResolveMaxConnections(m_options.max_connections);
        m_job_retention = std::max(JOB_RETENTION, std::chrono::seconds{3 * m_options.template_interval_secs});

        for (const std::string& spec : m_options.bind_addresses) {
            ListenerSocket listener;
            if (spec == "unix" || spec.starts_with("unix:")) {
                const fs::path sock_path{(spec == "unix" || spec == "unix:")
                                             ? (Assert(m_node.args)->GetDataDirNet() / "stratum.sock")
                                             : fs::PathFromString(spec.substr(5))};
                if (!BindUnixSocket(sock_path, listener, error)) {
                    Stop();
                    return false;
                }
                LogInfo("Listening for Stratum Local connections on stratum-local+unix://%s\n", fs::PathToString(sock_path));
            } else {
#ifdef ENABLE_STRATUM_LOCAL_TCP
                if (!BindTcpSocket(spec, listener, error)) {
                    Stop();
                    return false;
                }
                LogInfo("Listening for Stratum Local connections on stratum-local://%s\n", spec);
#else
                error = strprintf("TCP -stratumbind ('%s') is disabled (rebuild with -DWITH_STRATUM_LOCAL_TCP=ON); use 'unix' or 'unix:/path'", spec);
                Stop();
                return false;
#endif
            }
            m_listeners.push_back(std::move(listener));
        }

        m_job_thread = std::thread([this]() { JobWatcherLoop(); });
        m_accept_thread = std::thread([this]() { AcceptLoop(); });
        return true;
    }

    void Stop()
    {
        m_stop.store(true);
        if (m_node.notifications) {
            InterruptWait(*m_node.notifications, m_interrupt_job_wait);
        }

        if (m_accept_thread.joinable()) m_accept_thread.join();
        if (m_job_thread.joinable()) m_job_thread.join();

        std::vector<ClientThread> threads;
        {
            LOCK(m_threads_mutex);
            threads.swap(m_client_threads);
        }
        for (auto& ct : threads) {
            if (ct.thread.joinable()) ct.thread.join();
        }

        for (auto& l : m_listeners) {
            l.sock.reset();
            if (l.unix_path && l.has_unix_id) {
                UnlinkOwnedUnixSocket(*l.unix_path, l.unix_dev, l.unix_ino);
            }
        }
        m_listeners.clear();
    }
};

StratumServer::StratumServer(NodeContext& node, StratumOptions options)
    : m_impl(std::make_unique<Impl>(node, std::move(options)))
{
}

StratumServer::~StratumServer()
{
    Stop();
}

bool StratumServer::Start(std::string& error)
{
    return m_impl->Start(error);
}

void StratumServer::Stop()
{
    if (m_impl) m_impl->Stop();
}

} // namespace node
