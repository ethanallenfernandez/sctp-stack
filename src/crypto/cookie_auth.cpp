#include "crypto/cookie_auth.hpp"

#include "crypto/hmac.hpp"
#include "wire/serialize.hpp"

#include <algorithm>
#include <cstring>

namespace {

    // Longer than any cookie lifespan, so a cookie still inside its lifespan always has its key kept.
    constexpr std::chrono::minutes COOKIE_SECRET_ROTATION{60};
    // Ceiling on Valid.Cookie.Life plus a peer's Cookie Preservative.
    constexpr std::chrono::seconds MAX_COOKIE_LIFE{120};
    static_assert(MAX_COOKIE_LIFE < COOKIE_SECRET_ROTATION);

    uint64_t to_us(std::chrono::steady_clock::time_point time) {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(time.time_since_epoch()).count());
    }

}

Cookie_Auth::Cookie_Auth() {
    random_bytes(current, COOKIE_SECRET_SIZE);
}

void Cookie_Auth::rotate_if_due(std::chrono::steady_clock::time_point now) {
    if (!rotated_at) {
        rotated_at = now;
        return;
    }
    if (now - *rotated_at < COOKIE_SECRET_ROTATION) {
        return;
    }
    std::memcpy(previous, current, COOKIE_SECRET_SIZE);
    have_previous = true;
    random_bytes(current, COOKIE_SECRET_SIZE);
    generation++;
    rotated_at = now;
}

const uint8_t* Cookie_Auth::secret_for(uint8_t wanted_generation) const {
    if (wanted_generation == generation) {
        return current;
    }
    if (have_previous && wanted_generation == static_cast<uint8_t>(generation - 1)) {
        return previous;
    }
    return nullptr;
}

// The ports are kept as the INIT carried them, which is also how the COOKIE ECHO carries them,
// so verify compares them unswapped. The stream counts are what the INIT ACK advertises, not yet negotiated.
std::vector<uint8_t> Cookie_Auth::generate(
    const SCTP_Common_Header& header,
    const init_chunk_value& init,
    const sockaddr_in& src,
    uint32_t local_tag,
    uint32_t local_tsn,
    uint16_t local_out_streams,
    uint16_t local_in_streams,
    uint32_t local_tie_tag,
    uint32_t peer_tie_tag,
    uint32_t lifespan_increment_ms,
    const std::vector<uint32_t>& peer_addresses,
    std::chrono::steady_clock::time_point now
) {
    rotate_if_due(now);
    std::chrono::microseconds lifespan = std::min<std::chrono::microseconds>(
        sctp_parameters::VALID_COOKIE_LIFE + std::chrono::milliseconds(lifespan_increment_ms),
        MAX_COOKIE_LIFE
    );
    State_Cookie cookie{
        .version = STATE_COOKIE_VERSION,
        .secret_generation = generation,
        .created_us = to_us(now),
        .lifespan_us = static_cast<uint32_t>(lifespan.count()),
        .sctp_src_port = header.src_port,
        .sctp_dst_port = header.des_port,
        .peer_ipv4 = ntohl(src.sin_addr.s_addr),
        .peer_udp_port = ntohs(src.sin_port),
        .local_ver_tag = local_tag,
        .peer_ver_tag = init.initiate_tag,
        .local_initial_tsn = local_tsn,
        .peer_initial_tsn = init.initial_tsn,
        .peer_a_rwnd = init.a_rwnd,
        .local_out_streams = local_out_streams,
        .local_in_streams = local_in_streams,
        .peer_out_streams = init.out_streams,
        .peer_in_streams = init.in_streams,
        .local_tie_tag = local_tie_tag,
        .peer_tie_tag = peer_tie_tag,
        .peer_addresses = peer_addresses,
        .mac = {},
    };
    std::vector<uint8_t> out = serialize_state_cookie(cookie);
    size_t body_size = out.size() - STATE_COOKIE_MAC_SIZE;
    hmac_sha256(current, COOKIE_SECRET_SIZE, out.data(), body_size, out.data() + body_size);
    return out;
}

Cookie_Check Cookie_Auth::verify(
    const std::vector<uint8_t>& cookie,
    const SCTP_Common_Header& header,
    const sockaddr_in& src,
    std::chrono::steady_clock::time_point now
) const {
    std::optional<State_Cookie> opened = deserialize_state_cookie(cookie);
    if (!opened) { return {Cookie_Result::INVALID, {}, 0}; }
    const uint8_t* secret = secret_for(opened->secret_generation);
    if (!secret) { return {Cookie_Result::INVALID, {}, 0}; }

    uint8_t expected[SHA256_DIGEST_SIZE];
    size_t body_size = cookie.size() - STATE_COOKIE_MAC_SIZE;
    hmac_sha256(secret, COOKIE_SECRET_SIZE, cookie.data(), body_size, expected);
    if (!constant_time_equal(expected, cookie.data() + body_size, STATE_COOKIE_MAC_SIZE)) { return {Cookie_Result::INVALID, {}, 0}; }

    uint32_t from = ntohl(src.sin_addr.s_addr);
    bool listed = from == opened->peer_ipv4 || std::ranges::contains(opened->peer_addresses, from);
    if (opened->sctp_src_port != header.src_port || opened->sctp_dst_port != header.des_port || opened->local_ver_tag != header.verification_tag || !listed) {
        return {Cookie_Result::INVALID, {}, 0};
    }

    uint64_t now_us = to_us(now);
    if (now_us < opened->created_us) { return {Cookie_Result::STALE, std::move(*opened), 0}; }
    uint64_t age_us = now_us - opened->created_us;
    if (age_us > opened->lifespan_us) {
        uint64_t overshoot = std::min<uint64_t>(age_us - opened->lifespan_us, UINT32_MAX);
        return {Cookie_Result::STALE, std::move(*opened), static_cast<uint32_t>(overshoot)};
    }
    return {Cookie_Result::VALID, std::move(*opened), 0};
}
