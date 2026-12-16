// The State Cookie's own encoding (its contents are ours to define, RFC 9260 5.1.3).

#include "crypto/cookie_auth.hpp"
#include "wire/serialize.hpp"

#include <cstdio>
#include <numeric>
#include "support.hpp"

namespace {

    State_Cookie sample() {
        State_Cookie cookie{
            .version = STATE_COOKIE_VERSION,
            .secret_generation = 3,
            .created_us = 0x0102030405060708,
            .lifespan_us = 60'000'000,
            .sctp_src_port = 5000,
            .sctp_dst_port = 6000,
            .peer_ipv4 = 0x7F000001,
            .peer_udp_port = 9899,
            .local_ver_tag = 0xAABBCCDD,
            .peer_ver_tag = 0x11223344,
            .local_initial_tsn = 1000,
            .peer_initial_tsn = 5000,
            .peer_a_rwnd = 65535,
            .local_out_streams = 10,
            .local_in_streams = 65535,
            .peer_out_streams = 7,
            .peer_in_streams = 8,
            .local_tie_tag = 0xDEADBEEF,
            .peer_tie_tag = 0xFEEDFACE,
            .peer_addresses = {0x0A000001, 0x0A000002},
            .mac = {},
        };
        std::iota(std::begin(cookie.mac), std::end(cookie.mac), uint8_t{1});
        return cookie;
    }

    bool same(const State_Cookie& a, const State_Cookie& b) {
        return a.version == b.version && a.secret_generation == b.secret_generation && a.created_us == b.created_us
            && a.lifespan_us == b.lifespan_us && a.sctp_src_port == b.sctp_src_port && a.sctp_dst_port == b.sctp_dst_port
            && a.peer_ipv4 == b.peer_ipv4 && a.peer_udp_port == b.peer_udp_port && a.local_ver_tag == b.local_ver_tag
            && a.peer_ver_tag == b.peer_ver_tag && a.local_initial_tsn == b.local_initial_tsn
            && a.peer_initial_tsn == b.peer_initial_tsn && a.peer_a_rwnd == b.peer_a_rwnd
            && a.local_out_streams == b.local_out_streams && a.local_in_streams == b.local_in_streams
            && a.peer_out_streams == b.peer_out_streams && a.peer_in_streams == b.peer_in_streams
            && a.local_tie_tag == b.local_tie_tag && a.peer_tie_tag == b.peer_tie_tag
            && a.peer_addresses == b.peer_addresses && std::ranges::equal(a.mac, b.mac);
    }

    void test_round_trip() {
        std::printf("State Cookie encoding:\n");
        State_Cookie cookie = sample();
        std::vector<uint8_t> wire = serialize_state_cookie(cookie);
        check(wire.size() == STATE_COOKIE_SIZE + 8, "the fixed body, two addresses and the MAC");
        check(std::ranges::equal(wire.end() - STATE_COOKIE_MAC_SIZE, wire.end(), cookie.mac, cookie.mac + STATE_COOKIE_MAC_SIZE),
              "the MAC is the tail");
        std::optional<State_Cookie> back = deserialize_state_cookie(wire);
        check(back && same(*back, cookie), "every field round-trips");

        cookie.peer_addresses.clear();
        back = deserialize_state_cookie(serialize_state_cookie(cookie));
        check(back && same(*back, cookie), "a cookie listing no other addresses round-trips");
    }

    void test_rejected() {
        std::printf("State Cookie rejection:\n");
        std::vector<uint8_t> wire = serialize_state_cookie(sample());
        check(!deserialize_state_cookie({wire.begin(), wire.begin() + STATE_COOKIE_SIZE - 1}), "shorter than an empty cookie");
        check(!deserialize_state_cookie({wire.begin(), wire.end() - 4}), "length disagrees with the address count");

        std::vector<uint8_t> versioned = wire;
        versioned[0] = STATE_COOKIE_VERSION + 1;
        check(!deserialize_state_cookie(versioned), "an unknown version");
    }

    void test_staleness() {
        std::printf("State Cookie staleness (RFC 9260 5.1.5 step 3):\n");
        State_Cookie cookie = sample();
        cookie.created_us = 1'000'000'000;
        auto at = [&](int64_t offset_us) {
            return std::chrono::steady_clock::time_point{std::chrono::microseconds{static_cast<int64_t>(cookie.created_us) + offset_us}};
        };
        check(!Cookie_Auth::staleness(cookie, at(0)), "not stale when created");
        check(!Cookie_Auth::staleness(cookie, at(cookie.lifespan_us)), "not stale at the end of its lifespan");
        check(Cookie_Auth::staleness(cookie, at(cookie.lifespan_us + 1500)) == 1500u, "past its lifespan: stale by the microseconds over");
        check(!Cookie_Auth::staleness(cookie, at(-1)), "created after now: not stale");
    }

}

int main() {
    test_round_trip();
    test_rejected();
    test_staleness();
    return report();
}
