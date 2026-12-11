#ifndef SCTP_COOKIE_AUTH_HPP
#define SCTP_COOKIE_AUTH_HPP

#include <sctp/platform/compat.hpp>
#include <sctp/protocol/sctp.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

enum class Cookie_Result {
    VALID,
    INVALID,
    STALE,
};

struct Cookie_Check {
    Cookie_Result result;
    State_Cookie cookie;        // unset when INVALID
    uint32_t staleness_us;      // set only when STALE
};

class Cookie_Auth {
public:
    Cookie_Auth();

    std::vector<uint8_t> generate(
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
    );

    Cookie_Check verify(
        const std::vector<uint8_t>& cookie,
        const SCTP_Common_Header& header,
        const sockaddr_in& src,
        std::chrono::steady_clock::time_point now
    ) const;

private:
    void rotate_if_due(std::chrono::steady_clock::time_point now);
    const uint8_t* secret_for(uint8_t wanted_generation) const;

    uint8_t current[COOKIE_SECRET_SIZE];
    uint8_t previous[COOKIE_SECRET_SIZE];
    uint8_t generation{0};
    bool have_previous{false};
    std::optional<std::chrono::steady_clock::time_point> rotated_at;
};

#endif
