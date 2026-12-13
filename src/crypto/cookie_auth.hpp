#ifndef SCTP_COOKIE_AUTH_HPP
#define SCTP_COOKIE_AUTH_HPP

#include <sctp/platform/compat.hpp>
#include <sctp/protocol/sctp.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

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

    std::optional<State_Cookie> verify(
        const std::vector<uint8_t>& cookie,
        const SCTP_Common_Header& header,
        const sockaddr_in& src
    ) const;

    static std::optional<uint32_t> staleness(const State_Cookie& cookie, std::chrono::steady_clock::time_point now);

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
