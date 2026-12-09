#ifndef SCTP_SERIALIZE_HPP
#define SCTP_SERIALIZE_HPP

#include "wire/bytes.hpp"

#include <sctp/protocol/sctp.hpp>

#include <cstdint>
#include <optional>
#include <vector>

// ---- packets ------------------------------------------------------------

// Throws std::runtime_error on a malformed packet. A partial chunk at the end
// is dropped along with anything after it; the chunks before it are kept.
SCTP_Packet deserialize_sctp_packet(const uint8_t* data, size_t len);

// Throws std::length_error for a chunk or parameter too long to encode, and
// std::invalid_argument for a SACK that cannot be encoded.
std::vector<uint8_t> serialize_sctp_packet(const SCTP_Packet& pkt);

// ---- parameters ---------------------------------------------------------

bool walk_tlvs(const uint8_t* data, size_t len, auto visit) {
    for (size_t offset = 0; offset + 4 <= len; offset += padded(read_be16(data + offset + 2))) {
        uint16_t length = read_be16(data + offset + 2);
        if (length < 4 || length > len - offset) {
            return false;
        }
        if (!visit(read_be16(data + offset), data + offset, length)) {
            break;
        }
    }
    return true;
}

void append_parameter(std::vector<uint8_t>& out, uint16_t type, const uint8_t* value, size_t len);
std::optional<std::vector<uint8_t>> find_parameter(const std::vector<uint8_t>& params, uint16_t type);
std::vector<uint32_t> find_ipv4_addresses(const std::vector<uint8_t>& params);

struct Parameter_Scan {
    std::vector<uint8_t> recognized;
    std::vector<std::vector<uint8_t>> reported;
};

Parameter_Scan scan_parameters(const init_chunk_value& chunk, Chunk_Type type);

// ---- state cookie -------------------------------------------------------

// The MAC is the last STATE_COOKIE_MAC_SIZE bytes, so a caller can sign the
// rest and write the digest into the tail.
std::vector<uint8_t> serialize_state_cookie(const State_Cookie& cookie);
std::optional<State_Cookie> deserialize_state_cookie(const std::vector<uint8_t>& data);

#endif
