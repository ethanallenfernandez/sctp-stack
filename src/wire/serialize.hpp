#ifndef SCTP_SERIALIZE_HPP
#define SCTP_SERIALIZE_HPP

#include "wire/bytes.hpp"

#include <sctp/protocol/sctp.hpp>

#include <cstdint>
#include <optional>
#include <vector>

// ---- PACKETS ------------------------------------------------------------

// Throws std::runtime_error on a malformed packet. A partial chunk at the end
// is dropped along with anything after it; the chunks before it are kept.
// Contents the protocol answers do not throw: a bad INIT or INIT ACK parameter
// is listed in init_parameters::errors, a cause of a known code that does not
// decode is dropped, a cause with a bad length ends its chunk's cause list, and
// a HEARTBEAT ACK that does not carry our Heartbeat Info is dropped. A HEARTBEAT
// or HEARTBEAT ACK whose parameters do not frame is malformed.
SCTP_Packet deserialize_sctp_packet(const uint8_t* data, size_t len);

// Throws std::length_error for a chunk or parameter too long to encode, and
// std::invalid_argument for a SACK that cannot be encoded.
std::vector<uint8_t> serialize_sctp_packet(const SCTP_Packet& pkt);

constexpr size_t HEARTBEAT_INFO_SIZE = 22;

// ---- STATE COOKIE -------------------------------------------------------

std::vector<uint8_t> serialize_state_cookie(const State_Cookie& cookie);
std::optional<State_Cookie> deserialize_state_cookie(const std::vector<uint8_t>& data);

#endif
