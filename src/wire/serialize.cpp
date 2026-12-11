#include "wire/serialize.hpp"

#include "wire/checksum.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <stdexcept>
#include <utility>

// ---- TLVS ---------------------------------------------------------------

namespace {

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

    // The length of a whole TLV or chunk copied into a cause, which may or may not carry its padding.
    std::optional<uint16_t> embedded_length(const uint8_t* data, size_t size) {
        if (size < 4) { return std::nullopt; }
        uint16_t length = read_be16(data + 2);
        if (length < 4 || length > size || padded(length) < size) { return std::nullopt; }
        return length;
    }

    std::vector<uint8_t> padded_tlv(const uint8_t* tlv, uint16_t length) {
        std::vector<uint8_t> whole(tlv, tlv + length);
        whole.resize(padded(length), 0);
        return whole;
    }

    void append_parameter(std::vector<uint8_t>& out, uint16_t type, const uint8_t* value, size_t len) {
        size_t total = 4 + len;
        if (total > UINT16_MAX) { throw std::length_error("parameter too long"); }
        append_be16(out, type);
        append_be16(out, static_cast<uint16_t>(total));
        out.insert(out.end(), value, value + len);
        out.resize(out.size() + padded(total) - total, 0);
    }

    void append_parameter(std::vector<uint8_t>& out, uint16_t type, const std::vector<uint8_t>& value) {
        append_parameter(out, type, value.data(), value.size());
    }

}

// ---- PARAMETERS ---------------------------------------------------------

namespace {

    constexpr std::array KNOWN_PARAMETERS{
        PARAM_HEARTBEAT_INFO,
        PARAM_IPV4_ADDRESS,
        PARAM_IPV6_ADDRESS,
        PARAM_STATE_COOKIE,
        PARAM_UNRECOGNIZED,
        PARAM_COOKIE_PRESERVATIVE,
        PARAM_HOST_NAME_ADDRESS,
        PARAM_SUPPORTED_ADDRESS_TYPES,
    };

    constexpr std::array INIT_PARAMETERS{
        PARAM_IPV4_ADDRESS,
        PARAM_IPV6_ADDRESS,
        PARAM_COOKIE_PRESERVATIVE,
        PARAM_HOST_NAME_ADDRESS,
        PARAM_SUPPORTED_ADDRESS_TYPES,
    };

    constexpr std::array INIT_ACK_PARAMETERS{
        PARAM_STATE_COOKIE,
        PARAM_IPV4_ADDRESS,
        PARAM_IPV6_ADDRESS,
        PARAM_UNRECOGNIZED,
        PARAM_HOST_NAME_ADDRESS,
    };

    // False when the value's length is wrong for its type. A repeat of a single-valued parameter is ignored.
    bool decode_parameter(
        init_parameters& out,
        uint16_t type,
        const uint8_t* value,
        size_t size
    ) {
        switch (type) {
            case PARAM_IPV4_ADDRESS:
                if (size != 4) { return false; }
                out.ipv4_addresses.push_back(read_be32(value));
                return true;
            case PARAM_IPV6_ADDRESS: {
                if (size != 16) { return false; }
                std::array<uint8_t, 16> address;
                std::copy_n(value, 16, address.begin());
                out.ipv6_addresses.push_back(address);
                return true;
            }
            case PARAM_COOKIE_PRESERVATIVE:
                if (size != 4) { return false; }
                if (!out.cookie_preservative_ms) { out.cookie_preservative_ms = read_be32(value); }
                return true;
            case PARAM_HOST_NAME_ADDRESS:
                if (!out.host_name) { out.host_name.emplace(value, value + size); }
                return true;
            case PARAM_SUPPORTED_ADDRESS_TYPES:
                if (size % 2 != 0) { return false; }
                if (!out.supported_address_types) {
                    out.supported_address_types.emplace();
                    for (size_t i = 0; i < size; i += 2) {
                        out.supported_address_types->push_back(read_be16(value + i));
                    }
                }
                return true;
            case PARAM_STATE_COOKIE:
                if (!out.state_cookie) { out.state_cookie.emplace(value, value + size); }
                return true;
            case PARAM_UNRECOGNIZED:
                out.unrecognized_parameters.emplace_back(value, value + size);
                return true;
            default:
                return true;
        }
    }

    init_parameters deserialize_parameters(
        Chunk_Type chunk,
        const uint8_t* data,
        size_t len
    ) {
        std::span<const Param_Type> recognized = chunk == INIT ? std::span<const Param_Type>{INIT_PARAMETERS} : INIT_ACK_PARAMETERS;
        init_parameters out;
        size_t next = 0;
        bool framed = walk_tlvs(data, len, [&](uint16_t type, const uint8_t* tlv, uint16_t length) {
            next = static_cast<size_t>(tlv - data) + padded(length);
            if (!std::ranges::contains(KNOWN_PARAMETERS, type)) {
                if (type & 0x4000) { out.reported.push_back(padded_tlv(tlv, length)); }
                return (type & 0x8000) != 0;
            }
            if (!std::ranges::contains(recognized, type)) { return true; }
            if (!decode_parameter(out, type, tlv + 4, length - 4)) { out.errors.push_back({parameter_error::MALFORMED, type}); }
            return true;
        });
        if (!framed) { out.errors.push_back({parameter_error::MALFORMED, read_be16(data + next)}); }
        if (chunk == INIT_ACK && !out.state_cookie) { out.errors.push_back({parameter_error::MISSING, PARAM_STATE_COOKIE}); }
        return out;
    }

    void serialize_parameters(const init_parameters& parameters, std::vector<uint8_t>& out) {
        if (parameters.state_cookie) {
            append_parameter(out, PARAM_STATE_COOKIE, *parameters.state_cookie);
        }
        for (uint32_t address : parameters.ipv4_addresses) {
            append_parameter(out, PARAM_IPV4_ADDRESS, be32_bytes(address));
        }
        for (const std::array<uint8_t, 16>& address : parameters.ipv6_addresses) {
            append_parameter(out, PARAM_IPV6_ADDRESS, address.data(), address.size());
        }
        if (parameters.cookie_preservative_ms) {
            append_parameter(out, PARAM_COOKIE_PRESERVATIVE, be32_bytes(*parameters.cookie_preservative_ms));
        }
        if (parameters.host_name) {
            append_parameter(out, PARAM_HOST_NAME_ADDRESS, *parameters.host_name);
        }
        if (parameters.supported_address_types) {
            std::vector<uint8_t> types;
            for (uint16_t type : *parameters.supported_address_types) {
                append_be16(types, type);
            }
            append_parameter(out, PARAM_SUPPORTED_ADDRESS_TYPES, types);
        }
        for (const std::vector<uint8_t>& parameter : parameters.unrecognized_parameters) {
            append_parameter(out, PARAM_UNRECOGNIZED, parameter);
        }
    }

}

// ---- ERROR CAUSES -------------------------------------------------------

namespace {

    void serialize_cause(const error_cause& cause, std::vector<uint8_t>& out) {
        std::vector<uint8_t> info;
        switch (cause.code) {
            case CAUSE_INVALID_STREAM_ID:
                append_be16(info, static_cast<uint16_t>(cause.value));
                append_be16(info, 0);
                break;
            case CAUSE_MISSING_MANDATORY_PARAM:
                append_be32(info, static_cast<uint32_t>(cause.list.size()));
                for (uint32_t type : cause.list) {
                    append_be16(info, static_cast<uint16_t>(type));
                }
                break;
            case CAUSE_STALE_COOKIE:
            case CAUSE_NO_USER_DATA:
                append_be32(info, cause.value);
                break;
            case CAUSE_UNRESOLVABLE_ADDRESS:
                append_parameter(info, static_cast<uint16_t>(cause.value), cause.data);
                break;
            case CAUSE_UNRECOGNIZED_CHUNK: {
                size_t length = SCTP_CHUNK_HEADER_SIZE + cause.data.size();
                if (length > UINT16_MAX) { throw std::length_error("unrecognized chunk too long"); }
                append_be16(info, static_cast<uint16_t>(cause.value));
                append_be16(info, static_cast<uint16_t>(length));
                info.append_range(cause.data);
                break;
            }
            case CAUSE_RESTART_WITH_NEW_ADDRESSES:
                for (uint32_t address : cause.list) {
                    append_parameter(info, PARAM_IPV4_ADDRESS, be32_bytes(address));
                }
                break;
            default:
                info.append_range(cause.data);
                break;
        }
        append_parameter(out, cause.code, info);
    }

    std::optional<error_cause> deserialize_cause(
        uint16_t code,
        const uint8_t* info,
        size_t size
    ) {
        error_cause cause{code, 0, {}, {}};
        switch (code) {
            case CAUSE_INVALID_STREAM_ID:
                if (size != 4) { return std::nullopt; }
                cause.value = read_be16(info);                  // Stream Identifier
                return cause;
            case CAUSE_MISSING_MANDATORY_PARAM:
                if (size < 4 || size != 4 + 2 * size_t{read_be32(info)}) { return std::nullopt; }
                for (size_t i = 4; i < size; i += 2) {
                    cause.list.push_back(read_be16(info + i));  // Missing Param Type
                }
                return cause;
            case CAUSE_STALE_COOKIE:
            case CAUSE_NO_USER_DATA:
                if (size != 4) { return std::nullopt; }
                cause.value = read_be32(info);                  // Measure of Staleness (usec.), TSN value
                return cause;
            case CAUSE_UNRESOLVABLE_ADDRESS:
            case CAUSE_UNRECOGNIZED_CHUNK: {
                std::optional<uint16_t> length = embedded_length(info, size);
                if (!length) { return std::nullopt; }
                cause.value = read_be16(info);                  // parameter type, or chunk type and flags
                cause.data.assign(info + 4, info + *length);    // parameter value, or chunk value
                return cause;
            }
            case CAUSE_OUT_OF_RESOURCE:
            case CAUSE_INVALID_MANDATORY_PARAM:
            case CAUSE_COOKIE_WHILE_SHUTTING_DOWN:
                if (size != 0) { return std::nullopt; }
                return cause;
            case CAUSE_UNRECOGNIZED_PARAMS: {
                bool framed = walk_tlvs(info, size, [&](uint16_t, const uint8_t* tlv, uint16_t length) {
                    cause.data.append_range(padded_tlv(tlv, length));
                    return true;
                });
                if (!framed) { return std::nullopt; }
                return cause;
            }
            case CAUSE_RESTART_WITH_NEW_ADDRESSES: {
                bool ipv4 = true;
                bool framed = walk_tlvs(info, size, [&](uint16_t type, const uint8_t* tlv, uint16_t length) {
                    ipv4 = type == PARAM_IPV4_ADDRESS && length == 8;
                    if (ipv4) { cause.list.push_back(read_be32(tlv + 4)); }
                    return ipv4;
                });
                if (!framed || !ipv4) { return std::nullopt; }
                return cause;
            }
            default:
                cause.data.assign(info, info + size);           // Upper Layer Abort Reason, Additional Information, or any other cause's information
                return cause;
        }
    }

}

// ---- PACKETS ------------------------------------------------------------

namespace {

    sack_chunk_value deserialize_sack(const uint8_t* data, size_t len) {
        if (len < 12) { throw std::runtime_error("SACK chunk too short"); }
        size_t gaps = read_be16(data + 8);
        size_t duplicates = read_be16(data + 10);
        if (len != 12 + 4 * (gaps + duplicates)) { throw std::runtime_error("SACK chunk length disagrees with its counts"); }
        sack_chunk_value sack{
            read_be32(data),        // Cumulative TSN Ack
            read_be32(data + 4),    // Advertised Receiver Window Credit
            {},                     // Gap Ack Blocks, filled below
            {}                      // Duplicate TSNs, filled below
        };
        const uint8_t* p = data + 12;
        for (size_t i = 0; i < gaps; ++i, p += 4) {
            sack_gap_ack_block block{
                read_be16(p),       // Gap Ack Block Start
                read_be16(p + 2)    // Gap Ack Block End
            };
            if (block.start == 0 || block.end < block.start || (i > 0 && block.start <= sack.gap_ack_blocks.back().end)) { throw std::runtime_error("SACK chunk has an invalid Gap Ack Block"); }
            sack.gap_ack_blocks.push_back(block);
        }
        for (size_t i = 0; i < duplicates; ++i, p += 4) {
            sack.duplicate_tsns.push_back(read_be32(p));
        }
        return sack;
    }

    void serialize_sack(const sack_chunk_value& sack, std::vector<uint8_t>& out) {
        if (sack.gap_ack_blocks.size() > UINT16_MAX || sack.duplicate_tsns.size() > UINT16_MAX) { throw std::length_error("too many SACK entries"); }
        append_be32(out, sack.cumulative_tsn_ack);
        append_be32(out, sack.a_rwnd);
        append_be16(out, static_cast<uint16_t>(sack.gap_ack_blocks.size()));
        append_be16(out, static_cast<uint16_t>(sack.duplicate_tsns.size()));
        for (const sack_gap_ack_block& block : sack.gap_ack_blocks) {
            if (block.start == 0 || block.end < block.start) { throw std::invalid_argument("invalid Gap Ack Block"); }
            append_be16(out, block.start);
            append_be16(out, block.end);
        }
        for (uint32_t tsn : sack.duplicate_tsns) {
            append_be32(out, tsn);
        }
    }

    void serialize_heartbeat(const heartbeat_chunk_value& heartbeat, std::vector<uint8_t>& out) {
        std::vector<uint8_t> value;
        append_be32(value, static_cast<uint32_t>(heartbeat.nonce >> 32));
        append_be32(value, static_cast<uint32_t>(heartbeat.nonce));
        append_be32(value, static_cast<uint32_t>(heartbeat.sent_us >> 32));
        append_be32(value, static_cast<uint32_t>(heartbeat.sent_us));
        append_be32(value, heartbeat.address);
        append_be16(value, heartbeat.port);
        append_parameter(out, PARAM_HEARTBEAT_INFO, value);
    }

    heartbeat_chunk_value deserialize_heartbeat(const uint8_t* data) {
        return heartbeat_chunk_value{
            uint64_t{read_be32(data)} << 32 | read_be32(data + 4),      // nonce
            uint64_t{read_be32(data + 8)} << 32 | read_be32(data + 12), // sent_us
            read_be32(data + 16),                                       // address
            read_be16(data + 20)                                        // port
        };
    }

    std::optional<Chunk_Value_Type> deserialize_chunk_value(const SCTP_Chunk_Header& header, const uint8_t* data, size_t len) {
        switch (header.type) {
            case INIT:
            case INIT_ACK:
                if (len < 16) { throw std::runtime_error("INIT chunk too short"); }
                return init_chunk_value{
                    read_be32(data),            // Initiate Tag
                    read_be32(data + 4),        // Advertised Receiver Window Credit
                    read_be16(data + 8),        // Number of Outbound Streams
                    read_be16(data + 10),       // Number of Inbound Streams
                    read_be32(data + 12),       // Initial TSN
                    deserialize_parameters(header.type, data + 16, len - 16)    // Optional/Variable-Length Parameters
                };
            case DATA:
                if (len < 12) { throw std::runtime_error("DATA chunk too short"); }
                return data_chunk_value{
                    read_be32(data),            // TSN
                    read_be16(data + 4),        // Stream Identifier S
                    read_be16(data + 6),        // Stream Sequence Number n
                    read_be32(data + 8),        // Payload Protocol Identifier
                    {data + 12, data + len}     // User Data
                };
            case SACK:
                return deserialize_sack(data, len);
            case HEARTBEAT:
            case HEARTBEAT_ACK: {
                const uint8_t* info = nullptr;
                uint16_t length = 0;
                walk_tlvs(data, len, [&](uint16_t type, const uint8_t* tlv, uint16_t tlv_length) {
                    if (type == PARAM_HEARTBEAT_INFO) {
                        info = tlv + 4;
                        length = tlv_length - 4;
                    }
                    return !info;
                });
                if (!info) { throw std::runtime_error("HEARTBEAT chunk has no Heartbeat Info parameter"); }
                if (header.type == HEARTBEAT) {
                    return peer_heartbeat_chunk_value{
                        {data, data + len}      // Heartbeat Information TLV and any other TLVs
                    };
                }
                if (length != HEARTBEAT_INFO_SIZE) { return std::nullopt; }
                return deserialize_heartbeat(info);     // Sender-Specific Heartbeat Info
            }
            case ABORT:
            case OP_ERROR: {
                error_chunk_value error;
                bool ok = walk_tlvs(data, len, [&](uint16_t code, const uint8_t* cause, uint16_t length) {
                    if (std::optional<error_cause> decoded = deserialize_cause(code, cause + 4, length - 4)) {
                        error.causes.push_back(std::move(*decoded));
                    }
                    return true;
                });
                if (!ok) { throw std::runtime_error("error cause has a bad length"); }
                return error;
            }
            case SHUTDOWN:
                if (len != 4) { throw std::runtime_error("SHUTDOWN chunk has the wrong length"); }
                return shutdown_chunk_value{
                    read_be32(data)             // Cumulative TSN Ack
                };
            case COOKIE_ECHO:
                return cookie_echo_chunk_value{
                    {data, data + len}          // Cookie
                };
            case COOKIE_ACK:
            case SHUTDOWN_ACK:
            case SHUTDOWN_COMPLETE:
                return empty_chunk_value{};
            default:
                return unknown_chunk_value{
                    {data, data + len}          // Chunk Value, unparsed
                };
        }
    }

    void serialize_chunk_value(const SCTP_Chunk& chunk, std::vector<uint8_t>& out) {
        const Chunk_Value_Type& value = chunk.chunk_value;
        switch (chunk.chunk_header.type) {
            case INIT:
            case INIT_ACK: {
                const auto& init = std::get<init_chunk_value>(value);
                append_be32(out, init.initiate_tag);
                append_be32(out, init.a_rwnd);
                append_be16(out, init.out_streams);
                append_be16(out, init.in_streams);
                append_be32(out, init.initial_tsn);
                serialize_parameters(init.parameters, out);
                break;
            }
            case DATA: {
                const auto& data = std::get<data_chunk_value>(value);
                append_be32(out, data.tsn);
                append_be16(out, data.stream_identifier);
                append_be16(out, data.stream_seq_num);
                append_be32(out, data.payload_protocal);
                out.append_range(data.user_data);
                break;
            }
            case SACK:
                serialize_sack(std::get<sack_chunk_value>(value), out);
                break;
            case HEARTBEAT:
            case HEARTBEAT_ACK:
                if (const auto* ours = std::get_if<heartbeat_chunk_value>(&value)) {
                    serialize_heartbeat(*ours, out);
                } else {
                    out.append_range(std::get<peer_heartbeat_chunk_value>(value).tlvs);
                }
                break;
            case ABORT:
            case OP_ERROR:
                for (const error_cause& cause : std::get<error_chunk_value>(value).causes) {
                    serialize_cause(cause, out);
                }
                break;
            case SHUTDOWN:
                append_be32(out, std::get<shutdown_chunk_value>(value).cumulative_tsn_ack);
                break;
            case COOKIE_ECHO:
                out.append_range(std::get<cookie_echo_chunk_value>(value).cookie_data);
                break;
            case COOKIE_ACK:
            case SHUTDOWN_ACK:
            case SHUTDOWN_COMPLETE:
                (void)std::get<empty_chunk_value>(value);
                break;
            default:
                out.append_range(std::get<unknown_chunk_value>(value).body);
                break;
        }
    }

    void serialize_chunk(const SCTP_Chunk& chunk, std::vector<uint8_t>& out) {
        size_t start = out.size();
        out.resize(start + SCTP_CHUNK_HEADER_SIZE);
        serialize_chunk_value(chunk, out);
        size_t length = out.size() - start;
        if (length > UINT16_MAX) { throw std::length_error("chunk too long"); }
        out[start] = chunk.chunk_header.type;
        out[start + 1] = chunk.chunk_header.flag;
        out[start + 2] = static_cast<uint8_t>(length >> 8);
        out[start + 3] = static_cast<uint8_t>(length);
        out.resize(start + padded(length), 0);
    }

}

SCTP_Packet deserialize_sctp_packet(const uint8_t* data, size_t len) {
    if (len < SCTP_COMMON_HEADER_SIZE) { throw std::runtime_error("packet shorter than the common header"); }
    SCTP_Packet packet{
        {
            read_be16(data),                // Source Port Number
            read_be16(data + 2),            // Destination Port Number
            read_be32(data + 4),            // Verification Tag
            sctp_read_wire_checksum(data)   // Checksum
        },
        {}                                  // Chunks, filled below
    };
    
    // Fill in chunks
    for (size_t offset = SCTP_COMMON_HEADER_SIZE; len - offset >= SCTP_CHUNK_HEADER_SIZE;) {
        SCTP_Chunk_Header header{
            static_cast<Chunk_Type>(data[offset]),  // Chunk Type
            data[offset + 1],                       // Chunk Flags
            read_be16(data + offset + 2)            // Chunk Length
        };

        if (header.length < SCTP_CHUNK_HEADER_SIZE) { throw std::runtime_error("chunk length below the chunk header"); }
        if (header.length > len - offset) { break; }

        const uint8_t* body = data + offset + SCTP_CHUNK_HEADER_SIZE;
        if (std::optional<Chunk_Value_Type> value = deserialize_chunk_value(header, body, header.length - SCTP_CHUNK_HEADER_SIZE)) {
            packet.chunks.push_back({
                header,                     // Chunk Header
                std::move(*value)           // Chunk Value
            });
        }
        offset = std::min(len, offset + padded(header.length));
    }
    return packet;
}

std::vector<uint8_t> serialize_sctp_packet(const SCTP_Packet& pkt) {
    std::vector<uint8_t> out;
    append_be16(out, pkt.header.src_port);
    append_be16(out, pkt.header.des_port);
    append_be32(out, pkt.header.verification_tag);
    append_be32(out, 0);
    for (const SCTP_Chunk& chunk : pkt.chunks) {
        serialize_chunk(chunk, out);
    }
    sctp_write_wire_checksum(out.data(), calculate_sctp_checksum(out.data(), out.size()));
    return out;
}

// ---- STATE COOKIE -------------------------------------------------------

std::vector<uint8_t> serialize_state_cookie(const State_Cookie& cookie) {
    std::vector<uint8_t> out;
    out.reserve(STATE_COOKIE_SIZE + 4 * cookie.peer_addresses.size());
    out.push_back(cookie.version);
    out.push_back(cookie.secret_generation);
    append_be16(out, 0);
    append_be32(out, static_cast<uint32_t>(cookie.created_us >> 32));
    append_be32(out, static_cast<uint32_t>(cookie.created_us));
    append_be32(out, cookie.lifespan_us);
    append_be16(out, cookie.sctp_src_port);
    append_be16(out, cookie.sctp_dst_port);
    append_be32(out, cookie.peer_ipv4);
    append_be16(out, cookie.peer_udp_port);
    append_be16(out, static_cast<uint16_t>(cookie.peer_addresses.size()));
    append_be32(out, cookie.local_ver_tag);
    append_be32(out, cookie.peer_ver_tag);
    append_be32(out, cookie.local_initial_tsn);
    append_be32(out, cookie.peer_initial_tsn);
    append_be32(out, cookie.peer_a_rwnd);
    append_be16(out, cookie.local_out_streams);
    append_be16(out, cookie.local_in_streams);
    append_be16(out, cookie.peer_out_streams);
    append_be16(out, cookie.peer_in_streams);
    append_be32(out, cookie.local_tie_tag);
    append_be32(out, cookie.peer_tie_tag);
    for (uint32_t address : cookie.peer_addresses) {
        append_be32(out, address);
    }
    out.append_range(cookie.mac);
    return out;
}

std::optional<State_Cookie> deserialize_state_cookie(const std::vector<uint8_t>& data) {
    if (data.size() < STATE_COOKIE_SIZE) {
        return std::nullopt;
    }
    const uint8_t* p = data.data();
    size_t addresses = read_be16(p + 26);
    if (p[0] != STATE_COOKIE_VERSION || data.size() != STATE_COOKIE_SIZE + 4 * addresses) {
        return std::nullopt;
    }
    State_Cookie cookie{
        .version = p[0],
        .secret_generation = p[1],
        .created_us = uint64_t{read_be32(p + 4)} << 32 | read_be32(p + 8),
        .lifespan_us = read_be32(p + 12),
        .sctp_src_port = read_be16(p + 16),
        .sctp_dst_port = read_be16(p + 18),
        .peer_ipv4 = read_be32(p + 20),
        .peer_udp_port = read_be16(p + 24),
        .local_ver_tag = read_be32(p + 28),
        .peer_ver_tag = read_be32(p + 32),
        .local_initial_tsn = read_be32(p + 36),
        .peer_initial_tsn = read_be32(p + 40),
        .peer_a_rwnd = read_be32(p + 44),
        .local_out_streams = read_be16(p + 48),
        .local_in_streams = read_be16(p + 50),
        .peer_out_streams = read_be16(p + 52),
        .peer_in_streams = read_be16(p + 54),
        .local_tie_tag = read_be32(p + 56),
        .peer_tie_tag = read_be32(p + 60),
        .peer_addresses = {},
        .mac = {},
    };
    for (size_t i = 0; i < addresses; ++i) {
        cookie.peer_addresses.push_back(read_be32(p + STATE_COOKIE_BODY_SIZE + 4 * i));
    }
    std::copy_n(p + data.size() - STATE_COOKIE_MAC_SIZE, STATE_COOKIE_MAC_SIZE, cookie.mac);
    return cookie;
}
