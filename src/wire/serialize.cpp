#include "wire/serialize.hpp"

#include "wire/checksum.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <stdexcept>
#include <utility>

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

    Chunk_Value_Type deserialize_chunk_value(const SCTP_Chunk_Header& header, const uint8_t* data, size_t len) {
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
                    {data + 16, data + len}     // Optional/Variable-Length Parameters
                };
            case DATA:
                if (len < 12) { throw std::runtime_error("DATA chunk too short"); }
                return data_chunk_value{
                    read_be32(data),            // TSN
                    read_be16(data + 4),        // Stream Identifier S
                    read_be16(data + 6),        // Stream Sequence Number n
                    read_be32(data + 8),        // Payload Protocol Identifier
                    {data + 12, data + len},    // User Data
                    static_cast<uint8_t>(header.flag & (DATA_FLAG_U | DATA_FLAG_B | DATA_FLAG_E))   // U, B and E bits
                };
            case SACK:
                return deserialize_sack(data, len);
            case HEARTBEAT:
            case HEARTBEAT_ACK: {
                std::optional<std::vector<uint8_t>> info = find_parameter({data, data + len}, PARAM_HEARTBEAT_INFO);
                if (!info) { throw std::runtime_error("HEARTBEAT chunk has no Heartbeat Info parameter"); }
                return heartbeat_chunk_value{
                    std::move(*info)            // Sender-Specific Heartbeat Info
                };
            }
            case ABORT:
            case OP_ERROR: {
                error_chunk_value error;
                bool ok = walk_tlvs(data, len, [&](uint16_t code, const uint8_t* cause, uint16_t length) {
                    error.causes.push_back({
                        code,                           // Cause Code
                        {cause + 4, cause + length}     // Cause-Specific Information
                    });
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
                out.append_range(init.optional_parameters);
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
            case HEARTBEAT_ACK: {
                const auto& info = std::get<heartbeat_chunk_value>(value).info;
                append_parameter(out, PARAM_HEARTBEAT_INFO, info.data(), info.size());
                break;
            }
            case ABORT:
            case OP_ERROR:
                for (const error_cause& cause : std::get<error_chunk_value>(value).causes) {
                    append_parameter(out, cause.code, cause.info.data(), cause.info.size());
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
    for (size_t offset = SCTP_COMMON_HEADER_SIZE; len - offset >= SCTP_CHUNK_HEADER_SIZE;) {
        SCTP_Chunk_Header header{
            static_cast<Chunk_Type>(data[offset]),  // Chunk Type
            data[offset + 1],                       // Chunk Flags
            read_be16(data + offset + 2)            // Chunk Length
        };
        if (header.length < SCTP_CHUNK_HEADER_SIZE) { throw std::runtime_error("chunk length below the chunk header"); }
        if (header.length > len - offset) { break; }
        const uint8_t* body = data + offset + SCTP_CHUNK_HEADER_SIZE;
        packet.chunks.push_back({
            header,                                                                     // Chunk Header
            deserialize_chunk_value(header, body, header.length - SCTP_CHUNK_HEADER_SIZE)  // Chunk Value
        });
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

// ---- PARAMETERS ---------------------------------------------------------

namespace {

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

    std::span<const Param_Type> parameters_of(Chunk_Type type) {
        switch (type) {
            case INIT: return INIT_PARAMETERS;
            case INIT_ACK: return INIT_ACK_PARAMETERS;
            default: throw std::invalid_argument("only INIT and INIT ACK carry parameters to scan");
        }
    }

}

void append_parameter(std::vector<uint8_t>& out, uint16_t type, const uint8_t* value, size_t len) {
    size_t total = 4 + len;
    if (total > UINT16_MAX) {
        throw std::length_error("parameter too long");
    }
    append_be16(out, type);
    append_be16(out, static_cast<uint16_t>(total));
    out.insert(out.end(), value, value + len);
    out.resize(out.size() + padded(total) - total, 0);
}

std::optional<std::vector<uint8_t>> find_parameter(const std::vector<uint8_t>& params, uint16_t type) {
    std::optional<std::vector<uint8_t>> found;
    walk_tlvs(params.data(), params.size(), [&](uint16_t candidate, const uint8_t* tlv, uint16_t length) {
        if (candidate == type) {
            found.emplace(tlv + 4, tlv + length);
        }
        return !found;
    });
    return found;
}

std::vector<uint32_t> find_ipv4_addresses(const std::vector<uint8_t>& params) {
    std::vector<uint32_t> addresses;
    walk_tlvs(params.data(), params.size(), [&](uint16_t type, const uint8_t* tlv, uint16_t length) {
        if (type == PARAM_IPV4_ADDRESS && length == 8) {
            addresses.push_back(read_be32(tlv + 4));
        }
        return true;
    });
    return addresses;
}

Parameter_Scan scan_parameters(const init_chunk_value& chunk, Chunk_Type type) {
    std::span<const Param_Type> recognized = parameters_of(type);
    const std::vector<uint8_t>& params = chunk.optional_parameters;
    const uint8_t* end = params.data() + params.size();
    Parameter_Scan scan;
    walk_tlvs(params.data(), params.size(), [&](uint16_t candidate, const uint8_t* tlv, uint16_t length) {
        if (std::ranges::contains(recognized, candidate)) {
            scan.recognized.insert(scan.recognized.end(), tlv, tlv + std::min(padded(length), size_t(end - tlv)));
            return true;
        }
        if (candidate & 0x4000) {
            std::vector<uint8_t> whole(tlv, tlv + length);
            whole.resize(padded(length), 0);
            scan.reported.push_back(std::move(whole));
        }
        return (candidate & 0x8000) != 0;
    });
    return scan;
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
