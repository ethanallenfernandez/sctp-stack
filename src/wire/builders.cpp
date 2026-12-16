#include "wire/builders.hpp"

#include "wire/bytes.hpp"
#include "wire/serialize.hpp"

#include <utility>

namespace {

    std::vector<uint32_t> host_order(const std::vector<in_addr>& addresses) {
        std::vector<uint32_t> out;
        for (const in_addr& address : addresses) {
            out.push_back(ntohl(address.s_addr));
        }
        return out;
    }

    SCTP_Packet init_packet(
        Chunk_Type type,
        uint16_t src_port,
        uint16_t dst_port,
        uint32_t tag,
        uint32_t initiate_tag,
        uint32_t initial_tsn,
        uint32_t a_rwnd,
        uint16_t out_streams,
        uint16_t in_streams,
        init_parameters parameters
    ) {
        return build_packet(
            src_port, 
            dst_port, 
            tag, 
            type,
            init_chunk_value{initiate_tag, a_rwnd, out_streams, in_streams, initial_tsn, std::move(parameters)}
        );
    }

}

SCTP_Packet build_packet(
    uint16_t src_port,
    uint16_t dst_port,
    uint32_t tag,
    Chunk_Type type,
    Chunk_Value_Type value,
    uint8_t flags
) {
    return SCTP_Packet{{src_port, dst_port, tag, 0}, {SCTP_Chunk{{type, flags, 0}, std::move(value)}}};
}

SCTP_Packet build_init(
    uint16_t src_port,
    uint16_t dst_port,
    uint32_t initiate_tag,
    uint32_t initial_tsn,
    uint32_t a_rwnd,
    uint16_t out_streams,
    uint16_t in_streams,
    uint32_t cookie_preservative_ms,
    const std::vector<in_addr>& addresses
) {
    init_parameters parameters;
    parameters.ipv4_addresses = host_order(addresses);
    if (cookie_preservative_ms != 0) {
        parameters.cookie_preservative_ms = cookie_preservative_ms;
    }
    return init_packet(INIT, src_port, dst_port, 0, initiate_tag, initial_tsn, a_rwnd, out_streams, in_streams, std::move(parameters));
}

SCTP_Packet build_init_ack(
    uint16_t src_port,
    uint16_t dst_port,
    uint32_t peer_tag,
    uint32_t initiate_tag,
    uint32_t initial_tsn,
    uint32_t a_rwnd,
    uint16_t out_streams,
    uint16_t in_streams,
    const std::vector<uint8_t>& cookie,
    const std::vector<std::vector<uint8_t>>& unrecognized,
    const std::vector<in_addr>& addresses
) {
    init_parameters parameters;
    parameters.state_cookie = cookie;
    parameters.ipv4_addresses = host_order(addresses);
    parameters.unrecognized_parameters = unrecognized;
    return init_packet(INIT_ACK, src_port, dst_port, peer_tag, initiate_tag, initial_tsn, a_rwnd, out_streams, in_streams, std::move(parameters));
}

SCTP_Packet build_data(
    uint16_t src_port,
    uint16_t dst_port,
    uint32_t peer_tag,
    std::vector<SCTP_Chunk> chunks
) {
    return SCTP_Packet{{src_port, dst_port, peer_tag, 0}, std::move(chunks)};
}

SCTP_Packet build_plpmtu_probe(
    uint16_t src_port,
    uint16_t dst_port,
    uint32_t peer_tag,
    heartbeat_chunk_value info,
    uint32_t plpmtu
) {
    size_t heartbeat = SCTP_CHUNK_HEADER_SIZE + padded(4 + HEARTBEAT_INFO_SIZE);
    size_t used = UDP_HEADER_SIZE + SCTP_COMMON_HEADER_SIZE + heartbeat + SCTP_CHUNK_HEADER_SIZE;
    SCTP_Packet packet = build_packet(src_port, dst_port, peer_tag, HEARTBEAT, info);
    packet.chunks.push_back(SCTP_Chunk{{PAD, 0, 0}, unknown_chunk_value{std::vector<uint8_t>(plpmtu > used ? plpmtu - used : 0, 0)}});
    return packet;
}

size_t data_chunk_wire_size(const data_chunk_value& data) {
    return padded(DATA_CHUNK_HEADER_SIZE + data.user_data.size());
}

