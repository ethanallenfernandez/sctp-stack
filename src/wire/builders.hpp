#ifndef SCTP_BUILDERS_HPP
#define SCTP_BUILDERS_HPP

#include <sctp/platform/compat.hpp>
#include <sctp/protocol/sctp.hpp>

#include <cstdint>
#include <vector>

constexpr uint16_t LOCAL_OUT_STREAMS = 10;
constexpr uint16_t LOCAL_MAX_IN_STREAMS = 65535;

SCTP_Packet build_packet(
    uint16_t src_port, 
    uint16_t dst_port, 
    uint32_t tag, 
    Chunk_Type type, 
    Chunk_Value_Type value, 
    uint8_t flags = 0
);

SCTP_Packet build_init(
    uint16_t src_port, 
    uint16_t dst_port, 
    uint32_t initiate_tag, 
    uint32_t initial_tsn,
    uint32_t a_rwnd,
    uint16_t out_streams,
    uint16_t in_streams,
    uint32_t cookie_preservative_ms = 0, 
    const std::vector<in_addr>& addresses = {}
);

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
    const std::vector<std::vector<uint8_t>>& unrecognized = {},
    const std::vector<in_addr>& addresses = {}
);

SCTP_Packet build_data(
    uint16_t src_port, 
    uint16_t dst_port, 
    uint32_t peer_tag, 
    std::vector<SCTP_Chunk> chunks
);

// A HEARTBEAT padded with a PAD chunk so the UDP datagram is exactly plpmtu bytes, which must be a multiple of 4.
SCTP_Packet build_plpmtu_probe(
    uint16_t src_port,
    uint16_t dst_port,
    uint32_t peer_tag,
    heartbeat_chunk_value info,
    uint32_t plpmtu
);

size_t data_chunk_wire_size(const data_chunk_value& data);

#endif
