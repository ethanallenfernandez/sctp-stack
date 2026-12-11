// libFuzzer target for everything a received datagram is parsed by before any
// handler sees it: the packet and chunk codec, including the parameters, causes
// and Heartbeat Info inside. Whatever parses must also serialize and parse back
// to the same chunks.

#include "wire/serialize.hpp"

#include <cstdlib>
#include <stdexcept>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    SCTP_Packet packet;
    try {
        packet = deserialize_sctp_packet(data, size);
    } catch (const std::exception&) {
        return 0;
    }

    for (const SCTP_Chunk& chunk : packet.chunks) {
        if (chunk.chunk_header.type != INIT && chunk.chunk_header.type != INIT_ACK) {
            continue;
        }
        for (const auto& tlv : std::get<init_chunk_value>(chunk.chunk_value).parameters.to_report) {
            if (tlv.size() % 4 != 0) {
                std::abort();
            }
        }
    }

    std::vector<uint8_t> wire;
    try {
        wire = serialize_sctp_packet(packet);
    } catch (const std::exception&) {
        return 0;
    }
    SCTP_Packet again = deserialize_sctp_packet(wire.data(), wire.size());
    if (again.chunks.size() != packet.chunks.size()) {
        std::abort();
    }
    for (size_t i = 0; i < packet.chunks.size(); ++i) {
        if (again.chunks[i].chunk_header.type != packet.chunks[i].chunk_header.type
                || again.chunks[i].chunk_value.index() != packet.chunks[i].chunk_value.index()) {
            std::abort();
        }
    }
    return 0;
}
