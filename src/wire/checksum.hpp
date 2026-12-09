#ifndef SCTP_CHECKSUM_HPP
#define SCTP_CHECKSUM_HPP

#include <sctp/protocol/sctp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

inline constexpr std::array<uint32_t, 256> CRC32C_TABLE = [] {
    constexpr uint32_t POLYNOMIAL = 0x82F63B78;
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t crc = i;
        for (int bit = 0; bit < 8; ++bit) {
            crc = crc & 1 ? (crc >> 1) ^ POLYNOMIAL : crc >> 1;
        }
        table[i] = crc;
    }
    return table;
}();

inline uint32_t calculate_sctp_checksum(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFF;
    for (size_t i = 0; i < len; ++i) {
        crc = CRC32C_TABLE[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
}

// The CRC's bit-reflected result goes on the wire least significant byte first.
inline uint32_t sctp_read_wire_checksum(const uint8_t* packet) {
    const uint8_t* p = packet + SCTP_CHECKSUM_OFFSET;
    return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}

inline void sctp_write_wire_checksum(uint8_t* packet, uint32_t checksum) {
    const uint8_t bytes[4] = {
        static_cast<uint8_t>(checksum),
        static_cast<uint8_t>(checksum >> 8),
        static_cast<uint8_t>(checksum >> 16),
        static_cast<uint8_t>(checksum >> 24),
    };
    std::memcpy(packet + SCTP_CHECKSUM_OFFSET, bytes, sizeof(bytes));
}

inline void sctp_clear_wire_checksum(uint8_t* packet) {
    sctp_write_wire_checksum(packet, 0);
}

#endif
