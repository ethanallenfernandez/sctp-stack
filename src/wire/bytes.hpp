#ifndef SCTP_WIRE_BYTES_HPP
#define SCTP_WIRE_BYTES_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

inline void append_be16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}

inline void append_be32(std::vector<uint8_t>& out, uint32_t v) {
    append_be16(out, static_cast<uint16_t>(v >> 16));
    append_be16(out, static_cast<uint16_t>(v));
}

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] << 8 | p[1]);
}

inline uint32_t read_be32(const uint8_t* p) {
    return uint32_t{read_be16(p)} << 16 | read_be16(p + 2);
}

inline std::vector<uint8_t> be32_bytes(uint32_t v) {
    std::vector<uint8_t> out;
    append_be32(out, v);
    return out;
}

inline size_t padded(size_t length) {
    return (length + 3) & ~size_t{3};
}

#endif
