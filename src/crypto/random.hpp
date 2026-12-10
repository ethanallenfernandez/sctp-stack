#ifndef SCTP_RANDOM_HPP
#define SCTP_RANDOM_HPP

#include <sctp/platform/compat.hpp>

#include <cstdint>

template <typename T>
T& generate_random(T& input) {
    random_bytes(reinterpret_cast<uint8_t*>(&input), sizeof(input));
    return input;
}

// Also used for Tie-Tags, where 0 in a State Cookie means there is none.
inline uint32_t generate_nonzero_tag() {
    uint32_t tag;
    do {
        generate_random(tag);
    } while (tag == 0);
    return tag;
}

#endif
