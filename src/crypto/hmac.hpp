#ifndef SCTP_HMAC_HPP
#define SCTP_HMAC_HPP

#include <cstddef>
#include <cstdint>

constexpr size_t SHA256_DIGEST_SIZE = 32;
constexpr size_t SHA256_BLOCK_SIZE = 64;

void sha256(
    const uint8_t* data,
    size_t len,
    uint8_t out[SHA256_DIGEST_SIZE]
);

void hmac_sha256(
    const uint8_t* key,
    size_t key_len,
    const uint8_t* data,
    size_t len,
    uint8_t out[SHA256_DIGEST_SIZE]
);

// Compare MACs only with this: memcmp's early exit tells a forger how many leading bytes are right.
bool constant_time_equal(
    const uint8_t* a,
    const uint8_t* b,
    size_t len
);

#endif
