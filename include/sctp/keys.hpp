#ifndef SCTP_KEYS_HPP
#define SCTP_KEYS_HPP

#include <sctp/platform/compat.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>


using Association_Key = uint32_t;

struct Peer_Key {
    sockaddr_in sctp_address;

    bool operator==(const Peer_Key& other) const {
        return sctp_address.sin_addr.s_addr == other.sctp_address.sin_addr.s_addr
            && sctp_address.sin_port == other.sctp_address.sin_port;
    }
};

struct Peer_Key_Hash {
    size_t operator()(const Peer_Key& k) const {
        return std::hash<uint64_t>()(uint64_t{k.sctp_address.sin_addr.s_addr} << 16 | k.sctp_address.sin_port);
    }
};

#endif
