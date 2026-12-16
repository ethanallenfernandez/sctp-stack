#ifndef SCTP_OUTBOUND_PACKET_HPP
#define SCTP_OUTBOUND_PACKET_HPP

#include <sctp/keys.hpp>
#include <sctp/protocol/sctp.hpp>


struct Outbound_Packet {
    Association_Key location{};
    sockaddr_in destination;
    SCTP_Packet packet;
    bool ip_fragment{false};
    in_addr source{};
};

#endif
