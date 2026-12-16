#ifndef SCTP_HPP
#define SCTP_HPP

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <variant>
#include <vector>


constexpr size_t SCTP_COMMON_HEADER_SIZE = 12;
constexpr size_t SCTP_CHUNK_HEADER_SIZE  = 4;
constexpr size_t DATA_CHUNK_HEADER_SIZE  = 16;
constexpr size_t SCTP_CHECKSUM_OFFSET    = 8;
constexpr size_t UDP_HEADER_SIZE         = 8;
constexpr size_t IPV4_HEADER_SIZE        = 20;

namespace sctp_parameters {
    inline constexpr std::chrono::milliseconds RTO_INITIAL = std::chrono::seconds{1};
    inline constexpr std::chrono::milliseconds RTO_MIN = std::chrono::seconds{1};
    inline constexpr std::chrono::milliseconds RTO_MAX = std::chrono::seconds{60};
    inline constexpr uint32_t MAX_BURST = 4;
    inline constexpr double RTO_ALPHA = 1.0 / 8.0;
    inline constexpr double RTO_BETA = 1.0 / 4.0;
    inline constexpr std::chrono::milliseconds VALID_COOKIE_LIFE = std::chrono::seconds{60};
    inline constexpr uint16_t ASSOCIATION_MAX_RETRANS = 10;
    inline constexpr uint16_t PATH_MAX_RETRANS = 5;
    inline constexpr uint16_t MAX_INIT_RETRANSMITS = 8;
    inline constexpr std::chrono::milliseconds HB_INTERVAL = std::chrono::seconds{30};
    inline constexpr uint32_t HB_MAX_BURST = 1;
    inline constexpr std::chrono::milliseconds SACK_DELAY{200};
}

namespace plpmtud_parameters {
    inline constexpr uint32_t MIN_PLPMTU = 68 - IPV4_HEADER_SIZE;
    inline constexpr uint32_t BASE_PLPMTU = 1200;
    inline constexpr uint32_t MAX_PLPMTU = 1500 - IPV4_HEADER_SIZE;
    inline constexpr uint8_t MAX_PROBES = 3;
    inline constexpr std::chrono::milliseconds PROBE_TIMER = std::chrono::seconds{15};
    inline constexpr std::chrono::milliseconds PMTU_RAISE_TIMER = std::chrono::seconds{600};
}

constexpr uint32_t RWND = 65535;

enum Chunk_Type : uint8_t {
    DATA = 0,
    INIT = 1,
    INIT_ACK = 2,
    SACK = 3,
    HEARTBEAT = 4,
    HEARTBEAT_ACK = 5,
    ABORT = 6,
    SHUTDOWN = 7,
    SHUTDOWN_ACK = 8,
    OP_ERROR = 9,
    COOKIE_ECHO = 10,
    COOKIE_ACK = 11,
    SHUTDOWN_COMPLETE = 14,
    PAD = 0x84, // RFC 4820, for PLPMTUD probes
};

constexpr uint8_t CHUNK_FLAG_T_BIT = 0x01;
constexpr uint8_t DATA_FLAG_E = 0x01;
constexpr uint8_t DATA_FLAG_B = 0x02;
constexpr uint8_t DATA_FLAG_U = 0x04;
constexpr uint8_t DATA_FLAG_I = 0x08;

enum Param_Type : uint16_t {
    PARAM_HEARTBEAT_INFO = 1,
    PARAM_IPV4_ADDRESS = 5,
    PARAM_IPV6_ADDRESS = 6,
    PARAM_STATE_COOKIE = 7,
    PARAM_UNRECOGNIZED = 8,
    PARAM_COOKIE_PRESERVATIVE = 9,
    PARAM_HOST_NAME_ADDRESS = 11,
    PARAM_SUPPORTED_ADDRESS_TYPES = 12,
};

enum Error_Cause_Code : uint16_t {
    CAUSE_INVALID_STREAM_ID = 1,
    CAUSE_MISSING_MANDATORY_PARAM = 2,
    CAUSE_STALE_COOKIE = 3,
    CAUSE_OUT_OF_RESOURCE = 4,
    CAUSE_UNRESOLVABLE_ADDRESS = 5,
    CAUSE_UNRECOGNIZED_CHUNK = 6,
    CAUSE_INVALID_MANDATORY_PARAM = 7,
    CAUSE_UNRECOGNIZED_PARAMS = 8,
    CAUSE_NO_USER_DATA = 9,
    CAUSE_COOKIE_WHILE_SHUTTING_DOWN = 10,
    CAUSE_RESTART_WITH_NEW_ADDRESSES = 11,
    CAUSE_USER_INITIATED_ABORT = 12,
    CAUSE_PROTOCOL_VIOLATION = 13,
};


struct SCTP_Common_Header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t verification_tag;
    uint32_t checksum;
};

struct SCTP_Chunk_Header {
    Chunk_Type type;
    uint8_t flags;
    uint16_t length;
};

struct parameter_error {
    enum Kind : uint8_t {
        MALFORMED,  // its length is wrong for its type or runs past the chunk; it is ignored
        MISSING,    // a mandatory parameter is absent
    } kind;
    uint16_t type;
};

// INIT and INIT ACK. to_report and errors are filled by parsing and never serialized.
struct init_parameters {
    std::vector<uint32_t> ipv4_addresses;
    std::vector<std::array<uint8_t, 16>> ipv6_addresses;
    std::optional<uint32_t> cookie_preservative_ms;
    std::optional<std::vector<uint8_t>> host_name;
    std::optional<std::vector<uint16_t>> supported_address_types;
    std::optional<std::vector<uint8_t>> state_cookie;               // opaque: the peer's, or ours as Cookie_Auth serialized it
    std::vector<std::vector<uint8_t>> unrecognized_parameters;      // INIT ACK Unrecognized Parameters (§3.3.3): each a whole parameter, padded
    std::vector<std::vector<uint8_t>> to_report;                    // parameters this chunk carried that we must report (§3.2.1), as they arrived, padded
    std::vector<parameter_error> errors;
};

struct init_chunk_value {
    uint32_t initiate_tag;
    uint32_t a_rwnd;
    uint16_t out_streams;
    uint16_t in_streams;
    uint32_t initial_tsn;
    init_parameters parameters;
};

struct data_chunk_value {
    uint32_t tsn;
    uint16_t stream_identifier;
    uint16_t stream_seq_num;
    uint32_t payload_protocol;
    std::vector<uint8_t> user_data;
};

struct sack_gap_ack_block {
    uint16_t start;
    uint16_t end;
};

struct sack_chunk_value {
    uint32_t cumulative_tsn_ack;
    uint32_t a_rwnd;
    std::vector<sack_gap_ack_block> gap_ack_blocks;
    std::vector<uint32_t> duplicate_tsns;
};

struct cookie_echo_chunk_value {
    std::vector<uint8_t> cookie_data;
};

struct empty_chunk_value {};

struct shutdown_chunk_value {
    uint32_t cumulative_tsn_ack;
};

// Ours: in a HEARTBEAT sent and the HEARTBEAT ACK that answers it.
struct heartbeat_chunk_value {
    uint64_t nonce;
    uint64_t sent_us;
    uint32_t address;
    uint16_t port;
};

// Chunk value of a received HEARTBEAT kept as raw bytes, sent back unchanged in the HEARTBEAT ACK.
struct peer_heartbeat_chunk_value {
    std::vector<uint8_t> tlvs;
};

struct unknown_chunk_value {
    std::vector<uint8_t> body;
};

struct error_cause {
    uint16_t code;
    uint32_t value;                 // Stream Identifier, Measure of Staleness, TSN; Unresolvable Address: parameter type; Unrecognized Chunk: type << 8 | flags
    std::vector<uint32_t> list;     // Missing Param Types, New Addresses
    std::vector<uint8_t> data;      // Unresolvable Address: parameter value; Unrecognized Chunk: chunk value; Unrecognized Parameters, each padded; Upper Layer Abort Reason; Additional Information
};

// ERROR and ABORT
struct error_chunk_value {
    std::vector<error_cause> causes;
};

using Chunk_Value_Type = std::variant<
    init_chunk_value,
    cookie_echo_chunk_value,
    empty_chunk_value,
    data_chunk_value,
    sack_chunk_value,
    error_chunk_value,
    shutdown_chunk_value,
    heartbeat_chunk_value,
    peer_heartbeat_chunk_value,
    unknown_chunk_value
>;

struct SCTP_Chunk {
    SCTP_Chunk_Header chunk_header;
    Chunk_Value_Type chunk_value;
};

struct SCTP_Packet {
    SCTP_Common_Header header;
    std::vector<SCTP_Chunk> chunks;
};

constexpr size_t STATE_COOKIE_BODY_SIZE = 64;
constexpr size_t STATE_COOKIE_MAC_SIZE = 32;
constexpr size_t STATE_COOKIE_SIZE = STATE_COOKIE_BODY_SIZE + STATE_COOKIE_MAC_SIZE;
constexpr uint8_t STATE_COOKIE_VERSION = 1;
constexpr size_t COOKIE_SECRET_SIZE = 32;

struct State_Cookie {
    uint8_t version;
    uint8_t secret_generation;
    uint64_t created_us;
    uint32_t lifespan_us;
    uint16_t sctp_src_port;
    uint16_t sctp_dst_port;
    uint32_t peer_ipv4;
    uint16_t peer_udp_port;
    uint32_t local_ver_tag;
    uint32_t peer_ver_tag;
    uint32_t local_initial_tsn;
    uint32_t peer_initial_tsn;
    uint32_t peer_a_rwnd;
    uint16_t local_out_streams;
    uint16_t local_in_streams;
    uint16_t peer_out_streams;
    uint16_t peer_in_streams;
    uint32_t local_tie_tag;
    uint32_t peer_tie_tag;
    std::vector<uint32_t> peer_addresses;
    uint8_t mac[STATE_COOKIE_MAC_SIZE];
};

#endif
