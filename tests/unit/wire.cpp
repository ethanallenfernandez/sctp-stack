// Wire-format conformance tests.
//
// These deliberately assert against externally-fixed values (RFC check vectors
// and hand-computed byte layouts) rather than against the implementation's own
// output. A loopback test where both ends share a bug cannot detect that bug;
// that is exactly how the CRC-32C polynomial error survived.

#include "wire/checksum.hpp"
#include "wire/builders.hpp"
#include "wire/serialize.hpp"
#include <sctp/protocol/sctp.hpp>
#include <sctp/protocol/tsn.hpp>

#include <algorithm>
#include <numeric>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>
#include <string>
#include "support.hpp"

static void check_eq_u32(uint32_t got, uint32_t want, const std::string& what) {
    bool ok = (got == want);
    std::printf("  [%s] %s (got 0x%08X want 0x%08X)\n",
                ok ? "PASS" : "FAIL", what.c_str(), got, want);
    if (!ok) failures++;
}

/*---------------------------------------------------------------------------*/

static void test_crc32c_check_vector() {
    std::printf("CRC-32C known-answer vectors:\n");

    // RFC 3309 / Castagnoli published check value.
    const char* s = "123456789";
    check_eq_u32(calculate_sctp_checksum((const uint8_t*)s, 9), 0xE3069283u,
                 "CRC32C(\"123456789\")");

    // Additional fixed vectors for CRC-32C.
    check_eq_u32(calculate_sctp_checksum((const uint8_t*)"", 0), 0x00000000u,
                 "CRC32C(\"\")");

    const uint8_t zeros[32] = {0};
    check_eq_u32(calculate_sctp_checksum(zeros, 32), 0x8A9136AAu,
                 "CRC32C(32 zero bytes)");

    std::vector<uint8_t> ff(32, 0xFF);
    check_eq_u32(calculate_sctp_checksum(ff.data(), 32), 0x62A8AB43u,
                 "CRC32C(32 0xFF bytes)");
}

static void test_common_header_is_big_endian() {
    std::printf("Common header wire layout (RFC 9260 3.1):\n");

    SCTP_Packet pkt;
    pkt.header.src_port = 0x1234;
    pkt.header.dst_port = 0x5678;
    pkt.header.verification_tag = 0xDEADBEEF;
    pkt.header.checksum = 0;
    pkt.chunks.push_back(SCTP_Chunk{
        .chunk_header = { .type = COOKIE_ACK, .flags = 0, .length = 0 },
        .chunk_value = empty_chunk_value{}
    });

    std::vector<uint8_t> w = serialize_sctp_packet(pkt);

    check(w.size() == SCTP_COMMON_HEADER_SIZE + 4, "packet is header + 4-byte COOKIE_ACK");

    check(w[0] == 0x12 && w[1] == 0x34, "src_port big-endian on wire");
    check(w[2] == 0x56 && w[3] == 0x78, "dst_port big-endian on wire");
    check(w[4] == 0xDE && w[5] == 0xAD && w[6] == 0xBE && w[7] == 0xEF,
          "verification_tag big-endian on wire");

    // Chunk header: type, flags, length(BE). COOKIE_ACK has no body, so len==4.
    check(w[12] == 11, "chunk type byte == COOKIE_ACK (11)");
    check(w[13] == 0, "chunk flags byte == 0");
    check(w[14] == 0x00 && w[15] == 0x04, "chunk length big-endian == 4");
}

static void test_checksum_field_is_little_endian() {
    std::printf("Checksum field endianness (RFC 9260 6.8 / RFC 3309):\n");

    SCTP_Packet pkt;
    pkt.header.src_port = 1;
    pkt.header.dst_port = 2;
    pkt.header.verification_tag = 3;
    pkt.chunks.push_back(SCTP_Chunk{
        .chunk_header = { .type = COOKIE_ACK, .flags = 0, .length = 0 },
        .chunk_value = empty_chunk_value{}
    });

    std::vector<uint8_t> w = serialize_sctp_packet(pkt);

    // Recompute independently: zero the field, CRC the whole packet.
    std::vector<uint8_t> zeroed = w;
    sctp_clear_wire_checksum(zeroed.data());
    uint32_t expect = calculate_sctp_checksum(zeroed.data(), zeroed.size());

    uint32_t on_wire_le = static_cast<uint32_t>(w[8])
                        | static_cast<uint32_t>(w[9])  << 8
                        | static_cast<uint32_t>(w[10]) << 16
                        | static_cast<uint32_t>(w[11]) << 24;
    check_eq_u32(on_wire_le, expect, "checksum stored little-endian");

    // And the accessor agrees with the raw bytes.
    check_eq_u32(sctp_read_wire_checksum(w.data()), expect,
                 "sctp_read_wire_checksum matches");

    // Guard against the "swapped it like everything else" regression.
    uint32_t on_wire_be = static_cast<uint32_t>(w[11])
                        | static_cast<uint32_t>(w[10]) << 8
                        | static_cast<uint32_t>(w[9])  << 16
                        | static_cast<uint32_t>(w[8])  << 24;
    check(on_wire_be != expect || on_wire_be == on_wire_le,
          "checksum is NOT big-endian (would be an interop bug)");
}

static void test_roundtrip() {
    std::printf("Serialize/deserialize round-trip:\n");

    SCTP_Packet pkt;
    pkt.header.src_port = 9899;
    pkt.header.dst_port = 5000;
    pkt.header.verification_tag = 0xA1B2C3D4;

    pkt.chunks.push_back(SCTP_Chunk{
        .chunk_header = { .type = INIT, .flags = 0, .length = 0 },
        .chunk_value = init_chunk_value{
            .initiate_tag = 0x11223344,
            .a_rwnd = 65535,
            .out_streams = 7,
            .in_streams = 9,
            .initial_tsn = 0xFFFFFFF0,
            .parameters = {}
        }
    });

    std::vector<uint8_t> w = serialize_sctp_packet(pkt);
    SCTP_Packet back = deserialize_sctp_packet(w.data(), w.size());

    check(back.header.src_port == 9899, "src_port survives round-trip");
    check(back.header.dst_port == 5000, "dst_port survives round-trip");
    check_eq_u32(back.header.verification_tag, 0xA1B2C3D4, "verification_tag round-trip");

    check(back.chunks.size() == 1, "one chunk decoded");
    const auto& iv = std::get<init_chunk_value>(back.chunks[0].chunk_value);
    check_eq_u32(iv.initiate_tag, 0x11223344, "initiate_tag round-trip");
    check_eq_u32(iv.a_rwnd, 65535, "a_rwnd round-trip");
    check(iv.out_streams == 7, "out_streams round-trip");
    check(iv.in_streams == 9, "in_streams round-trip");
    check_eq_u32(iv.initial_tsn, 0xFFFFFFF0, "initial_tsn round-trip");

    // DATA chunk with a body that needs padding (19 bytes -> pad to 20).
    SCTP_Packet d;
    d.header.src_port = 1; d.header.dst_port = 2; d.header.verification_tag = 5;
    std::string msg = "Hello from socket1!";   // 19 bytes
    d.chunks.push_back(SCTP_Chunk{
        .chunk_header = { .type = DATA, .flags = 0, .length = 0 },
        .chunk_value = data_chunk_value{
            .tsn = 0xCAFEBABE, .stream_identifier = 3, .stream_seq_num = 4,
            .payload_protocol = 0,
            .user_data = std::vector<uint8_t>(msg.begin(), msg.end())
        }
    });
    std::vector<uint8_t> dw = serialize_sctp_packet(d);

    // Chunk: 4 chunk header + 12 DATA header (TSN 4, sid 2, ssn 2, ppid 4)
    // + 19 payload = 35, padded to 36. Packet: 12 common header + 36 = 48.
    check(dw.size() == 48, "DATA packet padded to 4-byte boundary");
    check(dw[14] == 0x00 && dw[15] == 35, "DATA chunk length excludes padding (35)");

    SCTP_Packet dback = deserialize_sctp_packet(dw.data(), dw.size());
    const auto& dv = std::get<data_chunk_value>(dback.chunks[0].chunk_value);
    check_eq_u32(dv.tsn, 0xCAFEBABE, "tsn round-trip");
    check(dv.stream_identifier == 3, "stream_identifier round-trip");
    check(dv.stream_seq_num == 4, "stream_seq_num round-trip");
    check(std::string(dv.user_data.begin(), dv.user_data.end()) == msg,
          "payload round-trip (padding stripped)");
}

static void test_sack_wire_layout() {
    std::printf("SACK wire layout (RFC 9260 3.3.4):\n");

    SCTP_Packet packet;
    packet.header.src_port = 1;
    packet.header.dst_port = 2;
    packet.header.verification_tag = 3;
    packet.chunks.push_back(SCTP_Chunk{
        .chunk_header = { .type = SACK, .flags = 0, .length = 0 },
        .chunk_value = sack_chunk_value{
            .cumulative_tsn_ack = 0x11223344,
            .a_rwnd = 0x55667788,
            .gap_ack_blocks = {{1, 2}, {5, 7}},
            .duplicate_tsns = {0xAABBCCDD},
        },
    });

    std::vector<uint8_t> wire = serialize_sctp_packet(packet);
    const uint8_t expected_chunk[] = {
        0x03, 0x00, 0x00, 0x1C,
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
        0x00, 0x02, 0x00, 0x01,
        0x00, 0x01, 0x00, 0x02,
        0x00, 0x05, 0x00, 0x07,
        0xAA, 0xBB, 0xCC, 0xDD,
    };
    check(wire.size() == 40, "SACK packet has expected length");
    check(std::memcmp(
              wire.data() + SCTP_COMMON_HEADER_SIZE,
              expected_chunk, sizeof(expected_chunk)) == 0,
          "SACK fields use the RFC-defined order and byte order");

    SCTP_Packet decoded =
        deserialize_sctp_packet(wire.data(), wire.size());
    const auto& sack =
        std::get<sack_chunk_value>(decoded.chunks[0].chunk_value);
    check_eq_u32(
        sack.cumulative_tsn_ack, 0x11223344,
        "Cumulative TSN Ack decoded");
    check(sack.gap_ack_blocks.size() == 2,
          "Gap Ack Blocks decoded");
    check(sack.duplicate_tsns.size() == 1
              && sack.duplicate_tsns[0] == 0xAABBCCDD,
          "Duplicate TSN list decoded");
}

static void test_sack_without_blocks() {
    std::printf("SACK with no Gap Ack Blocks or Duplicate TSNs:\n");

    const std::vector<uint8_t> w = {
        0, 1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0,
        3, 0, 0x00, 0x10,
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
        0x00, 0x00, 0x00, 0x00,
    };
    SCTP_Packet packet = deserialize_sctp_packet(w.data(), w.size());
    const auto& sack = std::get<sack_chunk_value>(packet.chunks[0].chunk_value);

    check(sack.cumulative_tsn_ack == 0x11223344 && sack.a_rwnd == 0x55667788,
          "Cumulative TSN Ack and a_rwnd decode");
    check(sack.gap_ack_blocks.empty() && sack.duplicate_tsns.empty(),
          "no Gap Ack Blocks or Duplicate TSNs");
}

static void test_sack_odd_blocks_are_kept() {
    std::printf("SACK Gap Ack Blocks are kept as they arrived:\n");

    const std::vector<uint8_t> w = {
        0, 1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0,
        3, 0, 0x00, 0x1C,
        0, 0, 0, 10,
        0, 0, 0xFF, 0xFF,
        0x00, 0x03, 0x00, 0x00,
        0, 5, 0, 7,     // in order
        0, 2, 0, 6,     // overlaps and precedes the one before
        0, 4, 0, 3,     // end before start
    };
    SCTP_Packet packet = deserialize_sctp_packet(w.data(), w.size());
    const auto& sack = std::get<sack_chunk_value>(packet.chunks[0].chunk_value);
    check(sack.cumulative_tsn_ack == 10 && sack.gap_ack_blocks.size() == 3
              && sack.gap_ack_blocks[1].start == 2 && sack.gap_ack_blocks[2].end == 3,
          "unordered, overlapping and empty blocks decode unchanged");
    check(sack_acknowledges(sack, 12) && sack_acknowledges(sack, 17) && !sack_acknowledges(sack, 18) && !sack_acknowledges(sack, 11),
          "an empty block acknowledges nothing, the others whatever they cover");
}

static void test_malformed_input_is_rejected() {
    std::printf("Malformed input handling:\n");

    auto throws = [](const std::vector<uint8_t>& b) {
        try { deserialize_sctp_packet(b.data(), b.size()); return false; }
        catch (const std::exception&) { return true; }
    };

    check(throws(std::vector<uint8_t>(4, 0)), "truncated common header throws");

    // Valid header, chunk header claiming length 0 -> would underflow the
    // body-length subtraction and wrap to a huge size_t.
    std::vector<uint8_t> b(16, 0);
    b[12] = 11; b[13] = 0; b[14] = 0; b[15] = 0;   // COOKIE_ACK, length 0
    check(throws(b), "chunk length 0 rejected (no size_t underflow)");

    // Chunk claiming more body than the datagram contains.
    std::vector<uint8_t> c(16, 0);
    c[12] = 0; c[13] = 0; c[14] = 0xFF; c[15] = 0xFF;   // DATA, length 65535
    check(!throws(c) && deserialize_sctp_packet(c.data(), c.size()).chunks.empty(),
          "chunk length beyond datagram: the partial chunk is dropped");
}

static void test_partial_chunk_is_dropped() {
    std::printf("Partial chunks (RFC 9260 6.10):\n");

    SCTP_Packet pkt;
    pkt.header = {1, 2, 3, 0};
    pkt.chunks.push_back({{HEARTBEAT, 0, 0}, peer_heartbeat_chunk_value{{0x00, 0x01, 0x00, 0x08, 1, 2, 3, 4}}});
    pkt.chunks.push_back({{DATA, DATA_FLAG_B | DATA_FLAG_E, 0}, data_chunk_value{9, 0, 0, 0, std::vector<uint8_t>(1000, 'x')}});
    std::vector<uint8_t> w = serialize_sctp_packet(pkt);

    std::vector<uint8_t> cut(w.begin(), w.end() - 200);
    SCTP_Packet back = deserialize_sctp_packet(cut.data(), cut.size());
    check(back.chunks.size() == 1 && back.chunks[0].chunk_header.type == HEARTBEAT,
          "a truncated chunk is dropped, the chunk before it kept");

    std::vector<uint8_t> header_only(w.begin(), w.begin() + 12 + 12 + 2);
    back = deserialize_sctp_packet(header_only.data(), header_only.size());
    check(back.chunks.size() == 1 && back.chunks[0].chunk_header.type == HEARTBEAT,
          "a truncated chunk header is dropped, the chunk before it kept");

    std::vector<uint8_t> bad_length = w;
    bad_length[12 + 12 + 2] = 0;
    bad_length[12 + 12 + 3] = 2;
    bool threw = false;
    try { deserialize_sctp_packet(bad_length.data(), bad_length.size()); } catch (const std::exception&) { threw = true; }
    check(threw, "a chunk length below 4 still rejects the packet");
}

static std::vector<uint8_t> packet_with(SCTP_Chunk chunk) {
    SCTP_Packet pkt;
    pkt.header = {1, 2, 0x01020304, 0};
    pkt.chunks.push_back(std::move(chunk));
    return serialize_sctp_packet(pkt);
}

static bool bytes_at(const std::vector<uint8_t>& w, size_t at, const std::vector<uint8_t>& want) {
    return w.size() >= at + want.size() && std::equal(want.begin(), want.end(), w.begin() + at);
}

static void test_shutdown_family_wire_layout() {
    std::printf("SHUTDOWN / SHUTDOWN ACK / SHUTDOWN COMPLETE (RFC 9260 3.3.8, 3.3.9, 3.3.13):\n");

    auto w = packet_with({{SHUTDOWN, 0, 0}, shutdown_chunk_value{0xCAFEBABE}});
    check(w.size() == 20, "SHUTDOWN packet is 12 + 8 bytes");
    check(bytes_at(w, 12, {7, 0, 0x00, 0x08, 0xCA, 0xFE, 0xBA, 0xBE}),
          "SHUTDOWN: type 7, length 8, Cumulative TSN Ack big-endian");
    auto back = deserialize_sctp_packet(w.data(), w.size());
    check_eq_u32(std::get<shutdown_chunk_value>(back.chunks[0].chunk_value).cumulative_tsn_ack,
                 0xCAFEBABE, "SHUTDOWN Cumulative TSN Ack round-trip");

    w = packet_with({{SHUTDOWN_ACK, 0, 0}, empty_chunk_value{}});
    check(w.size() == 16 && bytes_at(w, 12, {8, 0, 0x00, 0x04}), "SHUTDOWN ACK: type 8, length 4");

    w = packet_with({{SHUTDOWN_COMPLETE, CHUNK_FLAG_T_BIT, 0}, empty_chunk_value{}});
    check(w.size() == 16 && bytes_at(w, 12, {14, 0x01, 0x00, 0x04}),
          "SHUTDOWN COMPLETE: type 14, T bit in flags bit 0, length 4");
    back = deserialize_sctp_packet(w.data(), w.size());
    check(back.chunks[0].chunk_header.type == SHUTDOWN_COMPLETE
              && back.chunks[0].chunk_header.flags == CHUNK_FLAG_T_BIT
              && std::holds_alternative<empty_chunk_value>(back.chunks[0].chunk_value),
          "SHUTDOWN COMPLETE decodes with T bit");

    std::vector<uint8_t> bad = {0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0x00, 0x06, 0xAA, 0xBB};
    bool threw = false;
    try { deserialize_sctp_packet(bad.data(), bad.size()); } catch (const std::exception&) { threw = true; }
    check(threw, "SHUTDOWN with a 2-byte body is rejected");
}

static void test_abort_wire_layout() {
    std::printf("ABORT (RFC 9260 3.3.7):\n");

    error_chunk_value causes;
    causes.causes.push_back({CAUSE_USER_INITIATED_ABORT, 0, {}, {'b', 'y', 'e'}});
    auto w = packet_with({{ABORT, CHUNK_FLAG_T_BIT, 0}, causes});
    // 4 chunk header + cause (4 header + 3 reason = 7, padded to 8) = 12; the
    // cause padding is inside the chunk, so it counts toward Chunk Length.
    check(w.size() == 24, "ABORT with a 3-byte reason is 12 + 12 bytes");
    check(bytes_at(w, 12, {6, 0x01, 0x00, 0x0C, 0x00, 0x0C, 0x00, 0x07, 'b', 'y', 'e', 0}),
          "ABORT: type 6, T bit, length 12, cause 12 length 7, padded");

    auto back = deserialize_sctp_packet(w.data(), w.size());
    const auto& decoded = std::get<error_chunk_value>(back.chunks[0].chunk_value);
    check(back.chunks[0].chunk_header.type == ABORT && decoded.causes.size() == 1
              && decoded.causes[0].code == CAUSE_USER_INITIATED_ABORT
              && decoded.causes[0].data == std::vector<uint8_t>{'b', 'y', 'e'},
          "ABORT cause round-trip");

    w = packet_with({{ABORT, 0, 0}, error_chunk_value{}});
    check(w.size() == 16 && bytes_at(w, 12, {6, 0, 0x00, 0x04}), "ABORT with no causes is length 4");
    back = deserialize_sctp_packet(w.data(), w.size());
    check(std::get<error_chunk_value>(back.chunks[0].chunk_value).causes.empty(), "empty ABORT decodes");

    std::vector<uint8_t> overrun{0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0x00, 0x14,
                                 0x00, 0x0C, 0x00, 0x07, 'b', 'y', 'e', 0,
                                 0x00, 0x0D, 0x00, 0x40, 1, 2, 3, 4};
    back = deserialize_sctp_packet(overrun.data(), overrun.size());
    const auto* kept = back.chunks.empty() ? nullptr : std::get_if<error_chunk_value>(&back.chunks[0].chunk_value);
    check(kept && back.chunks[0].chunk_header.type == ABORT && kept->causes.size() == 1
              && kept->causes[0].code == CAUSE_USER_INITIATED_ABORT,
          "a cause with a bad length ends the list: the ABORT and the causes before it are kept");
}

static void test_heartbeat_wire_layout() {
    std::printf("HEARTBEAT / HEARTBEAT ACK (RFC 9260 3.3.5, 3.3.6):\n");

    // Heartbeat Info of 5 bytes, padded, then an unknown TLV.
    std::vector<uint8_t> body = {0x00, 0x01, 0x00, 0x09, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0, 0, 0, 0x80, 0x05, 0x00, 0x04};
    auto w = packet_with({{HEARTBEAT, 0, 0}, peer_heartbeat_chunk_value{body}});
    check(w.size() == 12 + 4 + 16 && bytes_at(w, 12, {4, 0, 0x00, 0x14}) && bytes_at(w, 16, body),
          "HEARTBEAT: type 4, its TLVs as given");
    auto back = deserialize_sctp_packet(w.data(), w.size());
    const auto* peer = std::get_if<peer_heartbeat_chunk_value>(&back.chunks[0].chunk_value);
    check(peer && peer->tlvs == body, "the peer's HEARTBEAT is kept whole, every TLV, to be echoed unchanged");

    w = packet_with({{HEARTBEAT_ACK, 0, 0}, peer_heartbeat_chunk_value{body}});
    check(w[12] == 5 && bytes_at(w, 16, body), "HEARTBEAT ACK: type 5, the peer's TLVs echoed");
    back = deserialize_sctp_packet(w.data(), w.size());
    check(back.chunks.empty(), "a HEARTBEAT ACK not carrying our info is dropped");

    heartbeat_chunk_value ours{0x0102030405060708, 0x1112131415161718, 0x0A000001, 9899};
    w = packet_with({{HEARTBEAT_ACK, 0, 0}, ours});
    std::vector<uint8_t> encoded{1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x0A, 0, 0, 1, 0x26, 0xAB};
    check(bytes_at(w, 16, {0x00, 0x01, 0x00, 0x1A}) && bytes_at(w, 20, encoded),
          "our Heartbeat Info: nonce, send time, address, port, big-endian, 22 bytes");
    back = deserialize_sctp_packet(w.data(), w.size());
    const auto* decoded = std::get_if<heartbeat_chunk_value>(&back.chunks[0].chunk_value);
    check(decoded && decoded->nonce == ours.nonce && decoded->sent_us == ours.sent_us
              && decoded->address == ours.address && decoded->port == ours.port,
          "a HEARTBEAT ACK carrying our Heartbeat Info decodes it");

    w = packet_with({{HEARTBEAT, 0, 0}, ours});
    back = deserialize_sctp_packet(w.data(), w.size());
    peer = std::get_if<peer_heartbeat_chunk_value>(&back.chunks[0].chunk_value);
    check(peer && bytes_at(peer->tlvs, 4, encoded), "a HEARTBEAT's info is the peer's: kept as bytes, even at our size");

    // Parameter of type 2 instead of Heartbeat Info.
    std::vector<uint8_t> bad = {0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0x00, 0x08, 0x00, 0x02, 0x00, 0x04};
    bool threw = false;
    try { deserialize_sctp_packet(bad.data(), bad.size()); } catch (const std::exception&) { threw = true; }
    check(threw, "HEARTBEAT without Heartbeat Info is rejected");

    auto rejects = [](Chunk_Type type, std::vector<uint8_t> tlvs) {
        std::vector<uint8_t> b{0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, type, 0, 0, static_cast<uint8_t>(4 + tlvs.size())};
        b.append_range(tlvs);
        try { deserialize_sctp_packet(b.data(), b.size()); return false; }
        catch (const std::exception&) { return true; }
    };
    std::vector<uint8_t> trailing{0x00, 0x01, 0x00, 0x08, 1, 2, 3, 4, 0x80, 0x05, 0x00, 0x40};
    check(rejects(HEARTBEAT, trailing), "HEARTBEAT: a parameter after the Heartbeat Info with a bad length is rejected");
    std::vector<uint8_t> ack{0x00, 0x01, 0x00, 0x1A};
    ack.append_range(encoded);
    ack.insert(ack.end(), {0, 0, 0x80, 0x05, 0x00, 0x02});
    check(rejects(HEARTBEAT_ACK, ack), "HEARTBEAT ACK: our info followed by a parameter with a bad length is rejected");
}

static void test_unknown_chunk_is_preserved() {
    std::printf("Unrecognized chunk types (RFC 9260 3.2):\n");

    // Type 0xC5 (upper bits 11: skip and report), odd-length body, followed by
    // a SHUTDOWN ACK that must still be parsed.
    std::vector<uint8_t> w = {0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0,
                              0xC5, 0x3C, 0x00, 0x07, 0xAA, 0xBB, 0xCC, 0x00,
                              8, 0, 0x00, 0x04};
    SCTP_Packet back;
    bool threw = false;
    try { back = deserialize_sctp_packet(w.data(), w.size()); } catch (const std::exception&) { threw = true; }
    check(!threw && back.chunks.size() == 2, "unknown chunk does not abort parsing");
    if (back.chunks.size() == 2) {
        const auto& unknown = back.chunks[0];
        check(unknown.chunk_header.type == 0xC5 && unknown.chunk_header.flags == 0x3C
                  && unknown.chunk_header.length == 7,
              "unknown chunk header preserved");
        check(std::get<unknown_chunk_value>(unknown.chunk_value).body == std::vector<uint8_t>{0xAA, 0xBB, 0xCC},
              "unknown chunk body preserved, padding stripped");
        check(back.chunks[1].chunk_header.type == SHUTDOWN_ACK, "chunk after it still parsed");

        SCTP_Packet again;
        again.header = back.header;
        again.chunks = back.chunks;
        std::vector<uint8_t> rw = serialize_sctp_packet(again);
        check(bytes_at(rw, 12, {0xC5, 0x3C, 0x00, 0x07, 0xAA, 0xBB, 0xCC, 0x00, 8, 0, 0x00, 0x04}),
              "unknown chunk re-serializes byte for byte");
    }
}

static std::vector<uint8_t> tlv(uint16_t type, std::vector<uint8_t> value = {1, 2, 3, 4}) {
    size_t length = 4 + value.size();
    std::vector<uint8_t> out{uint8_t(type >> 8), uint8_t(type), uint8_t(length >> 8), uint8_t(length)};
    out.append_range(value);
    out.resize(padded(length), 0);
    return out;
}

static init_parameters parse_init(Chunk_Type type, std::initializer_list<std::vector<uint8_t>> parameters) {
    std::vector<uint8_t> body{0, 0, 0, 1, 0, 0, 0xFF, 0xFF, 0, 1, 0, 1, 0, 0, 0, 1};
    for (const auto& parameter : parameters) {
        body.append_range(parameter);
    }
    size_t length = 4 + body.size();
    std::vector<uint8_t> w{0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, type, 0, uint8_t(length >> 8), uint8_t(length)};
    w.append_range(body);
    SCTP_Packet packet = deserialize_sctp_packet(w.data(), w.size());
    return std::get<init_chunk_value>(packet.chunks.at(0).chunk_value).parameters;
}

static bool has_error(const init_parameters& parameters, parameter_error::Kind kind, uint16_t type) {
    return std::ranges::any_of(parameters.errors, [&](const parameter_error& e) { return e.kind == kind && e.type == type; });
}

static void test_parameter_scan() {
    std::printf("Parameter scan (RFC 9260 3.2.1, 3.3.2, 3.3.3):\n");

    auto cookie = tlv(PARAM_STATE_COOKIE);
    auto preservative = tlv(PARAM_COOKIE_PRESERVATIVE);
    auto address = tlv(PARAM_IPV4_ADDRESS);
    const std::vector<uint32_t> one_address{0x01020304};

    init_parameters p = parse_init(INIT, {preservative, address});
    check(p.cookie_preservative_ms == 0x01020304u && p.ipv4_addresses == one_address && p.to_report.empty(),
          "INIT: Cookie Preservative and IPv4 Address are recognized");

    p = parse_init(INIT, {cookie, address});
    check(!p.state_cookie && p.ipv4_addresses == one_address && p.to_report.empty() && p.errors.empty(),
          "INIT: a State Cookie is known but misplaced: skipped unreported, the address after it processed");

    p = parse_init(INIT, {tlv(PARAM_HEARTBEAT_INFO), tlv(PARAM_UNRECOGNIZED), address});
    check(p.unrecognized_parameters.empty() && p.ipv4_addresses == one_address && p.to_report.empty(),
          "INIT: Heartbeat Info and Unrecognized Parameter are skipped unreported");

    p = parse_init(INIT_ACK, {cookie, address});
    check(p.state_cookie == std::vector<uint8_t>{1, 2, 3, 4} && p.ipv4_addresses == one_address && p.to_report.empty(),
          "INIT ACK: State Cookie and IPv4 Address are recognized");

    p = parse_init(INIT_ACK, {preservative, tlv(PARAM_SUPPORTED_ADDRESS_TYPES, {0, 5}), cookie, address});
    check(!p.cookie_preservative_ms && !p.supported_address_types && p.state_cookie && p.ipv4_addresses == one_address
              && p.to_report.empty() && p.errors.empty(),
          "INIT ACK: a Cookie Preservative and Supported Address Types are skipped, the State Cookie after them read");

    p = parse_init(INIT, {tlv(0x0020), address});
    check(p.ipv4_addresses.empty() && p.to_report.empty(),
          "00: an unknown type stops the walk unreported");

    auto stop_report = tlv(0x4001, {9});
    p = parse_init(INIT, {address, stop_report, preservative});
    check(p.ipv4_addresses == one_address && !p.cookie_preservative_ms
              && p.to_report == std::vector<std::vector<uint8_t>>{tlv(0x4001, {9})},
          "01: stops the walk and is reported, padded");

    auto skip_report = tlv(0xC001);
    p = parse_init(INIT, {skip_report, address});
    check(p.ipv4_addresses == one_address && p.to_report == std::vector<std::vector<uint8_t>>{skip_report},
          "11: skipped, reported, and the walk continues");
}

static void test_init_parameters() {
    std::printf("INIT and INIT ACK parameters decoded (RFC 9260 3.3.2, 3.3.3):\n");

    std::vector<uint8_t> v6(16);
    std::iota(v6.begin(), v6.end(), uint8_t{1});
    init_parameters p = parse_init(INIT, {
        tlv(PARAM_IPV6_ADDRESS, v6),
        tlv(PARAM_HOST_NAME_ADDRESS, {'h', 'o', 's', 't', 0}),
        tlv(PARAM_SUPPORTED_ADDRESS_TYPES, {0, 5, 0, 6}),
    });
    check(p.ipv6_addresses.size() == 1 && std::ranges::equal(p.ipv6_addresses[0], v6), "IPv6 Address");
    check(p.host_name == std::vector<uint8_t>{'h', 'o', 's', 't', 0}, "Host Name Address");
    check(p.supported_address_types == std::vector<uint16_t>{5, 6}, "Supported Address Types");
    check(p.errors.empty(), "no errors");

    auto reported = tlv(0xC001);
    p = parse_init(INIT_ACK, {tlv(PARAM_STATE_COOKIE), tlv(PARAM_UNRECOGNIZED, reported)});
    check(p.unrecognized_parameters == std::vector<std::vector<uint8_t>>{reported}, "Unrecognized Parameter holds the reported parameter");

    std::printf("Parameter errors:\n");
    p = parse_init(INIT_ACK, {tlv(PARAM_IPV4_ADDRESS)});
    check(has_error(p, parameter_error::MISSING, PARAM_STATE_COOKIE) && p.errors.size() == 1, "an INIT ACK without a State Cookie");

    p = parse_init(INIT, {tlv(PARAM_IPV4_ADDRESS, {1, 2, 3}), tlv(PARAM_COOKIE_PRESERVATIVE)});
    check(has_error(p, parameter_error::MALFORMED, PARAM_IPV4_ADDRESS) && p.ipv4_addresses.empty()
              && p.cookie_preservative_ms == 0x01020304u,
          "a wrong-length IPv4 Address is ignored and listed, the next parameter still decoded");

    std::vector<uint8_t> overrun = tlv(PARAM_IPV4_ADDRESS);
    overrun[3] = 0x40;
    p = parse_init(INIT, {tlv(PARAM_COOKIE_PRESERVATIVE), overrun});
    check(has_error(p, parameter_error::MALFORMED, PARAM_IPV4_ADDRESS) && p.cookie_preservative_ms == 0x01020304u,
          "a parameter running past the chunk is listed, the one before it kept");

    std::printf("INIT and INIT ACK parameters encoded:\n");
    in_addr ten{htonl(0x0A000001)};
    std::vector<uint8_t> w = serialize_sctp_packet(build_init_ack(1, 2, 3, 4, 5, 0x00012345, 7, 9, {0xAA, 0xBB}, {reported}, {ten}));
    check(bytes_at(w, 12 + 4, {0, 0, 0, 4, 0x00, 0x01, 0x23, 0x45, 0, 7, 0, 9, 0, 0, 0, 5}),
          "INIT ACK: Initiate Tag, then the a_rwnd, OS, MIS and Initial TSN given");
    check(bytes_at(w, 12 + 4 + 16, {
              0x00, 0x07, 0x00, 0x06, 0xAA, 0xBB, 0, 0,
              0x00, 0x05, 0x00, 0x08, 0x0A, 0, 0, 1,
              0x00, 0x08, 0x00, 0x0C, 0xC0, 0x01, 0x00, 0x08, 1, 2, 3, 4,
          }) && w.size() == 12 + 4 + 16 + 28,
          "INIT ACK: State Cookie, IPv4 Address, Unrecognized Parameter, each padded");
    w = serialize_sctp_packet(build_init(1, 2, 3, 4, 0x00010000, 11, 13, 1000, {ten}));
    check(bytes_at(w, 4, {0, 0, 0, 0}) && bytes_at(w, 12 + 4, {0, 0, 0, 3, 0x00, 0x01, 0x00, 0x00, 0, 11, 0, 13, 0, 0, 0, 4}),
          "INIT: tag 0, then Initiate Tag, and the a_rwnd, OS, MIS and Initial TSN given");
    check(bytes_at(w, 12 + 4 + 16, {0x00, 0x05, 0x00, 0x08, 0x0A, 0, 0, 1, 0x00, 0x09, 0x00, 0x08, 0, 0, 0x03, 0xE8}),
          "INIT: IPv4 Address, then Cookie Preservative");
}

static void test_error_causes() {
    std::printf("Error causes (RFC 9260 3.3.10):\n");

    std::vector<uint8_t> unrecognized = tlv(0xC001);
    unrecognized.append_range(tlv(0x4002, {9}));
    error_chunk_value error{{
        {CAUSE_INVALID_STREAM_ID, 7, {}, {}},
        {CAUSE_MISSING_MANDATORY_PARAM, 0, {PARAM_STATE_COOKIE}, {}},
        {CAUSE_STALE_COOKIE, 0x01020304, {}, {}},
        {CAUSE_OUT_OF_RESOURCE, 0, {}, {}},
        {CAUSE_UNRESOLVABLE_ADDRESS, PARAM_HOST_NAME_ADDRESS, {}, {'h', 0}},
        {CAUSE_UNRECOGNIZED_CHUNK, 0xC53C, {}, {0xAA, 0xBB, 0xCC}},
        {CAUSE_INVALID_MANDATORY_PARAM, 0, {}, {}},
        {CAUSE_UNRECOGNIZED_PARAMS, 0, {}, unrecognized},
        {CAUSE_NO_USER_DATA, 42, {}, {}},
        {CAUSE_COOKIE_WHILE_SHUTTING_DOWN, 0, {}, {}},
        {CAUSE_RESTART_WITH_NEW_ADDRESSES, 0, {0x0A000001, 0x0A000002}, {}},
        {CAUSE_USER_INITIATED_ABORT, 0, {}, {'w', 'h', 'y'}},
        {CAUSE_PROTOCOL_VIOLATION, 0, {}, {1, 2, 3}},
        {0x1234, 0, {}, {5, 6}},
    }};
    auto w = packet_with({{OP_ERROR, 0, 0}, error});
    auto back = deserialize_sctp_packet(w.data(), w.size());
    const auto& causes = std::get<error_chunk_value>(back.chunks[0].chunk_value).causes;
    bool same = causes.size() == error.causes.size();
    for (size_t i = 0; same && i < causes.size(); ++i) {
        same = causes[i].code == error.causes[i].code && causes[i].value == error.causes[i].value
            && causes[i].list == error.causes[i].list && causes[i].data == error.causes[i].data;
    }
    check(same, "every cause decodes to the fields it was built from, an unknown code's information as bytes");
    check(serialize_sctp_packet(back) == w, "and re-encodes byte for byte");

    w = packet_with({{OP_ERROR, 0, 0}, error_chunk_value{{{CAUSE_STALE_COOKIE, 0x01020304, {}, {}}}}});
    check(bytes_at(w, 16, {0x00, 0x03, 0x00, 0x08, 1, 2, 3, 4}), "Stale Cookie: code 3, length 8, staleness");
    w = packet_with({{OP_ERROR, 0, 0}, error_chunk_value{{{CAUSE_MISSING_MANDATORY_PARAM, 0, {PARAM_STATE_COOKIE}, {}}}}});
    check(bytes_at(w, 16, {0x00, 0x02, 0x00, 0x0A, 0, 0, 0, 1, 0x00, 0x07, 0, 0}), "Missing Mandatory Parameter: count, then types, padded");
    w = packet_with({{OP_ERROR, 0, 0}, error_chunk_value{{{CAUSE_UNRECOGNIZED_CHUNK, 0xC53C, {}, {0xAA, 0xBB, 0xCC}}}}});
    check(bytes_at(w, 16, {0x00, 0x06, 0x00, 0x0B, 0xC5, 0x3C, 0x00, 0x07, 0xAA, 0xBB, 0xCC, 0}), "Unrecognized Chunk Type: the whole chunk");

    std::vector<uint8_t> short_stale{0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0x00, 0x10,
                                     0x00, 0x03, 0x00, 0x06, 1, 2, 0, 0,
                                     0x00, 0x0A, 0x00, 0x04};
    back = deserialize_sctp_packet(short_stale.data(), short_stale.size());
    const auto& kept = std::get<error_chunk_value>(back.chunks[0].chunk_value).causes;
    check(kept.size() == 1 && kept[0].code == CAUSE_COOKIE_WHILE_SHUTTING_DOWN,
          "a known cause whose information does not decode is dropped, the causes after it kept");
}

static void test_data_flags() {
    std::printf("DATA I/U/B/E flags (RFC 9260 3.3.1):\n");

    auto data = [](uint8_t flags, uint32_t tsn = 1) {
        return SCTP_Chunk{{DATA, flags, 0}, data_chunk_value{tsn, 0, 0, 0, {'x'}}};
    };
    auto flag_byte = [&](uint8_t flags) {
        return serialize_sctp_packet(build_data(1, 2, 3, {data(flags)}))[13];
    };
    check(flag_byte(DATA_FLAG_B | DATA_FLAG_E) == 0x03, "unfragmented message: B/E = 11");
    check(flag_byte(DATA_FLAG_B) == 0x02, "first fragment: B/E = 10");
    check(flag_byte(0) == 0x00, "middle fragment: B/E = 00");
    check(flag_byte(DATA_FLAG_E) == 0x01, "last fragment: B/E = 01");
    check(flag_byte(DATA_FLAG_U | DATA_FLAG_B | DATA_FLAG_E) == 0x07, "unordered: U set");
    check(flag_byte(DATA_FLAG_I | DATA_FLAG_B | DATA_FLAG_E) == 0x0B, "immediate: I set");

    // A retransmission bundles chunks of different messages: each keeps its own flags.
    std::vector<uint8_t> w = serialize_sctp_packet(build_data(1, 2, 3, {
        data(DATA_FLAG_B | DATA_FLAG_E, 1), data(0, 2), data(DATA_FLAG_B | DATA_FLAG_E, 3)
    }));
    check(w[13] == 0x03 && w[13 + 20] == 0x00 && w[13 + 40] == 0x03, "bundled chunks keep their own B/E bits");

    // The flags stay in the chunk header, I bit included.
    std::vector<uint8_t> in{
        0, 1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0,
        0x00, 0x0E, 0x00, 0x11, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 'x', 0, 0, 0,
    };
    SCTP_Packet back = deserialize_sctp_packet(in.data(), in.size());
    check(back.chunks[0].chunk_header.flags == (DATA_FLAG_I | DATA_FLAG_U | DATA_FLAG_B),
          "received flags are kept in the chunk header, I bit included");
    w = serialize_sctp_packet(back);
    check(w[13] == 0x0E, "the I bit survives a round trip");
}

int main() {
    test_crc32c_check_vector();
    test_common_header_is_big_endian();
    test_checksum_field_is_little_endian();
    test_roundtrip();
    test_data_flags();
    test_sack_wire_layout();
    test_sack_without_blocks();
    test_sack_odd_blocks_are_kept();
    test_malformed_input_is_rejected();
    test_partial_chunk_is_dropped();
    test_parameter_scan();
    test_init_parameters();
    test_error_causes();
    test_shutdown_family_wire_layout();
    test_abort_wire_layout();
    test_heartbeat_wire_layout();
    test_unknown_chunk_is_preserved();

    return report();
}
