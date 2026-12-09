// Serial number arithmetic for TSNs and SSNs, and SACK coverage.

#include <sctp/protocol/tsn.hpp>

#include <cstdio>
#include <map>
#include "support.hpp"

void test_tsn_order() {
    std::printf("TSN order:\n");
    check(tsn_lt(1, 2) && !tsn_lt(2, 1), "1 < 2");
    check(!tsn_lt(7, 7) && tsn_lte(7, 7) && tsn_gte(7, 7), "equal TSNs are neither less nor greater");
    check(tsn_lt(0xFFFFFFFF, 0) && tsn_gt(0, 0xFFFFFFFF), "wraps: 2^32 - 1 < 0");
    check(tsn_lt(0xFFFFFFF0, 0x10), "wraps across zero");
    check(tsn_lt(0, 0x7FFFFFFF), "just under half the space ahead is greater");
    check(!tsn_lt(0, 0x80000000) && !tsn_gt(0, 0x80000000), "exactly half the space apart is unordered");
    check(tsn_gt(0, 0x80000001), "just over half the space ahead is behind");
    check(tsn_lte(5, 6) && !tsn_lte(6, 5) && tsn_gte(6, 5) && !tsn_gte(5, 6), "lte and gte follow lt");

    std::map<uint32_t, int, Tsn_Less> held{{0x00000002, 3}, {0xFFFFFFFE, 1}, {0x00000000, 2}};
    auto it = held.begin();
    check(it++->second == 1 && it++->second == 2 && it->second == 3, "Tsn_Less orders keys across the wrap");
}

void test_ssn_order() {
    std::printf("SSN order:\n");
    check(ssn_gt(2, 1) && !ssn_gt(1, 2), "2 > 1");
    check(!ssn_gt(9, 9), "an SSN is not greater than itself");
    check(ssn_gt(0, 0xFFFF), "wraps: 0 > 2^16 - 1");
    check(!ssn_gt(0x8000, 0) && !ssn_gt(0, 0x8000), "exactly half the space apart is unordered");
}

void test_sack_acknowledges() {
    std::printf("SACK coverage:\n");
    sack_chunk_value sack{100, RWND, {{2, 3}, {6, 6}}, {}};
    check(sack_acknowledges(sack, 100) && sack_acknowledges(sack, 90), "at or below the cumulative TSN ack");
    check(!sack_acknowledges(sack, 101), "the first missing TSN is not");
    check(sack_acknowledges(sack, 102) && sack_acknowledges(sack, 103), "inside a gap block");
    check(!sack_acknowledges(sack, 104) && !sack_acknowledges(sack, 105), "between gap blocks");
    check(sack_acknowledges(sack, 106) && !sack_acknowledges(sack, 107), "a one-TSN block");

    sack_chunk_value wrapped{0xFFFFFFFE, RWND, {{3, 3}}, {}};
    check(sack_acknowledges(wrapped, 0xFFFFFFFE) && sack_acknowledges(wrapped, 1), "block offsets wrap past zero");
    check(!sack_acknowledges(wrapped, 0), "the TSN before that block is not");

    sack_chunk_value wide{0, RWND, {{1, 0xFFFF}}, {}};
    check(sack_acknowledges(wide, 0xFFFF), "the furthest offset a block can reach");
    check(!sack_acknowledges(wide, 0x10000), "a TSN past 16-bit offsets is never covered");
}

int main() {
    test_tsn_order();
    test_ssn_order();
    test_sack_acknowledges();
    return report();
}
