// Receive_Queue: whole unread messages per association, their byte count, and
// the keys read since the last pass.

#include <sctp/queues/receive_queue.hpp>

#include <algorithm>
#include <cstdio>
#include <thread>
#include <vector>
#include "support.hpp"

namespace {

Received_Message message(Association_Key src, std::vector<uint8_t> bytes, uint16_t stream = 0, uint32_t ppid = 0) {
    return Received_Message{src, std::move(bytes), stream, 0, ppid, false};
}

Received_Message piece(Association_Key src, std::vector<uint8_t> bytes, uint16_t stream, uint16_t ssn, bool partial) {
    return Received_Message{src, std::move(bytes), stream, ssn, 0, partial};
}

std::vector<Association_Key> sorted(std::vector<Association_Key> keys) {
    std::sort(keys.begin(), keys.end());
    return keys;
}

void test_read_from() {
    std::printf("Read from:\n");
    Receive_Queue q;
    check(!q.read_any() && !q.read_from(1), "empty queue reads nothing");

    q.push(message(1, {1, 2, 3}, 4, 99));
    q.push(message(1, {5, 6}));
    check(!q.read_from(2), "unknown key reads nothing");

    auto a = q.read_from(1);
    check(a && a->src == 1 && a->bytes == std::vector<uint8_t>{1, 2, 3} && a->stream == 4 && a->ppid == 99,
          "first read: the whole first message with its stream and ppid");
    auto b = q.read_from(1);
    check(b && b->bytes == std::vector<uint8_t>{5, 6}, "second read: the next message, not merged");
    check(!q.read_from(1), "drained");
}

void test_per_association() {
    std::printf("Per association:\n");
    Receive_Queue q;
    q.push(message(1, {1}));
    q.push(message(2, {2}));
    q.push(message(1, {3}));
    auto a = q.read_from(2);
    check(a && a->src == 2 && a->bytes[0] == 2, "read_from takes only that association's message");
    auto b = q.read_from(1);
    auto c = q.read_from(1);
    check(b && c && b->bytes[0] == 1 && c->bytes[0] == 3, "each association keeps its own order");
}

void test_partial_delivery() {
    std::printf("Partial delivery:\n");
    Receive_Queue q;
    q.push(piece(1, {1, 2}, 3, 7, true));
    q.push(message(1, {9}, 5));
    q.push(piece(1, {3}, 3, 7, false));
    auto a = q.read_from(1);
    check(a && a->partial && a->stream == 3 && a->ssn == 7 && a->bytes == std::vector<uint8_t>{1, 2},
          "a piece comes out as pushed, flagged partial with its stream and ssn");
    auto b = q.read_from(1);
    check(b && !b->partial && b->stream == 5 && b->bytes[0] == 9, "a whole message from another stream between pieces stays separate");
    auto c = q.read_from(1);
    check(c && !c->partial && c->ssn == 7 && c->bytes == std::vector<uint8_t>{3}, "the last piece clears the flag; pieces are never merged");
}

void test_read_any() {
    std::printf("Read any:\n");
    Receive_Queue q;
    q.push(message(7, {1}));
    auto a = q.read_any();
    check(a && a->src == 7 && a->bytes.size() == 1, "names the association read");
    check(!q.read_any(), "empty afterwards");

    q.push(message(1, {1}));
    q.push(message(1, {2}));
    q.push(message(1, {3}));
    q.push(message(2, {4}));
    q.push(message(3, {5}));
    std::vector<Association_Key> srcs;
    std::vector<uint8_t> bytes;
    while (auto m = q.read_any()) {
        srcs.push_back(m->src);
        bytes.push_back(m->bytes[0]);
    }
    check(srcs == std::vector<Association_Key>{1, 2, 3, 1, 1}, "associations are taken in turn, so a busy one cannot starve the rest");
    check(bytes == std::vector<uint8_t>{1, 4, 5, 2, 3}, "each association's messages still come out in order");
}

void test_buffered_bytes() {
    std::printf("Buffered bytes:\n");
    Receive_Queue q;
    check(q.buffered_bytes(1) == 0, "0 for an unknown key");
    q.push(message(1, std::vector<uint8_t>(5)));
    q.push(message(1, std::vector<uint8_t>(4)));
    q.push(message(2, std::vector<uint8_t>(7)));
    check(q.buffered_bytes(1) == 9 && q.buffered_bytes(2) == 7, "rises with each push, per key");
    q.read_from(1);
    check(q.buffered_bytes(1) == 4 && q.buffered_bytes(2) == 7, "falls by the message read");
    q.read_from(1);
    check(q.buffered_bytes(1) == 0, "0 once drained");
}

void test_take_read_keys() {
    std::printf("Read keys:\n");
    Receive_Queue q;
    check(q.take_read_keys().empty(), "none before any read");

    q.push(message(1, {1}));
    q.push(message(1, {2}));
    q.push(message(2, {3}));
    check(q.take_read_keys().empty(), "pushes record nothing");

    q.read_from(1);
    q.read_from(1);
    q.read_any();
    check(sorted(q.take_read_keys()) == std::vector<Association_Key>{1, 2}, "each key read, once");
    check(q.take_read_keys().empty(), "taken: empty until the next read");

    q.push(message(1, {4}));
    q.read_from(1);
    q.push(message(1, {5}));
    q.clear();
    check(q.take_read_keys().empty() && q.buffered_bytes(1) == 0 && !q.read_any(), "clear empties both");
}

void test_threads() {
    std::printf("Threads:\n");
    Receive_Queue q;
    constexpr int N = 10000;
    std::thread producer([&] {
        for (int i = 0; i < N; ++i) q.push(message(Association_Key(i % 4), {uint8_t(i)}));
    });
    int read = 0;
    while (read < N) {
        if (q.read_any()) ++read;
        if (read % 100 == 0) q.take_read_keys();
    }
    producer.join();
    check(read == N && !q.read_any(), "every message pushed on one thread is read on another");
}

} // namespace

int main() {
    test_read_from();
    test_per_association();
    test_partial_delivery();
    test_read_any();
    test_buffered_bytes();
    test_take_read_keys();
    test_threads();
    return report();
}
