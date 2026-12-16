// Notification_Queue on its own. The events the stack produces are covered once
// the endpoint exists (build plan step 11).

#include <sctp/queues/notification_queue.hpp>

#include <cstdio>
#include "support.hpp"

namespace {

using enum Notification_Event;

void test_queue_order() {
    std::printf("Ordering:\n");
    Notification_Queue queue;
    check(!queue.dequeue(), "empty queue returns nullopt");

    queue.enqueue({1, COMMUNICATION_UP});
    queue.enqueue({1, COMMUNICATION_ERROR, {}, {error_cause{CAUSE_PROTOCOL_VIOLATION, 0, {}, {}}}});
    queue.enqueue({1, SHUTDOWN_COMPLETE});

    auto a = queue.dequeue();
    auto b = queue.dequeue();
    auto c = queue.dequeue();
    check(a && b && c, "three events dequeued");
    if (a && b && c) {
        check(a->event == COMMUNICATION_UP && b->event == COMMUNICATION_ERROR && c->event == SHUTDOWN_COMPLETE, "FIFO order");
    }
    check(!queue.dequeue(), "empty again afterwards");
}

void test_payloads() {
    std::printf("Payloads:\n");
    Notification_Queue queue;
    queue.enqueue({3, RESTART});
    queue.enqueue({4, COMMUNICATION_ERROR, {}, {error_cause{CAUSE_INVALID_STREAM_ID, 5, {}, {}}, error_cause{0x0100, 0, {}, {0xAB}}}});
    sockaddr_in peer{};
    peer.sin_port = htons(5000);
    queue.enqueue({5, NETWORK_STATUS_INACTIVE, peer});

    auto a = queue.dequeue();
    check(a && a->src == 3 && a->event == RESTART, "event keeps its key");
    auto b = queue.dequeue();
    check(b && b->src == 4 && b->event == COMMUNICATION_ERROR && b->causes.size() == 2, "communication error keeps every cause");
    if (b && b->causes.size() == 2) {
        check(b->causes[0].code == CAUSE_INVALID_STREAM_ID && b->causes[0].value == 5, "decoded cause value");
        check(b->causes[1].code == 0x0100 && b->causes[1].data == std::vector<uint8_t>{0xAB}, "unknown code keeps its data");
    }
    auto c = queue.dequeue();
    check(c && c->src == 5 && c->event == NETWORK_STATUS_INACTIVE && c->address.sin_port == htons(5000), "network status change keeps its address");
}

} // namespace

int main() {
    test_queue_order();
    test_payloads();
    return report();
}
