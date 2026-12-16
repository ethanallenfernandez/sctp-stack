#ifndef SCTP_NOTIFICATION_QUEUE_HPP
#define SCTP_NOTIFICATION_QUEUE_HPP

#include <sctp/keys.hpp>
#include <sctp/protocol/sctp.hpp>

#include <mutex>
#include <optional>
#include <queue>
#include <vector>

enum class Notification_Event {
    COMMUNICATION_UP,
    COMMUNICATION_LOST,
    COMMUNICATION_ERROR,
    RESTART,
    SHUTDOWN_COMPLETE,
    NETWORK_STATUS_ACTIVE,
    NETWORK_STATUS_INACTIVE,
    PATH_CONFIRMED,
    PARTIAL_DELIVERY_ABORTED,
};

struct Notification {
    Association_Key src{};
    Notification_Event event;
    sockaddr_in address{};
    std::vector<error_cause> causes{};
};

class Notification_Queue {
    public:
        void enqueue(Notification notification);
        std::optional<Notification> dequeue();

    private:
        std::queue<Notification> queue;
        std::mutex mutex;
};

#endif
