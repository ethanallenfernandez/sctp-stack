#ifndef SCTP_RECEIVE_QUEUE_HPP
#define SCTP_RECEIVE_QUEUE_HPP

#include <sctp/keys.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <vector>

struct Received_Message {
    Association_Key src{};
    std::vector<uint8_t> bytes;
    uint16_t stream{0};
    uint16_t ssn{0};
    uint32_t ppid{0};
    bool partial{false};
};

class Receive_Queue {
    public:
        void push(Received_Message message);
        std::optional<Received_Message> read_any();
        std::optional<Received_Message> read_from(Association_Key key);
        void clear();

        size_t buffered_bytes(Association_Key key);
        std::vector<Association_Key> take_read_keys();

    private:
        using Messages = std::map<Association_Key, std::deque<Received_Message>>;

        Received_Message take_locked(Messages::iterator it);

        Messages pending;
        Association_Key next_association_to_read{0};
        std::unordered_set<Association_Key> read_keys;
        std::mutex mutex;
};

#endif
