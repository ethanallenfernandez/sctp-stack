#include <sctp/queues/receive_queue.hpp>

#include <numeric>

void Receive_Queue::push(Received_Message message) {
    std::lock_guard<std::mutex> lock(mutex);
    pending[message.src].push_back(std::move(message));
}

std::optional<Received_Message> Receive_Queue::read_any() {
    std::lock_guard<std::mutex> lock(mutex);
    if (pending.empty()) return std::nullopt;

    auto it = pending.lower_bound(next_association_to_read);
    if (it == pending.end()) it = pending.begin();
    next_association_to_read = it->first + 1;
    return take_locked(it);
}

std::optional<Received_Message> Receive_Queue::read_from(Association_Key key) {
    std::lock_guard<std::mutex> lock(mutex);
    auto it = pending.find(key);
    if (it == pending.end()) return std::nullopt;

    return take_locked(it);
}

Received_Message Receive_Queue::take_locked(Messages::iterator it) {
    Received_Message message = std::move(it->second.front());
    it->second.pop_front();
    if (it->second.empty()) pending.erase(it);
    read_keys.insert(message.src);
    return message;
}

void Receive_Queue::clear() {
    std::lock_guard<std::mutex> lock(mutex);
    pending.clear();
    read_keys.clear();
}

size_t Receive_Queue::buffered_bytes(Association_Key key) {
    std::lock_guard<std::mutex> lock(mutex);
    auto it = pending.find(key);
    if (it == pending.end()) return 0;

    return std::accumulate(
        it->second.begin(), 
        it->second.end(), 
        size_t{0},
        [](size_t total, const Received_Message& m) { 
            return total + m.bytes.size(); 
        }
    );
}

std::vector<Association_Key> Receive_Queue::take_read_keys() {
    std::lock_guard<std::mutex> lock(mutex);
    std::vector<Association_Key> keys(read_keys.begin(), read_keys.end());
    read_keys.clear();
    return keys;
}
