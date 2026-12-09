#ifndef SCTP_TESTS_SUPPORT_HPP
#define SCTP_TESTS_SUPPORT_HPP

// Checks and polling waits for the tests. The socket helpers return with the
// endpoint (build plan step 10).

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

inline int failures = 0;

inline void check(bool cond, const std::string& what) {
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what.c_str());
    failures += !cond;
}

// main's exit status.
inline int report() {
    std::printf("\n%s (%d failure%s)\n", failures == 0 ? "ALL TESTS PASSED" : "TESTS FAILED", failures, failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}

template <typename Predicate>
bool wait_until(Predicate done, int timeout_ms) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!done()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

#endif
