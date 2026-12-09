#ifndef SCTP_RFC_KNOWN_FAILURES_HPP
#define SCTP_RFC_KNOWN_FAILURES_HPP

// Requirements that failed at the start of the re-architecture (baseline of
// docs/devs/re-architecture.md, phase 0). A failing check of one of these does
// not fail the run; remove an ID once its checks pass.

#include <set>
#include <string_view>

namespace rfc {

inline const std::set<std::string_view> known_failures = {
    "9260-3.3.2-7",
    "9260-3.3.2-9",
    "9260-3.3.3-9",
    "9260-3.3.3-11",
    "9260-3.3.5-2",
    "9260-5.1-14",
    "9260-5.1-18",
    "9260-5.2.2-8",
    "9260-5.2.6-3",
    "9260-6.1-23",
    "9260-6.2-17",
    "9260-6.4.1-2",
    "9260-6.7-2",
    "9260-6.7-6",
    "9260-6.7-7",
    "9260-6.10-6",
    "9260-6.10-7",
    "9260-7.2.5-1",
    "9260-7.2.5.2-1",
    "9260-8.3-6",
    "9260-8.3-8",
    "9260-8.4-1",
    "9260-9.1-7",
    "9260-10-5",
    "9260-10-7",
    "9260-10-8",
    "9260-12.4-2",
    "6951-5.5-3",
    "6951-5.5-4",
};

}

#endif
