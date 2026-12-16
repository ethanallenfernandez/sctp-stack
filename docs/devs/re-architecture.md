# Re-architecture spec

Status: **proposed**. Branch: `re-architect`.

This spec moves the protocol logic out of `SCTP_Socket` into a sans-IO core
made of two parts: a stateless `Responder` that answers association setup
before any state exists (§5.1), and an `Association` that is the TCB, from
COOKIE_WAIT until it closes. The behaviour on the wire stays the same.

The stack is rewritten from scratch to this design, as a simplified, clean
version of the previous implementation. That implementation is kept in
`archive/` as a reference for logic only (see `archive/README.md`): its types,
names, helpers and tests are not kept for compatibility, and are replaced
wherever something simpler does the job. In this spec, "today" and "as today"
mean that implementation.

- [Problem](#problem)
- [Goals and non-goals](#goals-and-non-goals)
- [Target architecture](#target-architecture)
- [The endpoint](#the-endpoint)
- [The responder](#the-responder)
- [The association](#the-association)
- [Association setup](#association-setup)
- [State and closing](#state-and-closing)
- [Components](#components)
- [Timers](#timers)
- [Transmission](#transmission)
- [Data ownership](#data-ownership)
- [Code map: where to find the old code](#code-map-where-to-find-the-old-code)
- [Build plan](#build-plan)
- [Testing](#testing)
- [Invariants](#invariants)
- [Decisions](#decisions)

---

## Problem

1. **The code is split by mechanism, not by concern.** `handlers.cpp` holds
   everything inbound, `timers.cpp` everything that fires on expiry, and
   `event_loop.cpp` everything outbound. So a single concern such as congestion
   control is spread across all three: cwnd grows in `handle_sack`, collapses in
   `handle_t3_expiration`, and is read in `send_allowances` /
   `prepare_data_packet`. Changing one concern means touching every file.
2. **`SCTP_Socket` is a god object.** It has about 110 private members, and the
   TCB is passive data that any of them can change. Every handler opens with
   `find_tcb(key)` → null check → state check.
3. **Side effects come from everywhere.** 43 call sites push into `sends`,
   `expirations`, `receives` or `notifications` directly from inside protocol
   logic.
4. **State transitions are scattered.** `state =` is written in the handlers, the
   timers, the API and `do_next_shutdown_step`.
5. **Setup is tangled with the endpoint.** Cookie signing, the §5.2 collision
   cases and a restart that resets a TCB in place all run inside `SCTP_Socket`
   with direct access to its maps and queues.
6. **Workarounds that exist only because of 2–5.** Examples:
   `remove_retransmissions_of_type`, `requeue_bundled_sack`, the
   `thread_local inbound_datagram`, and the `Deliverable retry` stored inside
   timer entries.

## Goals and non-goals

Goals:

- A change to one RFC concern touches one file, plus `association.cpp` only if
  the data passed between components changes.
- The responder holds no per-peer state and allocates nothing before a valid
  COOKIE ECHO (§5.1). The initiator's TCB is an `Association` in COOKIE_WAIT
  (§4).
- `Association::advance` is the only code that changes an association's state.
  It works out the next state from facts already recorded, with no event
  construct.
- The core (responder and association) performs no I/O: no sockets, queues,
  mutexes or clock reads.
- Fewer, simpler types than the archive. A struct exists only when no
  existing type carries the same data.
- Behaviour on the wire is identical before and after. The archived tests are
  a catalogue of cases to cover: each is ported, rewritten freely against the
  new code, as soon as the code it needs exists (see
  [Build plan](#build-plan)). The accepted deviations, and the places where
  the archive broke RFC 9260 and is fixed, are listed in
  [Decisions](#decisions).

Non-goals:

- No new public calls. The existing ones may change shape where that makes
  them simpler.
- No change to the threading model (one event loop thread and one
  `associations_mutex`).
- No new features.

---

## Target architecture

Five layers, drawn once for each half of the round trip. Layer 1 is at the top
of both.

**Down: sending and control**

```mermaid
flowchart TB
    ULP["Application threads (ULP)"]

    subgraph L1["1 · Public API"]
        SEND["sctp_send_data"]
        CTRL["Control<br/>sctp_associate, sctp_shutdown,<br/>sctp_abort, heartbeat, set_primary"]
    end

    subgraph L2["2 · Thread crossing"]
        LOCK["associations_mutex"]
        RQ["Receive_Queue"]
    end

    subgraph L3["3 · Protocol core (sans-IO)"]
        RSP["Responder<br/>stateless · INIT · cookies"]
        ASC["Association<br/>setup · shutdown · Paths · Sender · Receiver"]
    end

    subgraph L4["4 · Event loop"]
        GLUE["live · open · collect · retire"]
        TX["Outbound<br/>orphans, then poll_transmit()<br/>round-robin, sendto, on_sent"]
    end

    subgraph L5["5 · I/O"]
        NET(("UDP sockets"))
    end

    ULP -- "message" --> SEND
    ULP -- "associate / shutdown / abort / ..." --> CTRL
    SEND -- "lock, submit, wake" --> LOCK
    CTRL -- "lock, call, wake" --> LOCK
    LOCK -- "construct, submit, shutdown, abort, ..." --> ASC
    RQ -- "unread count (on_read)" --> ASC
    ASC -- "closing" --> GLUE
    ASC -- "poll_transmit" --> TX
    RSP -- "INIT ACK, Stale Cookie ERROR (orphans)" --> TX
    GLUE -- "farewells (orphans)" --> TX
    TX -- "sendto" --> NET

    classDef loop fill:#e8f4ea,stroke:#3a7d44,color:#1a1a1a
    classDef queue fill:#eef2fb,stroke:#3a5a9d,color:#1a1a1a
    class GLUE,TX loop
    class LOCK,RQ queue
```

**Up: receiving and time**

```mermaid
flowchart BT
    ULP["Application threads (ULP)"]

    subgraph L1["1 · Public API"]
        RECV["sctp_recv_data<br/>sctp_recv_data_from"]
        NOTE["sctp_recv_notification"]
    end

    subgraph L2["2 · Thread crossing"]
        RQ["Receive_Queue<br/>unread messages<br/>+ keys read since last pass"]
        NQ["Notification_Queue"]
    end

    subgraph L3["3 · Protocol core (sans-IO)"]
        RSP["Responder<br/>stateless · INIT · cookies"]
        ASC["Association<br/>setup · shutdown · Paths · Sender · Receiver"]
    end

    subgraph L4["4 · Event loop"]
        DMX["Inbound<br/>recvfrom, checksum, parse,<br/>strip unknown chunks, lookup,<br/>route, OOTB, ICMP"]
        TMO["Timeouts<br/>poll(), min over next_deadline()"]
    end

    subgraph L5["5 · I/O"]
        NET(("UDP sockets"))
    end

    NET -- "datagrams, ICMP" --> DMX
    DMX -- "INIT, COOKIE ECHO" --> RSP
    DMX -- "receive, on_init, on_packet_too_big" --> ASC
    TMO -- "on_timeout" --> ASC
    RSP -. "opened cookie → construct (open)" .-> ASC
    ASC -- "messages (collect)" --> RQ
    ASC -- "notifications (collect)" --> NQ
    RQ -- "read" --> RECV
    NQ -- "dequeue" --> NOTE
    RECV -- "bytes" --> ULP
    NOTE -- "notification" --> ULP

    classDef loop fill:#e8f4ea,stroke:#3a7d44,color:#1a1a1a
    classDef queue fill:#eef2fb,stroke:#3a5a9d,color:#1a1a1a
    class DMX,TMO loop
    class RQ,NQ queue
```

| # | Layer | Runs on | Holds |
|---|---|---|---|
| 1 | **Public API**: the `sctp_*` calls | application threads | nothing |
| 2 | **Thread crossing**: `associations_mutex`, `Receive_Queue`, `Notification_Queue` | shared by both sides | what one thread side hands the other |
| 3 | **Protocol core**: `Responder` and every `Association`, sans-IO | the loop thread, or an application thread holding the lock | all protocol state |
| 4 | **Event loop**: Inbound, Timeouts, Outbound, and the glue (`live`, `open`, `collect`, `retire`) | the loop thread | the association map, `peer_addresses`, `orphans` |
| 5 | **I/O**: the UDP sockets | the loop thread | sockets |

Two rules give the model:

1. **Data moves only between neighbouring layers.** A message goes down
   1 → 2 → 3 → 4 → 5 and comes up 5 → 4 → 3 → 2 → 1. At any moment exactly one
   layer owns it: the association, the packet in hand, the socket, or a queue.
2. **The core is passive. It never calls anything; everything calls into it.**
   The API calls in, holding the lock in layer 2, to send and control. The event
   loop calls in for everything else, including the two places where data
   crosses between layers 3 and 2: `collect` moves the core's output up into the
   queues, and `on_read` hands the unread count down. In both cases the data
   still crosses only neighbouring layers. The loop thread is simply the one
   making the call.

In code, layers 1, 2, 4 and 5 are the endpoint (`SCTP_Socket`, `src/endpoint/`)
and layer 3 is `src/responder/` and `src/association/`.

| Module | Knows about | Never knows about |
|---|---|---|
| **Endpoint** (`src/endpoint/`) | sockets, threads, locks, the clock, demux maps, the two queues, orphans | SCTP states, tags, TSNs, cwnd, which timers exist |
| **Responder** (`src/responder/`) | INIT validation, INIT ACK, cookie signing and verification | associations, sockets, mutexes, queues, the clock |
| **Association** (`src/association/`) | everything RFC 9260 does from COOKIE_WAIT until closing | sockets, mutexes, queues, the clock, the cookie secret, other associations |

An association's INIT handler uses the responder to answer a colliding INIT
(§5.2.1, §5.2.2), so `src/association/` may include `responder/responder.hpp`.
The responder never includes anything from `association/`.

### The wire boundary

Every byte buffer is read and written in `src/wire/`. The endpoint deserializes
each datagram into an `SCTP_Packet` before `route`, and serializes a
`Outbound_Packet`'s packet just before `sendto`. The responder and the association
see only structs: neither reads a field out of bytes, sums header sizes or knows
the byte order. That lets the protocol logic be driven
with structs alone and the codec be tested and fuzzed on its own.

The rule for what stays bytes: what the stack sends back unchanged is never
decoded. That is the peer's State Cookie in an INIT ACK, the peer's HEARTBEAT,
and the parameters and chunks reported as unrecognized. Everything else is
decoded, apart from what the stack cannot interpret: User Data, an Upper Layer
Abort Reason, the information of a cause with an unknown code. Our own State
Cookie is the one exception: the peer echoes it, but it stays bytes until
`Cookie_Auth` has checked the MAC, which covers the exact bytes. Our
`heartbeat_chunk_value`, also echoed by the peer, has no MAC and is decoded.

Step 4 of the build plan typed the structs all the way down:

| Content | Now | Typed |
|---|---|---|
| INIT and INIT ACK parameters | raw TLVs in `optional_parameters`, read with `scan_parameters`, `find_parameter`, `find_ipv4_addresses`, written with `append_parameter` | named fields for each parameter of §3.3.2 and §3.3.3. The parser applies the §3.2.1 stop, skip and report rules to types RFC 9260 does not define, skips a defined parameter that is in the wrong chunk, and keeps each parameter to report as the raw bytes that arrived, since they are sent back unchanged |
| State Cookie | bytes in the INIT ACK parameter and the COOKIE ECHO | stays bytes: the one exception. Ours is authenticated over the exact bytes that arrived, so `Cookie_Auth` is its codec: `generate` serializes and signs, `verify` checks the MAC and then decodes. The responder still sees only a `State_Cookie`. The peer's, in an INIT ACK received, is echoed unchanged |
| HEARTBEAT info | bytes, decoded by a codec in the handlers | in a HEARTBEAT received: the peer's, the whole chunk value kept as bytes and returned unchanged (§8.3). In a HEARTBEAT ACK received: ours, decoded |
| Error causes | `error_cause{code, info bytes}`, read and built in the handlers | one `error_cause` struct whose fields are decoded by code (Stale Cookie, Invalid Stream Identifier, Unrecognized Parameters, Unresolvable Address, ...); an unknown cause kept as bytes |
| Encoded sizes | header constants summed in places | answered by `wire/`, as `data_chunk_wire_size` already is: DATA bundling under the PMTU, PLPMTU probe padding, SACK fitting |
| Malformed contents | thrown, or skipped by the reader | recorded in the struct when the RFC answers them rather than dropping the packet, so the protocol code can reply (for example Missing Mandatory Parameter for an INIT ACK without a State Cookie, §3.3.10.2). Only a malformed packet throws |

As built, in `include/sctp/protocol/sctp.hpp`:

- `init_chunk_value::parameters` is an `init_parameters`: one field per
  parameter of §3.3.2 and §3.3.3 (a vector for those that repeat, an optional
  for the rest, the first one kept), `to_report` for §3.2.1, and `errors`, each
  a `parameter_error` of kind `MALFORMED` (a bad length: the parameter is
  ignored) or `MISSING` (an INIT ACK without a State Cookie) with the parameter
  type. `to_report` and `errors` are filled by parsing and never serialized.
- `error_cause` is one struct for every cause of §3.3.10: the `code`, and three
  fields each code reads by its shape. `value` holds the single number (Stream
  Identifier, Measure of Staleness, TSN, an Unresolvable Address's parameter
  type, an Unrecognized Chunk's type and flags); `list` the numbers that repeat
  (Missing Param Types, New Addresses); `data` the bytes carried unchanged. The
  codec is a `switch` on the code. An unknown code keeps its information in
  `data`, so nothing a peer sends is lost on its way to the ULP. A cause of a
  known code whose information does not decode is dropped, so a field is never
  read from a cause that did not decode.
- Heartbeat chunk values are split by who wrote the info.
  `heartbeat_chunk_value` is ours (nonce, send time, then the destination
  address and port, all in host order, 22 bytes on the wire): in a HEARTBEAT we
  send and the HEARTBEAT ACK that answers it. `peer_heartbeat_chunk_value` is
  the peer's: the whole chunk value of a HEARTBEAT received, which §8.3 echoes
  with every TLV unchanged in the HEARTBEAT ACK. A received HEARTBEAT ACK whose Heartbeat Info is not 22 bytes
  cannot be ours and is dropped.

### Endpoint modules

Each module is a set of `SCTP_Socket` member functions in its own file. None of
them holds protocol state.

| Module | File | Does | Calls into the core |
|---|---|---|---|
| Public API | `endpoint/api.cpp` | the `sctp_*` calls, lifecycle | constructs the association for `sctp_associate`; `submit` and the control methods on `live(key)` under the lock |
| Inbound | `endpoint/inbound.cpp` | `recvfrom`, checksum, parse, port check, strip unknown chunks, key lookup, `route`, `answer_ootb`, ICMP errors | `Responder::open_cookie` / `answer_init`, `Association::receive` / `on_init` / `on_packet_too_big` |
| Timeouts | `endpoint/event_loop.cpp` | the loop thread and the order of a pass, `poll()`, wakeup pair, the poll timeout | `on_read` for keys read, `next_deadline` / `on_timeout` on each association |
| Outbound | `endpoint/outbound.cpp` | the send pass: orphans first, then round-robin over associations, `sendto`, back-off on failure | `start_transmission_opportunity`, `poll_transmit`, `on_sent` |
| Glue | `endpoint/endpoint.cpp` | `live`, `open`, `collect`, `retire`, `peer_addresses` upkeep | construction, `take_*`, `closing` |

### The public API

| Side | Calls | Path |
|---|---|---|
| Send | `sctp_send_data` | Lock, `live(key)->submit(...)`, unlock, wake |
| Receive | `std::optional<Received_Message> sctp_recv_data()`, `std::optional<Received_Message> sctp_recv_data_from(Association_Key)` | Take one message, or one partial-delivery piece, from `Receive_Queue`, whole and by value; empty when there is none. The queue records the key as read, and the read wakes the loop |
| Notification | `std::optional<Notification> sctp_recv_notification()` | Dequeue `Notification_Queue` |
| Control | `sctp_associate` | Takes the outbound stream count (§11.1.2 ASSOCIATE). Lock, allocate the key, construct an `Association` in COOKIE_WAIT, register its address, wake |
| Control | `sctp_shutdown`, `sctp_abort`, `sctp_change_heartbeat`, `sctp_request_heartbeat`, `sctp_set_primary` | Lock, the method on `live(key)`, wake |
| Lifecycle | `sctp_bind(x)`, `sctp_run`, `sctp_close` | `sctp_run` also configures the responder. `sctp_close` waits up to `CLOSE_DRAIN_TIMEOUT` for orphans to go out |

Every status that depends on the association's state is returned by the
association itself, under the same lock hold as the action. An association in
COOKIE_WAIT or COOKIE_ECHOED returns `NOT_ESTABLISHED` from `submit` and
`request_heartbeat`, as today.

---

## The endpoint

`SCTP_Socket` keeps its public calls. Privately it shrinks to:

```cpp
std::unordered_map<Association_Key, std::unique_ptr<Association>> associations;
std::unordered_map<Peer_Key, Association_Key, Peer_Key_Hash> peer_addresses;
Responder responder;                     // owns the cookie secret
std::deque<Outbound_Packet> orphans;         // packets no association owns
Receive_Queue receives;
Notification_Queue notifications;
// sockets, wakeup pair, thread, mutex, send back-off time as today
```

`Association` is forward-declared in `socket.hpp`. `association.hpp` moves from
`include/sctp/protocol/` to `src/association/`, together with `Association_State`,
which nothing outside `src/` uses. `Association_Key` and `Peer_Key` stay public.

An `Association_Key` is assigned once: by `sctp_associate`, or by `open` when a
verified COOKIE ECHO finds no association. It is kept across a restart and is
given to the association at construction, which stamps it on its notifications
and packets. The key is all the ULP ever sees.

### Reaching an association

Every endpoint path that calls into an association looks it up through `live`:

```cpp
Association* SCTP_Socket::live(Association_Key key) {
    auto it = associations.find(key);
    return it == associations.end() || it->second->closing() ? nullptr : it->second.get();
}
```

Once `closing()` is set, an association is invisible to the endpoint until
`retire` destroys it. The API gets `NO_ASSOCIATION`, and a later packet in the
same batch is answered as OOTB, the same as today, where the association is
destroyed straight away. A closing association's `next_deadline()` is
`nullopt`, so Timeouts skips it too.

### Creating and destroying

Only the endpoint creates or destroys an association:

| Function | When | Does |
|---|---|---|
| `sctp_associate` | the ULP asks | allocates a key, constructs from `Initiate`, registers the address |
| `open(key, cookie, opening, now)` | `route`, for a verified COOKIE ECHO with no live association, or a restart | allocates a key if none is given, constructs from the `State_Cookie` with `COMMUNICATION_UP` or `RESTART`, registers the cookie's addresses |
| `retire(key)` | `collect`, or `route` for a restart | flushes the association, puts its farewell (if any) on `orphans`, erases the `peer_addresses` entries that still point at its key, destroys it |

`retire` runs only on the loop thread. Its `Close` notification arrives
through the flush like any other output (see [Closing](#closing)).

### Collecting output

An association's received messages and notifications stay inside it until `collect`
takes them, once per loop pass, after every input and before the send pass:

```cpp
void SCTP_Socket::flush(Association_Key key, Association& assoc) {
    for (Received_Message& m : assoc.take_messages()) receives.push(std::move(m));
    for (Notification& n : assoc.take_notifications()) notifications.enqueue(std::move(n));
}

void SCTP_Socket::collect() {
    std::vector<Association_Key> closed;
    for (auto& [key, assoc] : associations) {
        flush(key, *assoc);
        if (assoc->closing()) closed.push_back(key);
    }
    for (Association_Key key : closed) retire(key);
}
```

This is the only way an association's output reaches a queue, and it applies to
all output, including output from setup. A new association's COMMUNICATION_UP sits in its
own notifications, and its COOKIE ACK sits in its own `control_`, which
`poll_transmit` returns first. `orphans` holds only what no association owns:
the responder's replies, OOTB answers and farewells.

Because `collect` runs before the send pass, a farewell leaves in the pass that
closed the association, and received messages reach `Receive_Queue` in the pass that
made them. Output from a control call on an application thread waits in the
association until the next pass, which the call's wake starts.

### The unread count

`Receive_Queue` is the single source of truth for unread bytes. Reads never take
`associations_mutex` and record the key read. At the start of each pass the loop
calls `on_read(receives.buffered_bytes(key), now)` on `live(key)` for each key
in `receives.take_read_keys()`. `Receiver` keeps the last count it was given
plus the bytes it has delivered since. Reads after that count can only make it
too high, so the advertised window is never too large. If the count has fallen,
the association runs today's window-update check (`maybe_send_window_update`).

### Routing a datagram

Inbound checks the checksum, parses, applies today's port and INIT checks from
`validate_verification_tag`, and strips unknown chunks by their upper two type
bits, collecting the causes to report. A lead COOKIE ECHO is opened before the
lookup, because the association it names is found from the cookie's addresses,
not the packet's source. What the demux learned travels with the packet:

```cpp
struct Inbound_Datagram {
    sockaddr_in src;
    in_addr local;
    std::optional<State_Cookie> cookie;     // a lead COOKIE ECHO whose cookie verified
    std::vector<error_cause> unrecognized;
};
```

```cpp
void SCTP_Socket::route(const SCTP_Packet& pkt, Inbound_Datagram& in, Time now) {
    Association_Key key = lookup(pkt, in);   // by source address, then by the addresses an INIT lists
    if (leads_with(pkt, COOKIE_ECHO)) {
        in.cookie = responder.open_cookie(pkt, in);
        if (!in.cookie) return;
        key = association_at(cookie_key(*in.cookie));
    }
    Association* a = live(key);
    if (leads_with(pkt, INIT)) {
        if (a) return a->on_init(pkt, in, responder, now);
        if (auto reply = responder.answer_init(pkt, in, now)) orphans.push_back(std::move(*reply));
        return;
    }
    if (in.cookie && !a) {
        if (Cookie_Auth::staleness(*in.cookie, now)) return orphans.push_back(stale_cookie_error(pkt, in));
        std::tie(key, a) = open(std::nullopt, *in.cookie, Notification_Event::COMMUNICATION_UP, now);
    }
    if (!a || !a->receive(pkt, in, now)) return answer_ootb(pkt, in);
    if (const auto& c = a->closing(); c && c->restart) {
        State_Cookie cookie = *c->restart;
        retire(key);
        std::tie(key, a) = open(key, cookie, Notification_Event::RESTART, now);
        a->receive(pkt, in, now);
    }
    register_addresses(key, a->take_new_addresses());
}
```

A new or restarted association is handed the **whole** packet, COOKIE ECHO
included. Its tags match the cookie's, so its COOKIE ECHO handler takes case D
(§5.2.4) and queues the COOKIE ACK. The rest of the packet is then processed
like any other, with DATA bundled behind the COOKIE ECHO SACKed immediately, as
today. There is no "rest of the packet" hand-off.

`receive` returns false only when §8.4 treats the packet as out of the blue for
that association, for example a SHUTDOWN ACK in COOKIE_WAIT. `route` registers
any addresses the association learned (from an INIT ACK or §5.2.4 B) straight
away, so the next datagram in the batch finds it.

ICMP PTB: find the association from the quoted packet, then
`live(key)->on_packet_too_big(destination, size, quoted_tag, now)`.

### One pass of the event loop

1. `poll()` until a socket is readable, the wakeup pair fires, or the earliest
   deadline arrives: the minimum of every `assoc->next_deadline()` and the send
   back-off time.
2. For every key in `receives.take_read_keys()`: `on_read` on `live(key)`.
3. Receive datagrams and ICMP errors, then `route` each.
4. For each live association whose deadline has passed: `on_timeout(now)`.
5. `collect()`.
6. Send pass, as described in [Transmission](#transmission).

---

## The responder

The responder answers what arrives before any TCB exists, and signs and opens
cookies for everyone. It holds no per-peer state: its only members are its
configuration and the cookie secret.

```cpp
struct Valid_Init {                 // a parsed INIT that passed validation
    SCTP_Common_Header header;
    init_chunk_value init;
    std::vector<sockaddr_in> addresses;
    std::vector<std::vector<uint8_t>> to_report;  // unrecognized parameters to report
    uint32_t lifespan_increment_ms;
};

struct Init_Tags {                  // what an existing TCB puts in the INIT ACK and cookie
    uint32_t local_tag, local_tsn, local_tie_tag, peer_tie_tag;
};

class Responder {
public:
    void configure(uint16_t local_port, std::vector<in_addr> advertised);   // at sctp_run

    // The INIT ACK, or the ABORT refusing the INIT, for an INIT with no TCB.
    std::optional<Outbound_Packet> answer_init(const SCTP_Packet&, const Inbound_Datagram&, Time now);

    // The two halves of answer_init, for an association's INIT handler.
    std::variant<Valid_Init, Outbound_Packet> check_init(const SCTP_Packet&, const Inbound_Datagram&);
    SCTP_Packet init_ack(const Valid_Init&, const Init_Tags&, Time now);

    std::optional<State_Cookie> open_cookie(const SCTP_Packet&, const Inbound_Datagram&);
    const std::vector<in_addr>& advertised() const;

private:
    Cookie_Auth cookies;            // takes `now` instead of reading a clock
    uint16_t local_port;
    std::vector<in_addr> advertised_;
};
```

`answer_init` is `check_init`, then fresh tags, then `init_ack`. An association
calls `check_init`, applies its own state's rules (§5.2.1, §5.2.2, §9.2), and
then calls `init_ack` with its tags. That keeps today's order: an invalid INIT is
refused before any state-dependent reply.

---

## The association

```cpp
struct Initiate {                   // sctp_associate
    sockaddr_in peer;
    uint16_t peer_sctp_port, local_port;
    uint16_t out_streams;           // the OS the INIT asks for (§11.1.2 ASSOCIATE)
    std::vector<in_addr> advertised;
};

class Association {
public:
    Association(Association_Key, const Initiate&, Time now);                    // COOKIE_WAIT
    Association(Association_Key, const State_Cookie&, Notification_Event opening, Time now);  // ESTABLISHED

    // Inputs
    Sctp_Status submit(uint16_t stream, const std::vector<uint8_t>& data, bool unordered, uint32_t ppid);
    void on_read(size_t ulp_unread, Time now);
    bool receive(const SCTP_Packet&, const Inbound_Datagram&, Time now);
    void on_init(const SCTP_Packet&, const Inbound_Datagram&, Responder&, Time now);
    void on_timeout(Time now);
    void on_packet_too_big(const sockaddr_in& destination, uint32_t size, uint32_t quoted_tag, Time now);
    Sctp_Status shutdown(Time now);
    void abort(std::vector<uint8_t> reason, Time now);
    Sctp_Status change_heartbeat(const sockaddr_in&, bool enabled, std::optional<std::chrono::milliseconds>, Time now);
    Sctp_Status request_heartbeat(const sockaddr_in&, Time now);
    Sctp_Status set_primary(const sockaddr_in&);

    // Outputs
    void start_transmission_opportunity();
    std::optional<Outbound_Packet> poll_transmit(Time now);
    void on_sent(Time now);
    std::optional<Time> next_deadline() const;
    std::vector<Received_Message> take_messages();
    std::vector<Notification> take_notifications();
    std::vector<sockaddr_in> take_new_addresses();
    const std::optional<Close>& closing() const;
    const Paths& paths() const;                    // for retire's peer_addresses upkeep

private:
    void advance(Time now);
    void close(Close);

    Association_Key key_;
    Association_State state_;
    TCB_Peer peer_;
    Setup setup_;                   // setup.cpp
    Shutdown shutdown_;             // shutdown.cpp
    Paths paths_;
    Sender sender_;
    Receiver receiver_;
    std::deque<Outbound_Packet> control_;
    std::optional<Close> close_;
    std::vector<Received_Message> messages_;
    std::vector<Notification> notifications_;
    std::vector<sockaddr_in> new_addresses_;
};
```

- `Time` is `std::chrono::steady_clock::time_point`, always passed in.
- The `Initiate` constructor starts in COOKIE_WAIT with an INIT due. The
  `State_Cookie` constructor starts in ESTABLISHED: it emits `opening` (COMMUNICATION_UP
  or RESTART) and starts heartbeats. These are today's two
  `init_new_association` overloads.
- A `Received_Message` is a whole message, or a partial-delivery piece of
  one, stamped with the association's key (see the partial delivery
  [decision](#decisions)). On §5.2.4 B, and when the association closes,
  `Receiver` discards whatever it was still reassembling.
- The `take_*` methods move their vectors out and leave them empty. Together
  with `poll_transmit` and `closing()` they are the association's only output.

Association methods are split across files by concern: `association.cpp` (the
pipeline, `dispatch`, `advance`, `close`, outputs), `setup.cpp` (§5),
`shutdown.cpp` (§9.2). The components' own files are listed under
[Components](#components).

### The receive pipeline

There is one fixed pipeline for every state. Per-state behaviour comes from
gates such as `transmits_data()`, `receives_data()` and `accepts_heartbeat()`,
not from separate classes per state.

```cpp
bool Association::receive(const SCTP_Packet& pkt, const Inbound_Datagram& in, Time now) {
    switch (check_tag(pkt, in)) {           // §8.5.1; a lead COOKIE ECHO with in.cookie passes
        case Tag::DROP: return true;
        case Tag::OOTB: return false;
        case Tag::OK: break;
    }
    paths_.record_arrival(in, now);
    on_arrival(now);                        // SHUTDOWN_SENT: clear errors, restart T2
    for (const SCTP_Chunk& chunk : control_chunks(pkt)) {
        dispatch(chunk, in, now);
        advance(now);
        if (close_) return true;
    }
    if (auto violation = receiver_.on_data(pkt, receives_data(), now)) return close(*violation), true;
    report_unrecognized(in.unrecognized);
    advance(now);
    return true;
}
```

`dispatch` is a switch over the chunk type that calls the handler for it. A
COOKIE ECHO is handled only as the first chunk, with `in.cookie`. `advance`
runs after every chunk, so each chunk is handled in the state the previous one
left behind, as today. For example, a SACK that drains the last outstanding
DATA in SHUTDOWN_PENDING has already moved the association to SHUTDOWN_SENT by
the time a SHUTDOWN bundled after it is handled. The DATA chunks are handed to
`Receiver` together. Nothing in them sets a state fact, so one `advance` after
them gives the same result as one after each. Every other input also ends with
`advance(now)`.

`on_init` runs `on_arrival` but not `record_arrival`, as today for an INIT-led
packet. It then takes the INIT rows of the [setup table](#association-setup).

---

## Association setup

Setup is ordinary association behaviour in `setup.cpp`. `Setup` holds what only
matters while forming: the T1 deadline, init retransmits, stale cookie retries,
the peer's cookie and reported parameters, the Cookie Preservative to send, and
whether an INIT or COOKIE ECHO is due. Its packets are built by `poll_transmit`
when due, never queued, so reaching ESTABLISHED before one leaves means it
simply never leaves.

| Case | Handled by | Result |
|---|---|---|
| INIT, no TCB (§5.1) | `Responder::answer_init` | INIT ACK or a refusing ABORT, on `orphans` |
| INIT in COOKIE_WAIT (§5.2.1) | `on_init` | INIT ACK with our own tag and TSN, to the primary |
| INIT in COOKIE_ECHOED (§5.2.1) or ESTABLISHED and later (§5.2.2) | `on_init` | ABORT if the INIT lists a new address; otherwise tie-tags drawn on the first collision, INIT ACK (our own tag and TSN in COOKIE_ECHOED) |
| INIT in SHUTDOWN_ACK_SENT (§9.2) | `on_init` | SHUTDOWN ACK |
| INIT ACK in COOKIE_WAIT | INIT ACK handler | records peer tag, TSN, rwnd, streams and addresses, and the cookie; `advance` moves to COOKIE_ECHOED with the COOKIE ECHO due. A refused INIT ACK closes with COMMUNICATION_LOST and an ABORT farewell |
| COOKIE ECHO, invalid cookie | `route` | dropped |
| COOKIE ECHO, no TCB, stale (§5.2.6) | `route` | Stale Cookie ERROR on `orphans` |
| COOKIE ECHO, no TCB, valid | `route`, then the new association | `open` (COMMUNICATION_UP), then case D: COOKIE ACK |
| COOKIE ECHO, stale, tags not both matching | COOKIE ECHO handler | Stale Cookie ERROR |
| §5.2.4 A | COOKIE ECHO handler | in SHUTDOWN_ACK_SENT: SHUTDOWN ACK + Cookie Received While Shutting Down. Otherwise `close(Close{.restart = cookie})`; `route` retires, opens (RESTART), and hands the packet over again: case D, COOKIE ACK |
| §5.2.4 B | COOKIE ECHO handler | new peer tag, initial TSN, a_rwnd and addresses; `Receiver` reset, discarding any message it was reassembling (PARTIAL_DELIVERY_ABORTED if one was in partial delivery); if forming, the `established` fact; otherwise confirmation probes armed. COOKIE ACK |
| §5.2.4 C | COOKIE ECHO handler | dropped |
| §5.2.4 D | COOKIE ECHO handler | if forming, the `established` fact. COOKIE ACK |
| COOKIE ACK in COOKIE_ECHOED | COOKIE ACK handler | the `established` fact |
| Stale Cookie ERROR in COOKIE_ECHOED (§5.2.6) | ERROR handler | clears the peer cookie and sets the Cookie Preservative; `advance` returns to COOKIE_WAIT with an INIT due. COMMUNICATION_LOST after `MAX_STALE_COOKIE_RETRIES` |
| T1 expiry | `on_timeout` | the INIT or COOKIE ECHO is due again, or COMMUNICATION_LOST after Max.Init.Retransmits |
| ABORT, other ERROR, HEARTBEAT, DATA, unrecognized chunks while forming | the ordinary handlers, through their gates | as today |
| `sctp_shutdown` / `sctp_abort` while forming | `shutdown` / `abort` | closes silently; `abort` sends an ABORT if the peer's tag is known |

---

## State and closing

An association's states are COOKIE_WAIT, COOKIE_ECHOED, ESTABLISHED,
SHUTDOWN_PENDING, SHUTDOWN_RECEIVED, SHUTDOWN_SENT and SHUTDOWN_ACK_SENT. There
is no CLOSED state: once `close_` is set, `live` hides the association and
`retire` destroys it.

Handlers record facts. `advance` is the only code that writes `state_`, apart
from the constructors' initial state. It is an `Association` member, so its edge
actions use the components directly:

```cpp
void Association::advance(Time now) {
    while (!close_) {
        switch (state_) {
            case COOKIE_WAIT:
                if (setup_.established) { state_ = ESTABLISHED; on_established(COMMUNICATION_UP, now); continue; }
                if (!setup_.peer_cookie) return;
                state_ = COOKIE_ECHOED; setup_.due = true;
                continue;
            case COOKIE_ECHOED:
                if (setup_.established) { state_ = ESTABLISHED; on_established(COMMUNICATION_UP, now); continue; }
                if (setup_.peer_cookie) return;
                state_ = COOKIE_WAIT; setup_.due = true;
                continue;
            case ESTABLISHED:
                if (shutdown_.peer) { state_ = SHUTDOWN_RECEIVED; continue; }
                if (shutdown_.requested) { state_ = SHUTDOWN_PENDING; continue; }
                return;
            case SHUTDOWN_PENDING:
                if (shutdown_.peer) { state_ = SHUTDOWN_RECEIVED; continue; }
                if (!sender_.drained()) return;
                state_ = SHUTDOWN_SENT;
                quiesce(); queue_shutdown(paths_.data_path()); start_t2(now); start_t5(now);
                continue;
            case SHUTDOWN_RECEIVED:
                if (!sender_.drained()) return;
                state_ = SHUTDOWN_ACK_SENT;
                quiesce(); queue_shutdown_ack(paths_.data_path()); start_t2(now);
                continue;
            case SHUTDOWN_SENT:
                if (!shutdown_.peer) return;
                state_ = SHUTDOWN_ACK_SENT;
                queue_shutdown_ack(paths_.reply_destination(*shutdown_.peer)); start_t2(now);
                continue;
            case SHUTDOWN_ACK_SENT:
                return;
        }
    }
}
```

`on_established` stops T1, emits the notification and starts heartbeats. The
`State_Cookie` constructor calls it too. Its COMMUNICATION_UP or RESTART
carries the peer's addresses and the negotiated outbound and inbound stream
counts (§11.2.4), so the ULP knows which streams `submit` accepts. For this,
`Notification`'s `address` becomes `std::vector<sockaddr_in> addresses` (one
entry for NETWORK_STATUS_* and PATH_CONFIRMED), and it gains `out_streams` and
`in_streams`.

Actions are attached to **edges**, not to states, because two edges into
SHUTDOWN_ACK_SENT behave differently today. From SHUTDOWN_RECEIVED, the SHUTDOWN
ACK goes to the data path and the association is quiesced. From SHUTDOWN_SENT,
it goes back to where the SHUTDOWN came from. The loop handles chained
transitions. For example, `sctp_shutdown` with nothing outstanding goes
ESTABLISHED → SHUTDOWN_PENDING → SHUTDOWN_SENT in one call.

### Facts

| Fact | Set by | Read in |
|---|---|---|
| `setup_.peer_cookie` | the INIT ACK handler; cleared by the Stale Cookie handler | COOKIE_WAIT, COOKIE_ECHOED |
| `setup_.established` | the COOKIE ACK handler, §5.2.4 B and D while forming | COOKIE_WAIT, COOKIE_ECHOED |
| `shutdown_.requested` | `Association::shutdown` | ESTABLISHED |
| `shutdown_.peer` (`std::optional<sockaddr_in>`: where it came from) | the SHUTDOWN handler, after `Sender` applies its cumulative TSN ack | ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_SENT |
| `Sender::drained()` | derived: cumulative TSN ack is next_tsn − 1 and nothing is waiting to be sent | SHUTDOWN_PENDING, SHUTDOWN_RECEIVED |

Only `peer_cookie` is ever cleared, by the Stale Cookie handler, which is the
one backward step in §5.2.6. A SHUTDOWN arriving again in SHUTDOWN_ACK_SENT is
not a transition: its handler resends the SHUTDOWN ACK and restarts T2, as
today.

### Closing

```cpp
struct Close {
    std::optional<Notification_Event> notify;   // none for a user abort or a restart
    std::vector<error_cause> causes;            // a received ABORT's causes, passed up with notify (§9.1)
    std::optional<Outbound_Packet> farewell;    // ABORT or SHUTDOWN COMPLETE, sent after the association is gone
    std::optional<State_Cookie> restart;        // §5.2.4 A: route opens the replacement
};

void Association::close(Close c) {
    if (close_) return;
    if (receiver_.drop_partial()) notify(PARTIAL_DELIVERY_ABORTED);   // an open partial delivery will not complete
    if (c.notify) notify(*c.notify, std::move(c.causes));
    close_ = std::move(c);
}
```

`close` is the only writer of `close_`, and the first call wins. Every cause
calls it explicitly at the point where the RFC ends the association:

| Cause | Close |
|---|---|
| Association.Max.Retrans exceeded (T3, T2 or heartbeat): `Paths::count_error` returns true | COMMUNICATION_LOST, no farewell |
| Max.Init.Retransmits, `MAX_STALE_COOKIE_RETRIES`, or a refused INIT ACK | COMMUNICATION_LOST, ABORT farewell for a refused INIT ACK |
| ABORT received | COMMUNICATION_LOST carrying the ABORT's causes, including any Upper Layer Abort Reason (§9.1); no farewell |
| Protocol violation found by a handler | COMMUNICATION_LOST, ABORT with the cause |
| DATA with no user data | COMMUNICATION_LOST, ABORT with No User Data |
| T5 expiry | COMMUNICATION_LOST, ABORT |
| SHUTDOWN ACK received in SHUTDOWN_SENT or SHUTDOWN_ACK_SENT | SHUTDOWN_COMPLETE notification, SHUTDOWN COMPLETE farewell |
| SHUTDOWN COMPLETE received in SHUTDOWN_ACK_SENT | SHUTDOWN_COMPLETE notification, no farewell |
| `Association::abort` (`sctp_abort`) | no notification, ABORT with a User-Initiated Abort cause if the peer's tag is known |
| `Association::shutdown` while forming | no notification, no farewell |
| §5.2.4 A | no notification, `restart` set |

---

## Components

| Component | File | Owns | RFC |
|---|---|---|---|
| `Paths` | `paths.cpp` | the path vector, the primary index, the association error count, destination selection; per path: status, heartbeat, RTO, PLPMTUD, `record_arrival` | §6.3.1, §8.1–8.3 |
| `Sender` | `sender.cpp` | the checks behind `submit`, outbound messages, SSNs, TSN assignment, outstanding map, acked retransmissions, peer rwnd, zero window probing, `Peer_Path::send`, fast retransmit and fast recovery, burst count, the ungated first retransmission | §6.1, §6.2.1, §6.3.2–6.3.3, §7.2.4 |
| `Receiver` | `receiver.cpp` | cumulative TSN, out-of-order map, duplicate TSNs, delayed SACK timer, our rwnd, reassembly, inbound streams, held messages, ULP-unread count (last `on_read` plus bytes delivered since) | §6.2, §6.5–6.6, §6.9 |
| congestion | `congestion.cpp` | free functions over `Path_Congestion&`: `grow`, `on_fast_retransmit`, `on_t3`, `decay_idle`, `initial_cwnd` | §7 |
| plpmtud | `plpmtud.cpp` | free functions over `Plpmtud&`, called only by `Paths` | §8, RFC 8899 |

Setup and shutdown are not components. Their state (`Setup`, `Shutdown`) is
plain data on the association, and their handlers are `Association` members in
`setup.cpp` and `shutdown.cpp`.

Components **never hold references to each other**. The association passes
values between them, and a component may take another by `const&` as an
argument. The one exception is `Sender`, which takes `Paths&` to write
`Peer_Path::send`. The congestion and PLPMTUD functions take only their own
struct, so the signature shows exactly what they can write.

Control packets are built in the handler, at the moment the RFC says to send
them, and appended to `control_` (see [Transmission](#transmission)).

SACK processing keeps today's order:

```cpp
void Association::on_sack(const sack_chunk_value& sack, const Inbound_Datagram& in, Time now) {
    Sack_Result r = sender_.process_sack(sack, paths_, now);   // per-path acks, RTT sample, violation
    if (r.violation) return close(Close{COMMUNICATION_LOST, abort_packet(in, CAUSE_PROTOCOL_VIOLATION)});
    paths_.on_ack(r.acks, r.rtt_sample, now);                  // RTO update, error clearing
    sender_.after_ack(r, paths_, now);                         // cwnd via congestion.cpp, T3 restarts, fast retransmit
}
```

`Sack_Result` is today's local `Path_Ack` vector plus the RTT sample and the
violation flag.

### Paths

`Paths` holds every destination in one vector, and the primary is an index into
it. `set_primary` only changes the index. A `Peer_Path` holds only
per-destination state, grouped by owner, so the type shows who writes what:

```cpp
struct Path_Send {                 // written by Sender only
    Path_Congestion cc;            // cwnd, ssthresh, partial_bytes_acked, data_sent_at, idle_decaying, ...
    std::optional<Time> t3;
    Time new_data_sent_at;
};

struct Peer_Path {                 // everything but `send` is written by Paths only
    sockaddr_in address;
    in_addr source;
    Path_Status status;            // confirmed, active, error_count
    Heartbeat hb;                  // enabled, outstanding, nonce, sent_at, next, period_start
    Rto rto;                       // has_srtt, srtt, rttvar, rto
    Plpmtud plpmtud;
    Path_Send send;
};

class Paths {
public:
    Peer_Path& operator[](size_t i) { return paths_[i]; }
    Peer_Path& primary() { return paths_[primary_]; }
    Peer_Path* find(const sockaddr_in&);
    Sctp_Status set_primary(const sockaddr_in&);
    bool count_error(Peer_Path&, Time now);    // true once Association.Max.Retrans is exceeded
    bool on_t3(size_t i, Time now);            // RTO back-off, count_error, black-hole check
    // data_path(), retransmission_path(), reply_destination(), on_ack(), heartbeats, ...
private:
    std::vector<Peer_Path> paths_;             // fixed order; the alternate-path choice walks it
    size_t primary_;
    uint16_t error_count_;                     // association-wide
    std::chrono::milliseconds hb_interval_;
};
```

Behaviour that touches one path only is a member of the sub-struct it writes.
Anything that also reads or writes cross-path state, such as `count_error` or
choosing a destination, is on `Paths`.

A T3 expiry touches both owners, so the association runs the two halves:

```cpp
void Association::on_t3(size_t i, Time now) {
    sender_.on_t3(paths_, i, now);   // clears send.t3, congestion::on_t3, marks for retransmission, ungated first retransmission
    if (paths_.on_t3(i, now)) close(Close{COMMUNICATION_LOST});
}
```

---

## Timers

Timers are plain deadlines held by whoever owns them:

| Timer | Owner | Stored as |
|---|---|---|
| T1-init, T1-cookie | `Setup` | `std::optional<Time> t1` |
| T2-shutdown, T5-guard | `Shutdown` | `std::optional<Time> t2, t5` |
| T3-rtx | `Sender` | per path, `Peer_Path::send.t3` |
| Delayed SACK | `Receiver` | `std::optional<Time> delayed_sack` |
| Heartbeat | `Paths` | per path, `Peer_Path::hb.next` |
| Zero window probe | `Sender` | `std::optional<Time> zero_window_probe` |
| PLPMTU probe, PMTU raise | `Paths` | per path, in `Peer_Path::plpmtud` |

`Association::next_deadline()` is the minimum over all of these, or `nullopt`
once `close_` is set. `on_timeout(now)` repeatedly fires the **earliest** due
timer, breaking ties by the order of the table above, then by path order. It
runs `advance` after each and stops once `close_` is set. Today's
`priority_queue` compares only the expiry time, so its order for ties is
unspecified; the new order is deterministic.

There is no timer queue. The endpoint takes the minimum of every association's
`next_deadline()` when it computes the `poll()` timeout. `Expiration_Queue`,
`Expiration_Timer_Type`, `Expiration_Key` and `Expiration_Fallback` are deleted.

T1 starts when the INIT or COOKIE ECHO actually leaves (`on_sent`), as today. T2
rebuilds its packet from the association, as today.

---

## Transmission

From the API's point of view, sending ends at `Association::submit`, which
appends the message to `Sender`'s outbound messages and assigns its SSN, so SSNs
follow acceptance order within a stream. `Sender` builds DATA packets only when
they can be sent.

```cpp
void Association::start_transmission_opportunity();
std::optional<Outbound_Packet> Association::poll_transmit(Time now);
void Association::on_sent(Time now);
```

`poll_transmit` returns, in priority order:

1. the head of `control_`: COOKIE ACK, SACK, HEARTBEAT, HEARTBEAT ACK, INIT ACK
   for a collision, SHUTDOWN, SHUTDOWN ACK, ERROR and ABORT replies, each
   **built in its handler** with the SACK contents, destination and source as of
   that moment, exactly as today's control queue holds them. Capped at
   `MAX_QUEUED_CONTROL`, beyond which new control packets are dropped, as today.
2. the INIT or COOKIE ECHO, built from `Setup` while forming and one is due.
3. a retransmission. The first packet after T3 expiry or Fast Retransmit is
   **not limited by cwnd** (§7.2.4, today's ungated `schedule_pending_retransmission`).
   `Sender::rtx_ungated_` is set by T3 and Fast Retransmit, and cleared by
   `on_sent`. Later retransmissions are limited by their destination's cwnd.
4. new DATA cut from the outbound messages, limited by cwnd, peer rwnd,
   Max.Burst and the AMDCS. TSNs are assigned only at this point, as today.

For 3 and 4, it also sets the I bit and bundles any pending delayed SACK, as
`prepare_data_packet` does. Outbound calls `start_transmission_opportunity()` on
an association the first time it polls it in a pass, which resets the burst
count.

**The packet in hand.** `poll_transmit` only builds a packet. It stays "in hand",
and the next `poll_transmit` returns it again, until `on_sent` commits it. The
endpoint calls `on_sent` only after `sendto` succeeds. If `sendto` fails, the
endpoint simply doesn't call `on_sent`, and there is nothing to undo.

Committing means the control entry is popped or the setup packet is no longer
due (T1 starts), T3 starts, peer rwnd is reduced, the RTT and heartbeat
timestamps are taken, and `rtx_ungated_` and the burst count are updated.
`on_sent` commits each DATA chunk against the outstanding map **as it is now**:
a chunk acknowledged while the packet was in hand is skipped, not made
outstanding again. The packet itself goes out unchanged. The peer treats a
retransmitted chunk it has already acknowledged as a duplicate, and ignores a
bundled SACK that has fallen behind (§6.2.1 D i). So no input has to know
whether a packet is in hand.

This replaces `requeue_bundled_sack`, `refill_*`, `remove_retransmissions_of_type`,
`remove_acked_retransmissions` and `schedule_pending_retransmission(gated)`.

The send pass:

```
for up to MAX_SEND_BATCH packets:
    take the next orphan, or else round-robin the next association with something to send
        (start_transmission_opportunity() the first time an association is polled in this pass)
    sendto
    ok:   orphan → pop it
          association → on_sent(now)
    fail: set the back-off time to now + SEND_RETRY_DELAY and end the pass
```

---

## Data ownership

| Today | Becomes |
|---|---|
| `Association_TCB::state` | `Association::state_` |
| `TCB_Peer` | `Association::peer_` |
| `Handshake` struct | `Association::setup_` (`Setup`), with T1, the peer cookie and the due flag |
| `Paths` struct + `Peer_Path` | `Paths`. `Paths::primary` changes from an address to an index. `Peer_Path` fields regroup into `status`, `hb`, `rto`, `plpmtud`, `send` |
| cwnd fields of `Peer_Path` | `Peer_Path::send.cc`, through `congestion.cpp` |
| `in_fast_recovery`, `fast_recovery_exit_tsn`, `burst_count` | `Sender` |
| `TCB_Send_Side` | `Sender` |
| `TCB_Receive_Side` | `Receiver` |
| `SCTP_Socket::cookie_authorizer` | `Responder::cookies` |
| `Expiration_Queue` entries | deadlines in each owner |
| `Send_Queue` control tier | `Association::control_`, plus `orphans` for packets with no association |
| `Send_Queue` retransmission / new data tiers | built on demand by `poll_transmit` |
| `TCB_Send_Side::outbound` filled by the API | `Sender`'s outbound messages, filled by `Association::submit` under the lock |
| `inbound_datagram` (`thread_local`) | `Inbound_Datagram`, passed as a parameter |

---

## Code map: where to find the old code

Where each piece of the archived implementation went in this design, for
reading it while writing the new code. "Deleted" means it has no counterpart
and should not be written again.

| Archive (`archive/src/socket/…` unless named) | Target |
|---|---|
| `api.cpp`: `sctp_associate` | `endpoint/api.cpp`: construct `Association(key, Initiate, now)` |
| `api.cpp`: `sctp_send_data` | `endpoint/api.cpp`: lock, `Association::submit` |
| `api.cpp`: `sctp_recv_data(_from)`, `finish_read`, `sctp_recv_notification` | `endpoint/api.cpp`, queue reads only; `finish_read` no longer takes `associations_mutex` |
| `api.cpp`: other `sctp_*` calls, `close_associations` | `endpoint/api.cpp`, direct calls on `live(key)` |
| `api.cpp`: `advertised_addresses` | `Responder::advertised` |
| `api.cpp`: `init_new_association` ×2 | the two `Association` constructors |
| `api.cpp`: `add_peer_addresses`, `forget_peer_addresses`, `remove_association` | `endpoint/endpoint.cpp`: `open` / `register_addresses` / `retire`; the TCB side becomes `new_addresses_` |
| `api.cpp`: `record_arrival` | `Paths::record_arrival` |
| `api.cpp`: `sctp_change_heartbeat`, `sctp_request_heartbeat`, `sctp_set_primary` bodies | `Paths` |
| `api.cpp`: `abandon_partial_delivery` | deleted: `Receiver` drops its reassembly buffer, and the closing notification tells the ULP |
| `event_loop.cpp`: `event_loop`, `next_poll_timeout`, `wake_event_loop` | `endpoint/event_loop.cpp` |
| `event_loop.cpp`: `run_receiving` | `endpoint/inbound.cpp` |
| `event_loop.cpp`: `run_sending`, `handle_send_packet`, `sending_socket` | `endpoint/outbound.cpp` |
| (new) | `endpoint/endpoint.cpp`: `collect`, `flush` |
| `api.cpp`: `find_tcb` | `endpoint/endpoint.cpp`: `live` |
| `event_loop.cpp`: `send_allowances`, `refill_*`, `arm_zero_window_probes`, `prepare_data_packet`, `requeue_bundled_sack`, `packet_sent`, `start_transmission_opportunity` | `Association::poll_transmit` / `on_sent` / `start_transmission_opportunity` and `Sender` (mostly deleted) |
| `event_loop.cpp`: `schedule_expirations_after_send` | `Association::on_sent` |
| `event_loop.cpp`: `schedule_expiration`, `cancel_expiration(s)`, `run_expire` | deleted |
| `handlers.cpp`: `handle_recv_packet` up to finding the key, port and INIT checks of `validate_verification_tag`, unknown-chunk stripping, `answer_ootb` | `endpoint/inbound.cpp` (`route`) |
| `handlers.cpp`: the rest of `validate_verification_tag` | `Association::check_tag` |
| `handlers.cpp`: `report_unrecognized_chunks`, `reply`, `packet_to`, `handle_abort`, `abort_association` | `association.cpp` |
| `handlers.cpp`: `handle_init` | `Responder::check_init` / `init_ack` / `answer_init`; the per-state part → `Association::on_init` in `setup.cpp` |
| `handlers.cpp`: `handle_cookie_echo` | verification → `Responder::open_cookie`; the no-TCB part → `route` + `open`; cases A–D → `setup.cpp`; the in-place restart → `Close::restart` + `route` |
| `handlers.cpp`: `handle_init_ack`, `handle_cookie_ack` | `setup.cpp` |
| `handlers.cpp`: `handle_error` | Stale Cookie → `setup.cpp`; COMMUNICATION_ERROR → `association.cpp` |
| `handlers.cpp`: `handle_shutdown*`, `do_next_shutdown_step` | `shutdown.cpp` (handlers recording facts) and `Association::advance` |
| `handlers.cpp`: `handle_sack` | `Sender::process_sack` → `Paths::on_ack` → `Sender::after_ack` |
| `handlers.cpp`: `handle_data_packet`, `send_sack`, `make_sack`, `receive_window`, `maybe_send_window_update` | `Receiver` |
| `handlers.cpp`: `handle_heartbeat`, `handle_heartbeat_ack` | `Paths` |
| `timers.cpp`: `handle_expiration` | deleted (dispatch becomes `on_timeout`) |
| `timers.cpp`: T1 part of `handle_expiration` | `setup.cpp` |
| `timers.cpp`: `handle_t3_expiration` | `Association::on_t3` → `Sender::on_t3` + `Paths::on_t3` |
| `timers.cpp`: `handle_t2/t5_expiration`, `restart_t2` | `shutdown.cpp` |
| `timers.cpp`: `record_data_sent`, `start_t3_if_stopped`, `restart_t3`, `schedule_pending_retransmission`, `handle_zero_window_probe_expiration` | `Sender` |
| `timers.cpp`: heartbeat functions, `count_path_error`, `clear_path_errors`, `update_rto`, `record_heartbeat_sent` | `Paths` |
| `plpmtud.cpp` | `association/plpmtud.cpp` (free functions, called by `Paths`); the lookup in `handle_icmp_ptb` / `run_icmp_errors` → `endpoint/inbound.cpp` |
| `internal.hpp` path helpers (`primary`, `data_path`, `retransmission_path`, `reply_destination`, `amdcs`, ...) | `Paths` member functions |
| `internal.hpp` flight helpers (`bytes_in_flight`, `cwnd_open`, `has_unacknowledged_data`), `initial_cwnd` | `Sender` / `congestion.cpp` |
| `internal.hpp` `cookie_source`, `cookie_key` | `responder/` |
| `internal.hpp` `generate_nonzero_tag` | `crypto/`, used by the responder and the association |
| `internal.hpp` heartbeat info codec, cause builders | `wire/` (see [The wire boundary](#the-wire-boundary)) |
| `Cookie_Auth::clock` | deleted; `generate` and `staleness` take `now` |
| `src/queues/send_queue.*`, `include/sctp/queues/send_queue.hpp` | deleted |
| `include/sctp/queues/deliverable.hpp`, `Delivery` in `association.hpp` | `Outbound_Packet` (`queues/outbound_packet.hpp`) and `Received_Message` (in `queues/receive_queue.hpp`), renamed for what they hold |
| `src/queues/receive_queue.*` | holds `Received_Message`s, each handed out as pushed, with the partial flag and SSN; adds `take_read_keys()`; `Message`, `Pending`, buffer-sized reads, piece merging and `abandon_open` deleted |
| `include/sctp/queues/notification_queue.hpp` types | stay in `notification_queue.hpp`, flattened: one `Notification_Event` enum named after RFC 9260 §11.2, with `address` and `causes` fields. `Notification_Type`, `Assoc_Change`, `Assoc_Change_State`, `Peer_Addr_State`, `Peer_Addr_Change` and `Remote_Error` deleted; CANT_STR_ASSOC becomes COMMUNICATION_LOST |
| `src/queues/expiration_queue.*` | deleted |

---

## Build plan

The new tree is built bottom-up in the order below, referencing the old logic
in the archive. Each step ends with `make test` passing, the new unit or
harness tests for what it added, and every archived test that the step makes
possible brought back. Bringing a test back means porting the cases it covers
from `archive/tests/` (or `archive/fuzz/`), rewritten as needed for the new
code: its structure, helpers and the internals it reads are not preserved. A
check that encoded a bug in the archive is changed together with the fix.

### Known failures

`tests/rfc/known_failures.hpp` has two lists:

- `baseline`: the requirements that failed in the archive. Copied over as is,
  and an entry is removed once it passes.
- `pending`: the requirements whose step has not been reached yet, each tagged
  with that step. Filled in when the RFC suites return in step 11, and emptied
  step by step: a step is not finished while it still has pending entries.

A failure of a listed requirement prints `XFAIL` (baseline) or `PENDING` and
does not fail the run.

### Phase 1: foundations

1. **Public types.** `include/sctp/protocol/sctp.hpp` (wire structs),
   `tsn.hpp` (serial number arithmetic), `include/sctp/status.hpp`,
   `include/sctp/platform/compat.hpp`, and `Association_Key` and `Peer_Key` in
   `include/sctp/keys.hpp`.
   - Brings back `tests/support.hpp` (its non-socket helpers only).
   - New: `tests/unit/tsn.cpp`.
2. **Wire format** (`src/wire/`): `bytes`, `serialize` (packets, parameters
   and the State Cookie), `checksum`, `builders`.
   - Brings back `tests/unit/wire.cpp` and `fuzz/fuzz_packet.cpp`.
   - New: `tests/unit/state_cookie.cpp`.
3. **Crypto** (`src/crypto/`): HMAC, random numbers and nonzero tags,
   `Cookie_Auth` with `generate` and the static `staleness` taking `now`, a
   `steady_clock::time_point` that step 6's `Time` aliases. `verify` returns an
   `std::optional<State_Cookie>`, empty when the cookie is not ours or does not
   match its packet, instead of filling arguments. `staleness` gives how
   far past its lifespan a verified cookie is (§5.1.5 step 3).
   `generate` takes the stream counts the INIT ACK advertises, so the cookie
   cannot disagree with it.
   - Brings back `tests/unit/hmac.cpp`, `tests/unit/random.cpp` and
     `fuzz/fuzz_state_cookie.cpp`.
4. **Typed contents** (`include/sctp/protocol/sctp.hpp`, `src/wire/`): the
   raw parameter, error cause and HEARTBEAT info bytes become the typed fields
   listed in [The wire boundary](#the-wire-boundary). `deserialize_sctp_packet`
   applies §3.2.1 and decodes our HEARTBEAT info, and the
   builders take typed values. `scan_parameters`, `find_parameter`,
   `find_ipv4_addresses` and `append_parameter` become file-local to `wire/`.
   - `tests/unit/wire.cpp` and both fuzzers follow the structs.
5. **Queues** (`include/sctp/queues/`, `src/queues/`): `Outbound_Packet`
   in `outbound_packet.hpp`; `Receive_Queue` with `Received_Message`, the
   message or partial-delivery piece it stores and hands out, with `take_read_keys` and
   `buffered_bytes`; and `Notification_Queue` with the notification types.
   `Send_Queue` and `Expiration_Queue` are not written.
   - New unit tests for both queues.

### Phase 2: association setup, end to end

6. **Responder** (`src/responder/`): `Time`, `Inbound_Datagram`,
   `Valid_Init`, `Init_Tags`, then `Responder`:
   `configure`, `check_init`, `init_ack`, `answer_init`, `open_cookie`.
   - `check_init` silently discards an INIT whose Initiate Tag is 0 (§3.3.2).
     The archive answered it with an ABORT: see
     [Fixes to the archive](#decisions).
   - `init_ack` offers an OS no larger than the INIT's MIS (§3.3.3)
     [9260-3.3.3-11]: the smaller of `LOCAL_OUT_STREAMS` and the INIT's MIS.
     The archive always offered `LOCAL_OUT_STREAMS`. The same count goes to
     `Cookie_Auth::generate`, so the cookie agrees with the INIT ACK.
   - New unit tests: INIT validation, the OS capped at the INIT's MIS, cookie
     round trip, staleness at a given `now`. `fuzz_state_cookie` is pointed at `open_cookie`.
7. **Congestion and paths** (`src/association/`): `congestion.cpp`, and the
   core of `Paths`: the path vector, primary index, `find`, `set_primary`,
   RTO (§6.3.1), path status, `count_error`, destination selection,
   `record_arrival`. Heartbeats and PLPMTUD come in step 14.
   - New unit tests for both, with no association involved.
8. **Association skeleton:** both constructors, `check_tag` (§8.5.1), the
   receive pipeline and `dispatch`, `advance`, `close`, `control_`,
   `poll_transmit` and `on_sent` for control packets, `next_deadline` and
   `on_timeout`, the take methods, ABORT and ERROR handling (§3.3.7, §3.3.10),
   reporting unrecognized chunks and parameters, and `Association::abort`.
9. **Setup** (`setup.cpp`): every row of the
   [setup table](#association-setup) that does not need the endpoint, T1, and
   the INIT and COOKIE ECHO built by `poll_transmit`.
   - The INIT asks for `Initiate::out_streams`. COMMUNICATION_UP and RESTART
     carry the address list and negotiated stream counts, with the
     `Notification` fields that needs (see `on_established` in
     [State and closing](#state-and-closing)).
   - New: the sans-IO harness. It drives two associations and a responder per
     side in memory, with a fake clock and programmable loss, reordering and
     duplication. It covers every setup row except the restart replacement,
     which needs `route` (step 10).
10. **Endpoint** (`src/endpoint/`): the new `include/sctp/socket.hpp`, then
   `endpoint.cpp` (`live`, `open`, `collect`, `flush`, `retire`,
   `peer_addresses`), `inbound.cpp` (`route`, `answer_ootb`, ICMP, UDP
   encapsulation), `outbound.cpp` (the send pass and orphans),
   `event_loop.cpp` and `api.cpp`. `submit` returns an error until step 13.
   - `sctp_associate` takes the outbound stream count and passes it in
     `Initiate`.
11. **Test access.** One `SCTP_Socket_Test_Access` for the new internals, in
    `tests/test_access.hpp`, replacing the per-file copies. Rebuild
    `tests/rfc/rfc_harness.hpp` on it: packets go in through `route` with an
    explicit `now`, packets come out through the send pass, and timers fire
    by moving `now` forward.
    - Brings back `tests/integration/event_loop.cpp`,
      `tests/integration/notifications.cpp` and
      `tests/protocol/unknown_chunks.cpp`.
    - Brings back all five `tests/rfc/rfc9260_*.cpp` suites, `rfc6951.cpp`
      and `rfc_requirements.md`, with every requirement that belongs to a
      later step listed in `pending`.

### Phase 3: data transfer and the rest of the protocol

12. **Receiver** (`receiver.cpp`): DATA (§6.2), SACK generation and delayed
    SACK, our rwnd, `on_read`, reassembly (§6.9) into whole messages, partial
    delivery when out of buffer and PARTIAL_DELIVERY_ABORTED, inbound streams
    (§6.5, §6.6). Each SACK is built in its handler and put on `control_`.
    - Brings back `tests/integration/reorder.cpp`.
13. **Sender** (`sender.cpp`): `submit`, SSNs, TSN assignment, tiers 3 and 4
    of `poll_transmit`, the packet in hand, `process_sack` and `after_ack`,
    T3, fast retransmit and fast recovery, Max.Burst, zero window probing,
    the ungated first retransmission.
    - Brings back `tests/integration/retransmission.cpp`,
      `tests/integration/reliability.cpp` and
      `tests/integration/fragmentation.cpp`.
14. **Heartbeats and PLPMTUD:** heartbeats in `Paths` (§8.3), path failure
    and confirmation, `change_heartbeat`, `request_heartbeat`; `plpmtud.cpp`
    and `on_packet_too_big`.
    - Brings back `tests/protocol/heartbeat.cpp`,
      `tests/protocol/encapsulation.cpp` and `tests/protocol/pmtu.cpp`.
15. **Shutdown** (`shutdown.cpp`): `Association::shutdown`, the SHUTDOWN
    family of handlers, T2, T5, and the shutdown edges of `advance`. Then the
    restart replacement through `route`.
    - Brings back `tests/protocol/shutdown.cpp`,
      `tests/protocol/flow_control.cpp`,
      `tests/integration/graceful_shutdown.cpp`,
      `tests/integration/streams.cpp`, `tests/integration/api_errors.cpp` and
      `tests/interop/kernel.cpp`.

### Phase 4: finish

16. **Check.** `pending` is empty and `baseline` lists nothing that the
    archive passed. `make asan`, `make tsan` and `make fuzz` run clean.
    Review the [invariants](#invariants).
17. **Docs.** Write the developer docs under `docs/devs/` for the new layout,
    and fold this spec into them.
18. **Remove the archive.** Delete `archive/` once every archived test has
    been brought back.

---

## Testing

The archived integration, interop and `tests/rfc/` tests go through the public
API or the wire, so once ported they show the new stack behaves as the old
one did on the wire. The white-box tests reach internals only through
`tests/test_access.hpp` (step 11).

- Unit tests cover the leaf modules (steps 2–7) without an association.
- The sans-IO harness (step 9) covers the core without sockets. Each step from
  8 to 14 adds harness tests for the sections it implements.
- White-box tests that needed internals only to build an association are moved
  onto the sans-IO harness as they come back.
- `fuzz_state_cookie` targets `Responder::open_cookie`. `fuzz_packet` gains a
  mode that feeds an established `Association` (step 13).

---

## Invariants

These must hold once the work is finished. They can be checked by review and by
grep:

1. An association's `state_` is written only by `Association::advance` and the
   constructors. `close_` is written only by `Association::close`, and the
   first call wins.
2. The responder holds no per-peer state. No `Association` exists for a peer
   whose cookie has not verified, unless the local ULP called `sctp_associate`.
3. The core has no threads, locks or queues of its own and never reads the
   clock: nothing under `src/association/` or `src/responder/` starts a
   thread, takes a lock, touches a `Receive_Queue` or `Notification_Queue`, or
   calls `steady_clock::now()`. It may include the queue headers, for the
   types it outputs, which live beside the queue that holds them.
4. Nothing under `src/responder/` includes a `src/association/` header.
5. Only the endpoint creates or destroys an association: `sctp_associate` and
   `open` create, `retire` destroys.
6. The endpoint calls into an association only through `live`. An association's
   output is `poll_transmit`, the `take_*` methods and `closing`, nothing else.
   `take_messages` and `take_notifications` are called only by `flush`.
7. No component holds a pointer or reference to another component. The
   congestion and PLPMTUD functions take only their own struct. `Sender`
   writes only `Peer_Path::send`; every other component takes `Paths` only as
   `const Paths&`.
8. The endpoint never branches on `Association_State`.
9. `sctp_recv_data(_from)` and `sctp_recv_notification` touch only their queue
   and never take `associations_mutex`. `sctp_send_data` holds it only for
   `submit`.
10. The core never calls the endpoint. Nothing under `src/association/` or
    `src/responder/` holds a callback, a pointer, or a reference to anything in
    `src/endpoint/`.
11. No queue sits between two pieces of code that run on the loop thread.
12. Only `src/wire/`, the endpoint and `Cookie_Auth` (for the State Cookie)
    touch encoded bytes. Nothing under `src/responder/` or `src/association/`
    calls `read_be*`, `append_be*`, `walk_tlvs` or a `serialize_*` function.

---

## Decisions

- **The initiator is an `Association`; only the responder is stateless.** §4
  creates the TCB on ASSOCIATE, and §5.2 is written per TCB state. A separate
  initiation object would repeat the ABORT, ERROR, HEARTBEAT and DATA handling
  and need a hand-off when it completed.
- **A restart replaces the association** (retire, then open) rather than
  resetting it in place, so construction is the only way an association's
  state is initialised.
- **No queue below the thread crossing.** Inbound, Timeouts, Outbound and the
  core all run on the loop thread, so a queue would decouple nothing. An
  outbound queue would also commit packets before `sendto`, and lose
  per-association priority.
- **Send and control calls run under the lock, not through a queue,** because
  their status depends on the association's current state. Checking a snapshot
  and appending later could accept a message after a SHUTDOWN had been
  processed.
- **One `collect` per pass, not a flush after each input.** Flushing after each
  input would run `retire` on application threads too, putting `orphans` and
  `peer_addresses` under a lock.
- **Commit on send (the packet in hand).** T3 and the RTT measurement start when
  the packet leaves, and a local send failure never looks like loss (§6.3.3,
  §7.2.3).
- **Paths in a vector with a primary index.** Every path is live at once, so
  every update finds its path in one place. The vector keeps the order paths
  were learned, which the alternate-path choice, heartbeat order and timer
  tie-breaking walk.
- **Scans instead of indexes.** `collect` and the deadline minimum scan every
  association each pass. If that shows up in a profile, the replacement is a set
  of keys touched this pass, and a `std::set<std::pair<Time, Association_Key>>`
  of cached deadlines.

- **Partial delivery only when out of buffer.** `Receiver` reassembles
  fragments (§6.9) in its own buffer and normally hands over only whole
  messages. Only when it "runs out of buffer space while still waiting for
  more fragments" does it hand the front of the message over early, as §6.9
  says it SHOULD. Out of buffer means the window can no longer take a
  full-size chunk: held bytes plus the PMDCS exceed the receive buffer. A zero
  window would be too late, because a peer stops sending once rwnd falls
  below a chunk and would stall until its zero window probe, one RTO later.
  At most one message is in partial delivery at a time. Each piece is its own
  `Received_Message` with the RECEIVE partial flag of §11.1.7 set, carrying
  its stream and SSN, until the last, which clears it. `Receive_Queue` never
  merges or drops pieces, so a whole message from another stream can sit
  between two pieces. A partial delivery cut short, by a close, a restart or
  a §5.2.4 B reset, gets no final piece: the association emits
  PARTIAL_DELIVERY_ABORTED instead. Its pieces reach `Receive_Queue` before
  the notification reaches `Notification_Queue`, because `flush` moves
  messages first.

**Accepted deviations**, both only in ordering across associations, never in
what a single peer sees:

- **Send order.** Today every association's control packets go before anyone's
  retransmissions, and every retransmission before anyone's new DATA. Afterwards
  that priority holds within each association but not across them.
- **Notification order.** Today a notification is queued the moment its event
  happens. Afterwards an association's notifications reach `Notification_Queue`
  at `collect` (or at `retire` for a restart), so each association's stay in
  order, but notifications from different associations in the same pass can
  arrive in a different order from today.

**Fixes to the archive**, where it broke RFC 9260. Each changes what a peer
sees. The requirement leaves `baseline` once it passes, and an archived test
that checked the old behaviour changes with the fix:

- **INIT with Initiate Tag 0.** The archive answered with an ABORT carrying
  Invalid Mandatory Parameter (`archive/src/socket/handlers.cpp`, `handle_init`).
  §3.3.2: "the receiver MUST silently discard the packet." An INIT with 0
  inbound or outbound streams still gets an ABORT, as §3.3.2 says it SHOULD.
  Requirement `9260-3.3.2-7` already checks the RFC behaviour and is in
  `baseline`.
