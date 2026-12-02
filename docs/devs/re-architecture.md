# Re-architecture spec

Status: **proposed**. Branch: `re-architect`.

This spec moves the protocol logic out of `SCTP_Socket` into two sans-IO
modules: a `Handshake` that runs association setup, and an `Association` that
exists only once setup has completed. The public API in
`include/sctp/socket.hpp` stays the same, and so does the behaviour on the wire.

- [Problem](#problem)
- [Goals and non-goals](#goals-and-non-goals)
- [Target architecture](#target-architecture)
- [The endpoint](#the-endpoint)
- [The handshake](#the-handshake)
- [The association](#the-association)
- [The state machine](#the-state-machine)
- [Components](#components)
- [Timers](#timers)
- [Transmission](#transmission)
- [Data ownership](#data-ownership)
- [Code map: where today's code goes](#code-map-where-todays-code-goes)
- [Migration plan](#migration-plan)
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
5. **Association setup is tangled into the TCB.** The initiator's COOKIE_WAIT /
   COOKIE_ECHOED TCB, the §5.2 collision cases, and the restart that resets a
   TCB in place all live in the same handlers as established-association logic.
6. **Workarounds that exist only because of 2–5.** Examples:
   `remove_retransmissions_of_type`, `requeue_bundled_sack`, the
   `thread_local inbound_datagram`, and the `Deliverable retry` stored inside
   timer entries.

## Goals and non-goals

Goals:

- A change to one RFC concern touches one file, plus `association.cpp` only if
  the data passed between components changes.
- No `Association` exists before a handshake completes. The responder allocates
  nothing before a valid COOKIE ECHO (§5.1).
- The state machine is the only code that changes an association's state. It
  works out the next state from facts already recorded, with no event construct.
- The handshake and the association perform no I/O: no sockets, queues, mutexes
  or clock reads.
- Behaviour on the wire is identical before and after, shown by the existing
  test suite passing at every migration step. The single accepted deviation is
  listed in [Decisions](#decisions).

Non-goals:

- No public API changes.
- No change to the threading model (one event loop thread and one
  `associations_mutex`).
- No new features.

---

## Target architecture

The architecture is drawn twice over the same five layers, once for each half
of the round trip. Layer 1 is at the top of both.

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
        HSK["Handshake<br/>responder · initiations · §5.2"]
        ASC["Association<br/>State_Machine · Paths · Sender · Receiver"]
    end

    subgraph L4["4 · Event loop"]
        GLUE["live · apply · collect · retire"]
        TX["Outbound<br/>orphans, then poll_transmit()<br/>round-robin, sendto, on_sent"]
    end

    subgraph L5["5 · I/O"]
        NET(("UDP sockets"))
    end

    ULP -- "message" --> SEND
    ULP -- "associate / shutdown / abort / ..." --> CTRL
    SEND -- "lock, submit, wake" --> LOCK
    CTRL -- "lock, call, wake" --> LOCK
    LOCK -- "initiate, shutdown, abort, ..." --> HSK
    LOCK -- "submit, shutdown, abort, ..." --> ASC
    RQ -- "unread count (on_read)" --> ASC
    HSK -- "Handshake_Result" --> GLUE
    ASC -- "closing" --> GLUE
    ASC -- "poll_transmit" --> TX
    GLUE -- "replies, farewells (orphans)" --> TX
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
        HSK["Handshake<br/>responder · initiations · §5.2"]
        ASC["Association<br/>State_Machine · Paths · Sender · Receiver"]
    end

    subgraph L4["4 · Event loop"]
        DMX["Inbound<br/>recvfrom, checksum, parse,<br/>strip unknown chunks, lookup,<br/>route, OOTB, ICMP"]
        TMO["Timeouts<br/>poll(), min over next_deadline()"]
    end

    subgraph L5["5 · I/O"]
        NET(("UDP sockets"))
    end

    NET -- "datagrams, ICMP" --> DMX
    DMX -- "INIT, COOKIE ECHO,<br/>packets for an initiation" --> HSK
    DMX -- "receive, on_packet_too_big" --> ASC
    TMO -- "on_timeout" --> HSK
    TMO -- "on_timeout" --> ASC
    HSK -. "Birth → construct / adopt (apply)" .-> ASC
    HSK -- "COMM_UP, RESTART,<br/>CANT_STR_ASSOC (apply)" --> NQ
    ASC -- "deliveries (collect)" --> RQ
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

Every edge in each diagram points the same way, so the layout engine keeps the
layers in order.

| # | Layer | Runs on | Moves data between |
|---|---|---|---|
| 1 | **Public API**: the `sctp_*` calls | application threads | the ULP and layer 2 |
| 2 | **Thread crossing**: `associations_mutex`, `Receive_Queue`, `Notification_Queue` | shared between both sides | layers 1 and 3 |
| 3 | **Protocol core**: `Handshake` and `Association`, side by side, sans-IO | the loop thread, or an application thread holding the lock | layers 2 and 4 |
| 4 | **Event loop**: Inbound, Timeouts, Outbound, and the glue (`live`, `apply`, `collect`, `retire`) | the loop thread | layers 3 and 5 |
| 5 | **I/O**: the UDP sockets | the loop thread | layer 4 and the network |

Data only ever moves between neighbouring layers. Calls do not follow the
stack: the core never calls out, so layer 4 also carries the core's output up
into layer 2 (`collect`), and the unread count from layer 2 down into the core
(`on_read`). See
[Data flow and call direction](#data-flow-and-call-direction).

In code, layers 1, 2, 4 and 5 are the endpoint (`SCTP_Socket`), and layer 3 is
two separate modules. These three code modules each depend only on the ones
below them. "Below" means "is called by": the endpoint calls into the handshake
and the association and polls them for output, and neither of them ever calls
the endpoint. The endpoint wraps the core on both sides, which is why it appears
as four of the five layers.

| Module | Knows about | Never knows about |
|---|---|---|
| **Endpoint** (`src/endpoint/`) | sockets, threads, locks, the clock, demux maps, the two queues, orphans | SCTP states, tags, TSNs, cwnd, which timers exist |
| **Handshake** (`src/handshake/`) | INIT, INIT ACK, COOKIE ECHO, COOKIE ACK, cookie signing and verification, initiations, §5.2 | sockets, mutexes, queues, the clock, anything in an association beyond `Handshake_View` |
| **Association** (`src/association/`) | everything RFC 9260 does once ESTABLISHED, up to closing | sockets, mutexes, queues, the clock, cookies, other associations |

The handshake may include `association/paths.hpp` and `association/tcb.hpp`
(`TCB_Peer`), because initiations hold the same path and peer state an
association starts from. The association never includes anything from
`handshake/`.

### Endpoint modules

The endpoint is split by direction. Each module is a set of `SCTP_Socket`
member functions in its own file. None of them holds protocol state.

| Module | File | Does | Calls into the core |
|---|---|---|---|
| Public API | `endpoint/api.cpp` | the `sctp_*` calls, lifecycle | `Association::submit` and the control methods on `live(key)` under the lock, `Handshake::initiate` |
| Inbound | `endpoint/inbound.cpp` | `recvfrom`, checksum, parse, strip unknown chunks, key lookup, `route`, `answer_ootb`, ICMP errors | `Handshake::claims` / `receive`, `Association::receive` / `on_packet_too_big` |
| Timeouts | `endpoint/event_loop.cpp` | the loop thread and the order of a pass, `poll()`, wakeup pair, the poll timeout as a minimum over every deadline and the send back-off time | `on_read` for keys read, `next_deadline` / `on_timeout` on the handshake and each association |
| Outbound | `endpoint/outbound.cpp` | the send pass: orphans first, then round-robin over associations, `sendto`, back-off on failure | `Association::poll_transmit` / `on_sent`, `Handshake::on_sent` |
| Glue | `endpoint/endpoint.cpp` | `live`, `apply`, `collect`, `retire`, `peer_addresses` upkeep | construction, `adopt`, `take_deliveries` / `take_notifications` / `closing` |

The core never pushes into Outbound. Packets wait in the association
(`control_`, the in-hand packet) or in `Handshake_Result::replies` until
Outbound pulls them. This is what lets a failed `sendto` leave the packet in
place to retry.

### Data flow and call direction

Two separate rules govern how the layers interact.

**Data makes a round trip, one layer at a time.**

```
down:  API → submit / control call → Handshake / Association → Outbound → UDP
up:    UDP → Inbound → Handshake / Association → collect → Receive_Queue / Notification_Queue → API
```

Every hop is between neighbouring layers, and at any moment exactly one of them
owns a given message: the association, the packet in hand, the socket, or a
queue.

**Calls go one way: from the endpoint into the core.**

| Direction | How |
|---|---|
| Data down | Outbound pulls with `poll_transmit` and the handshake's replies. The core never pushes. |
| Data up | Inbound calls `receive` directly. `collect` takes the core's output with `take_deliveries` and `take_notifications`, once per pass. |
| Feedback up (`sendto` result, ICMP PTB, send back-off) | Return values and endpoint calls: `on_sent` (or no call on failure), `on_packet_too_big`. Never queued. |
| Application reads | The loop calls `on_read` with the unread count for each key read since the last pass. |
| Time | Timeouts calls `on_timeout`. The core only reports `next_deadline`. |

The handshake and the association are side by side in one layer, never stacked,
and never call each other. The endpoint passes `Handshake_View` into the
handshake and carries out its `Birth` through `apply`.

**There is one thread crossing, between the public API and the endpoint.**

| Crossing | Mechanism |
|---|---|
| Receive, notification | Their queues. The API never takes `associations_mutex`. |
| Send | `associations_mutex` held briefly for `submit`. |
| Control | `associations_mutex` held for a direct call on `live(key)`, or on the handshake. |

Below that crossing everything runs on the loop thread and talks through direct
calls. There are no queues between Inbound, Timeouts, Outbound and the core,
because no thread boundary separates them. A queue there would only delay a call
and cut the feedback the core needs from a send (see
[decisions 1, 9 and 10](#decisions)). A batch of received datagrams (for example
from `recvmmsg`) is a buffer within Inbound, not a layer.

Send and control calls reach the core through the endpoint's lock, not through a
queue, because their status is decided by the association's current state. The
endpoint owns that lock as well as the queues, so these calls still only touch
the next layer down.

### The public API

| Side | Calls | Touches | Path |
|---|---|---|---|
| Send | `sctp_send_data` | `associations_mutex` briefly | Lock, `live(key)->submit(...)`, unlock, wake |
| Receive | `sctp_recv_data`, `sctp_recv_data_from` | `Receive_Queue` | Reads a message. The queue records the key as read, and the read wakes the loop |
| Notification | `sctp_recv_notification` | `Notification_Queue` | Dequeue |
| Control | `sctp_associate` | `Handshake`, under `associations_mutex` | Allocate the key, `handshake.initiate`, apply the result |
| Control | `sctp_shutdown`, `sctp_abort`, `sctp_change_heartbeat`, `sctp_request_heartbeat`, `sctp_set_primary` | an initiation or an association, under `associations_mutex` | The method on `live(key)`, or the handshake for an initiation, then wake |
| Lifecycle | `sctp_bind(x)`, `sctp_run`, `sctp_close` | sockets, loop thread | `sctp_run` also configures the handshake; `sctp_close` waits up to `CLOSE_DRAIN_TIMEOUT` for orphans to go out |

---

## The endpoint

`SCTP_Socket` keeps its public API. Privately it shrinks to:

```cpp
std::unordered_map<Association_Key, std::unique_ptr<Association>> associations;
std::unordered_map<Peer_Key, Association_Key, Peer_Key_Hash> peer_addresses;  // initiations and associations
Handshake handshake;                     // owns the initiations and the cookie secret
std::deque<Deliverable> orphans;         // packets no association owns
Receive_Queue receives;
Notification_Queue notifications;
// sockets, wakeup pair, thread, mutex, send back-off time as today
```

`Association` is forward-declared in `socket.hpp`. `association.hpp` moves from
`include/sctp/protocol/` to `src/association/`, together with `Association_State`,
which nothing outside `src/` uses. `Association_Key` and `Peer_Key` stay public.

An `Association_Key` is assigned once: by `sctp_associate`, or by the endpoint
when a verified COOKIE ECHO creates an association with no key yet. It is kept
when an initiation completes into an association and across a restart. The key
is all the ULP ever sees.

### Reaching an association

Every endpoint path that calls into an association looks it up through `live`:

```cpp
Association* SCTP_Socket::live(Association_Key key) {
    auto it = associations.find(key);
    return it == associations.end() || it->second->closing() ? nullptr : it->second.get();
}
```

Once `closing()` is set, an association is invisible to the endpoint until
`collect` destroys it. The API gets `NO_ASSOCIATION`, the handshake gets no
view, and a later packet in the same batch is answered as OOTB. That is the same
as today, where the association is destroyed straight away. A closing
association's `next_deadline()` is `nullopt`, so Timeouts skips it too.

### Sending

`sctp_send_data` checks the message and hands it to the association in one call,
under one lock hold, so it is exactly as atomic as today's call:

```cpp
Sctp_Status SCTP_Socket::sctp_send_data(const Association_Key& key, const std::vector<uint8_t>& data,
                                        uint16_t stream, bool unordered, uint32_t ppid) {
    std::lock_guard lock(associations_mutex);
    Association* assoc = live(key);
    if (assoc == nullptr) return handshake.has(key) ? Sctp_Status::NOT_ESTABLISHED : Sctp_Status::NO_ASSOCIATION;
    Sctp_Status s = assoc->submit(stream, data, unordered, ppid);
    if (s == Sctp_Status::OK) wake_event_loop();
    return s;
}
```

`submit` returns `NOT_ESTABLISHED` / `SHUTTING_DOWN`, `EMPTY_MESSAGE`,
`INVALID_STREAM` and `QUEUE_FULL` exactly as today. On `OK` it appends the
message to `Sender`'s outbound messages and assigns its SSN, so SSNs follow
acceptance order within a stream. This is what today's `sctp_send_data` does to
`TCB_Send_Side::outbound`. There is no send queue.

### Collecting output

An association's deliveries and notifications stay inside it until `collect`
takes them, once per loop pass, after every input and before the send pass:

```cpp
void SCTP_Socket::flush(Association_Key key, Association& assoc) {
    for (Delivery& d : assoc.take_deliveries()) receives.push(key, std::move(d.bytes), d.complete, d.stream, d.ppid);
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

`retire(key)` flushes the association, takes its `closing()` (a silent
`Close{}` for a restart), puts the farewell (if any) on `orphans`, emits the
notification (if any), calls `receives.abandon_open(key)`, erases its
`peer_addresses` entries, and destroys the association.

Because `collect` runs before the send pass, a farewell leaves in the pass that
closed the association, and deliveries reach `Receive_Queue` in the pass that
made them. `collect` scans every association, as the deadline scan already
does. If that ever shows up in a profile, a set of the keys touched this pass is
the exact replacement.

Output from a control call on an application thread waits in the association
until the next pass, which the call's wake starts.

### The unread count

`Receive_Queue` is the single source of truth for unread bytes. Reads stay
lock-free and record the key read. At the start of each pass the loop calls
`on_read(receives.buffered_bytes(key), now)` on `live(key)` for each key in
`receives.take_read_keys()`. `Receiver` keeps the last count it was given plus
the bytes it has delivered since. Reads after that count can only make it too
high, so the advertised window is never too large. If the count has fallen, the
association runs today's window-update check (`maybe_send_window_update`).

### Routing a datagram

The endpoint checks the checksum, parses, and strips unknown chunks by their
upper two type bits, collecting causes for the ones to report. It then looks up
the key by source address, and by the addresses listed in an INIT. Today's
`Inbound_Datagram` is kept, extended with what the demux learned:

```cpp
struct Inbound_Datagram {
    sockaddr_in src;
    in_addr local;
    enum class Lead { NONE, INIT, COOKIE_ECHO } lead;
    std::vector<error_cause> unrecognized;
};
```

```cpp
void SCTP_Socket::route(SCTP_Packet pkt, const Inbound_Datagram& in, Association_Key key, Time now) {
    if (handshake.claims(pkt, key)) {
        Handshake_Result r = handshake.receive(pkt, in, key, view_of(key), now);
        std::optional<size_t> rest = r.rest;
        key = apply(key, std::move(r), now);   // replies, notifications, birth; returns the (possibly new) key
        if (!rest) return;
        pkt.chunks.erase(pkt.chunks.begin(), pkt.chunks.begin() + *rest);
    }
    if (Association* a = live(key)) return a->receive(pkt, in, now);
    answer_ootb(pkt, in);
}
```

`view_of(key)` is `live(key)->handshake_view()`, or `nullopt`.

The association is always given the packet, even when the handshake consumed
every chunk. This is what keeps today's behaviour around a handshake chunk:
- `record_arrival` runs for a COOKIE ECHO-led packet but not an INIT-led one.
- In SHUTDOWN_SENT, the error count is reset and T2 restarted for any packet.
- DATA bundled behind a COOKIE ECHO is SACKed immediately.

The association uses `in.lead` for each of these. It skips its own tag check when
`lead != NONE`, because the handshake has already validated the packet.

ICMP PTB: find the association from the quoted packet, then
`live(key)->on_packet_too_big(destination, size, quoted_tag, now)`.

### One pass of the event loop

1. `poll()` until a socket is readable, the wakeup pair fires, or the earliest
   deadline arrives. That is the minimum of `handshake.next_deadline()`, every
   `assoc->next_deadline()`, and the send back-off time.
2. For every key in `receives.take_read_keys()`: `on_read` on `live(key)`.
3. Receive datagrams and ICMP errors, then `route` each.
4. `handshake.on_timeout(now)`, then apply each result. For each live
   association whose deadline has passed: `on_timeout(now)`.
5. `collect()`.
6. Send pass, as described in [Transmission](#transmission).

---

## The handshake

`Handshake` owns everything from the first INIT up to the point an association
exists. It has two halves:

- **Responder (stateless).** Answers an INIT with an INIT ACK carrying a signed
  cookie, and verifies a COOKIE ECHO. Nothing is allocated until a cookie
  verifies (§5.1).
- **Initiator.** One `Initiation` per `sctp_associate`. The local ULP asked for
  this state, so it is not a DoS vector, but it is still not an association.

```cpp
struct Initiation {
    Association_State state;        // COOKIE_WAIT or COOKIE_ECHOED
    TCB_Peer peer;                  // tags and tie-tags; tie-tags drawn at creation
    Paths paths;                    // peer addresses, primary, heartbeat settings, RTO
    uint32_t local_tsn;
    SCTP_Packet held;               // the INIT, then the COOKIE ECHO, for T1
    uint16_t retransmits;
    uint8_t stale_cookie_retries;
    std::optional<Time> t1;         // started by on_sent, as today
};

struct Established {
    TCB_Peer peer;
    Paths paths;
    uint32_t local_tsn, peer_tsn;
    uint16_t out_streams, in_streams;
    uint32_t peer_rwnd;
    uint16_t local_port;
};

struct Handshake_View {
    Association_State state;
    const TCB_Peer& peer;
    const Paths& paths;
};

enum class Birth { NEW, RESTART, ADOPT };

struct Handshake_Result {
    std::vector<Deliverable> replies;
    std::vector<Notification> notifications;
    std::optional<std::pair<Birth, Established>> birth;
    std::optional<size_t> rest;     // first chunk left for the association; nullopt drops the rest of the packet
};

class Handshake {
public:
    void configure(uint16_t local_port, std::vector<in_addr> advertised);   // at sctp_run

    Handshake_Result initiate(Association_Key, const sockaddr_in& peer, uint16_t port, Time now);
    bool has(Association_Key) const;
    bool claims(const SCTP_Packet&, Association_Key) const;   // lead chunk INIT or COOKIE ECHO, or key is an initiation
    Handshake_Result receive(const SCTP_Packet&, const Inbound_Datagram&, Association_Key,
                             std::optional<Handshake_View>, Time now);
    void on_sent(Association_Key, Time now);                  // starts T1 when the held packet leaves
    std::vector<std::pair<Association_Key, Handshake_Result>> on_timeout(Time now);
    std::optional<Time> next_deadline() const;
    Handshake_Result shutdown(Association_Key);
    Handshake_Result abort(Association_Key, std::vector<uint8_t> reason);
    Paths* paths(Association_Key);                            // heartbeat and set_primary on an initiation

private:
    Cookie_Auth cookies;
    uint16_t local_port;
    std::vector<in_addr> advertised;
    std::unordered_map<Association_Key, Initiation> initiations;
};
```

The handshake emits COMM_UP, RESTART and CANT_STR_ASSOC itself. For a
`Birth::NEW` with no key yet, `apply` allocates the key and stamps it on the
result's notifications. A COOKIE ACK goes in `replies`. Orphans are sent before
any association is polled, so the COOKIE ACK still leaves ahead of anything the
new association sends.

`apply` carries out the birth:

| Birth | Endpoint does |
|---|---|
| `NEW` | If a closing association is still under the key, `retire` it. Construct an `Association` from `Established` under the key (an initiation's key, or a new one). Register its addresses in `peer_addresses`. Erase the initiation if there was one. |
| `RESTART` | `retire` the old association, silently. Construct a fresh one under the same key and register its addresses. |
| `ADOPT` | `flush` the association, then `adopt(established, now)`, `abandon_open`, `on_read(receives.buffered_bytes(key), now)`, and register any new addresses. |

`apply` does this before it enqueues the result's notifications, so anything the
old association delivered earlier in the pass reaches the application ahead of a
RESTART notification, and nothing it delivered is lost.

When an initiation ends without a birth (refused INIT ACK, ABORT, T1 or
stale-cookie retries exhausted, `sctp_shutdown` / `sctp_abort`), `apply` sees
`!handshake.has(key)` and erases its `peer_addresses` entries.

### The §5.2 cases, and what else reaches an initiation

| Case | Handled by | Touches an association? |
|---|---|---|
| INIT with no TCB (§5.1) | responder | no |
| INIT in COOKIE_WAIT / COOKIE_ECHOED (§5.2.1) | initiation + responder | no |
| INIT in ESTABLISHED or later (§5.2.2) | responder, using the view's tags, tie-tags and paths for the new-address ABORT check | read only |
| INIT in SHUTDOWN_ACK_SENT (§9.2) | responder replies with SHUTDOWN ACK | read only |
| INIT ACK in COOKIE_WAIT | the initiation moves to COOKIE_ECHOED and sends the COOKIE ECHO; a refused INIT ACK ends it with CANT_STR_ASSOC | no |
| COOKIE ECHO, no TCB, valid | responder → `NEW` + COOKIE ACK + COMM_UP | creates one |
| COOKIE ECHO, no TCB, stale (§5.2.6) | responder → Stale Cookie ERROR | no |
| §5.2.4 A | in SHUTDOWN_ACK_SENT: SHUTDOWN ACK + Cookie Received While Shutting Down. Otherwise `RESTART` + COOKIE ACK + RESTART notification | replaces it |
| §5.2.4 B against an initiation | `NEW` + COOKIE ACK + COMM_UP | creates one |
| §5.2.4 B against an association | `ADOPT` + COOKIE ACK: new peer tag, initial TSN, a_rwnd and addresses, receive side reset, confirmation probes armed | yes, through `Association::adopt` only |
| §5.2.4 C | drop | no |
| §5.2.4 D against an initiation in COOKIE_ECHOED | `NEW` + COOKIE ACK + COMM_UP | creates one |
| §5.2.4 D against an association | COOKIE ACK | no |
| COOKIE ACK in COOKIE_ECHOED | `NEW` + COMM_UP | creates one |
| Stale Cookie ERROR in COOKIE_ECHOED (§5.2.6) | back to COOKIE_WAIT with a Cookie Preservative, or CANT_STR_ASSOC after `MAX_STALE_COOKIE_RETRIES` | no |
| other ERROR for an initiation | REMOTE_ERROR | no |
| ABORT for an initiation | ends with CANT_STR_ASSOC | no |
| HEARTBEAT in COOKIE_ECHOED (the peer is ESTABLISHED and its COOKIE ACK was lost) | answered with HEARTBEAT ACK, using `Paths` | no |
| DATA with no user data for an initiation | ABORT with No User Data | no |
| unrecognized chunks for an initiation | reported with the peer's tag | no |
| T1 expiry | resend `held`, or CANT_STR_ASSOC after Max.Init.Retransmits | no |
| `sctp_shutdown` / `sctp_abort` on an initiation | ends silently; `sctp_abort` sends an ABORT if the peer's tag is known | no |
| `sctp_change_heartbeat` / `sctp_set_primary` on an initiation | `handshake.paths(key)` | no |
| `sctp_request_heartbeat` on an initiation | `NOT_ESTABLISHED`, as today | no |

---

## The association

```cpp
class Association {
public:
    explicit Association(const Established&, Time now);

    // Inputs, called directly by the endpoint on a live association
    Sctp_Status submit(uint16_t stream, const std::vector<uint8_t>& data, bool unordered, uint32_t ppid);
    void on_read(size_t ulp_unread, Time now);
    void receive(const SCTP_Packet&, const Inbound_Datagram&, Time now);
    void on_timeout(Time now);
    void on_packet_too_big(const sockaddr_in& destination, uint32_t size, uint32_t quoted_tag, Time now);
    void adopt(const Established&, Time now);
    Sctp_Status shutdown(Time now);
    void abort(std::vector<uint8_t> reason, Time now);
    Sctp_Status change_heartbeat(const sockaddr_in&, bool enabled, std::optional<std::chrono::milliseconds>, Time now);
    Sctp_Status request_heartbeat(const sockaddr_in&, Time now);
    Sctp_Status set_primary(const sockaddr_in&);

    // Outputs and queries
    std::optional<Deliverable> poll_transmit(Time now, uint64_t pass);
    void on_sent(Time now);
    std::optional<Time> next_deadline() const;
    std::vector<Delivery> take_deliveries();
    std::vector<Notification> take_notifications();
    std::optional<Close> closing() const;
    Handshake_View handshake_view() const;

private:
    State_Machine machine_;
    Paths paths_;
    Sender sender_;
    Receiver receiver_;
    TCB_Peer peer_;
    std::deque<Deliverable> control_;
    std::optional<Close> close_;
    std::vector<Delivery> deliveries_;
    std::vector<Notification> notifications_;
};
```

- `Time` is `std::chrono::steady_clock::time_point`, always passed in.
- An association starts in ESTABLISHED and starts its heartbeats in the
  constructor. The handshake has already emitted COMM_UP or RESTART and the
  COOKIE ACK.
- `take_deliveries` / `take_notifications` move their vectors out and leave them
  empty. They are the association's only output apart from packets and
  `closing()`. Nothing else in an association can reach a queue. The endpoint
  takes them only in `collect`, `retire` and `apply`.

### The receive pipeline

There is one fixed pipeline for every state. Per-state behaviour comes from the
state machine's gates, not from separate classes per state.

```cpp
void Association::receive(const SCTP_Packet& pkt, const Inbound_Datagram& in, Time now) {
    if (in.lead == Lead::NONE && !accepts_tag(pkt)) return;
    if (in.lead != Lead::INIT) paths_.record_arrival(in, now);
    machine_.on_arrival(paths_, now);                      // SHUTDOWN_SENT: clear errors, restart T2
    for (const SCTP_Chunk& chunk : control_chunks(pkt)) {
        dispatch(chunk, in, now);
        machine_.evaluate(*this, now);
        if (closing()) return;
    }
    receiver_.on_data(pkt, in, machine_.receives_data(), now);   // No User Data ABORT before the state gate
    if (closing()) return;
    report_unrecognized(in.unrecognized);
    machine_.evaluate(*this, now);
}
```

`dispatch` is a switch over the chunk type that calls the right component.
Evaluating after each control chunk keeps today's sequential behaviour, at a
known cost of one `step` per chunk (see [decision 7](#decisions)). For example,
a SACK that drains the last outstanding DATA in SHUTDOWN_PENDING has already
moved the association to SHUTDOWN_SENT by the time a SHUTDOWN bundled after it is
handled. Every other input also ends with `machine_.evaluate(*this, now)`.

---

## The state machine

An association's states are ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_RECEIVED,
SHUTDOWN_SENT and SHUTDOWN_ACK_SENT. COOKIE_WAIT and COOKIE_ECHOED belong to
`Initiation`. There is no CLOSED state: once `closing()` is set, `live` hides
the association and the next `collect` destroys it.

`State_Machine` owns the state and all of §9.2: the `requested` and
`peer_shutdown` facts, T2, T5, and building SHUTDOWN and SHUTDOWN ACK. The §9.2
chunk handlers live in `state_machine.cpp` and record facts. Only `step` writes
the state.

```cpp
void State_Machine::evaluate(Association& a, Time now) {
    while (!a.closing() && step(a, now)) {}
}

bool State_Machine::step(Association& a, Time now) {
    switch (state_) {
        case ESTABLISHED:
            if (peer_shutdown_) { state_ = SHUTDOWN_RECEIVED; return true; }
            if (requested_) { state_ = SHUTDOWN_PENDING; return true; }
            return false;
        case SHUTDOWN_PENDING:
            if (peer_shutdown_) { state_ = SHUTDOWN_RECEIVED; return true; }
            if (!a.sender_.drained()) return false;
            state_ = SHUTDOWN_SENT;
            a.quiesce(); queue_shutdown(a, a.paths_.data_path()); start_t2(a, now); start_t5(now);
            return true;
        case SHUTDOWN_RECEIVED:
            if (!a.sender_.drained()) return false;
            state_ = SHUTDOWN_ACK_SENT;
            a.quiesce(); queue_shutdown_ack(a, a.paths_.data_path()); start_t2(a, now);
            return true;
        case SHUTDOWN_SENT:
            if (!peer_shutdown_) return false;
            state_ = SHUTDOWN_ACK_SENT;
            queue_shutdown_ack(a, a.paths_.reply_destination(*peer_shutdown_)); start_t2(a, now);
            return true;
        default:
            return false;
    }
}
```

Actions are attached to **edges**, not to states, because two edges into
SHUTDOWN_ACK_SENT behave differently today. From SHUTDOWN_RECEIVED, the SHUTDOWN
ACK goes to the data path and the association is quiesced. From SHUTDOWN_SENT,
it goes back to where the SHUTDOWN came from. The loop handles chained
transitions. For example, `sctp_shutdown` with nothing outstanding goes
ESTABLISHED → SHUTDOWN_PENDING → SHUTDOWN_SENT in one evaluation.

### Facts

| Fact | Set by | Read in |
|---|---|---|
| `requested_` | `Association::shutdown` | ESTABLISHED |
| `peer_shutdown_` (`std::optional<sockaddr_in>`: where it came from) | the SHUTDOWN handler, after `Sender` applies its cumulative TSN ack | ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_SENT |
| `Sender::drained()` | derived: cumulative TSN ack is next_tsn − 1 and nothing is waiting to be sent | SHUTDOWN_PENDING, SHUTDOWN_RECEIVED |

These facts only change in one direction during an association's lifetime, so
none of them is ever cleared. A SHUTDOWN arriving again in SHUTDOWN_ACK_SENT is
not a transition: its handler resends the SHUTDOWN ACK and restarts T2, as today.

### Closing

```cpp
struct Close {
    std::optional<Assoc_Change_State> notify;   // none for a user abort
    std::optional<Deliverable> farewell;        // ABORT or SHUTDOWN COMPLETE, sent after the association is gone
};

std::optional<Close> Association::closing() const {
    if (close_) return close_;
    if (paths_.exhausted()) return Close{Assoc_Change_State::COMM_LOST, std::nullopt};
    return std::nullopt;
}
```

| Cause | Close |
|---|---|
| Association.Max.Retrans exceeded (T3, T2 or heartbeat) | COMM_LOST, no farewell (derived from `Paths::exhausted`) |
| ABORT received | COMM_LOST, no farewell |
| Protocol violation found by a handler | COMM_LOST, ABORT with the cause |
| DATA with no user data | COMM_LOST, ABORT with No User Data |
| T5 expiry | COMM_LOST, ABORT |
| SHUTDOWN ACK received in SHUTDOWN_SENT or SHUTDOWN_ACK_SENT | SHUTDOWN_COMP, SHUTDOWN COMPLETE |
| SHUTDOWN COMPLETE received in SHUTDOWN_ACK_SENT | SHUTDOWN_COMP, no farewell |
| `Association::abort` (`sctp_abort`) | no notification, ABORT with a User-Initiated Abort cause |

The first writer of `close_` wins.

The gates that handlers read in place of raw states are `transmits_data()`,
`receives_data()`, `accepts_heartbeat()` and `state()`. Handlers may read the
current state. Only `step` decides the next one.

---

## Components

| Component | File | Owns | RFC |
|---|---|---|---|
| `State_Machine` | `state_machine.cpp` | state, shutdown facts, T2, T5, SHUTDOWN / SHUTDOWN ACK construction, the §9.2 chunk handlers | §4, §9 |
| `Paths` | `paths.cpp` | path list, primary, confirmation, active/inactive, path and association error counts, heartbeats, RTO, `record_arrival` | §6.3.1, §8.1–8.3 |
| `Sender` | `sender.cpp` | the checks behind `submit`, outbound messages, SSNs, TSN assignment, outstanding map, acked retransmissions, peer rwnd, zero window probing, T3 per path, fast retransmit and fast recovery, burst count, the ungated first retransmission | §6.1, §6.2.1, §6.3.2–6.3.3, §7.2.4 |
| `Receiver` | `receiver.cpp` | cumulative TSN, out-of-order map, duplicate TSNs, delayed SACK timer, our rwnd, reassembly, inbound streams, held deliveries, ULP-unread count (last `on_read` plus bytes delivered since) | §6.2, §6.5–6.6, §6.9 |
| congestion | `congestion.cpp` | free functions over `Path_Congestion&`: `grow`, `on_fast_retransmit`, `on_t3`, `decay_idle`, `initial_cwnd` | §7 |
| plpmtud | `plpmtud.cpp` | free functions over `Plpmtud&`, called by `Paths` when a path's liveness changes and by T3's black-hole check | §8, RFC 8899 |

Components **never hold references to each other**. The association passes
values between them, and a component may take another by `const&` as an
argument. The congestion and PLPMTUD functions take only their own per-path
struct, so the signature shows exactly what they can write.

Control packets are built in the handler, at the moment the RFC says to send
them, and returned to the association, which appends them to `control_` (see
[Transmission](#transmission)).

SACK processing keeps today's order:

```cpp
void Association::on_sack(const sack_chunk_value& sack, const Inbound_Datagram& in, Time now) {
    Sack_Result r = sender_.process_sack(sack, paths_, now);   // per-path acks, RTT sample, violation
    if (r.violation) return close(Close{COMM_LOST, abort_packet(in, CAUSE_PROTOCOL_VIOLATION)});
    paths_.on_ack(r.acks, r.rtt_sample, now);                  // RTO update, error clearing
    sender_.after_ack(r, paths_, now);                         // cwnd via congestion.cpp, T3 restarts, fast retransmit
}
```

`Sack_Result` is today's local `Path_Ack` vector plus the RTT sample and the
violation flag.

`Peer_Path` stays flat, owned by `Paths`, with three members set aside for their
writers:

```cpp
struct Peer_Path {
    // address, confirmation, liveness, heartbeat, RTO: as today, written by Paths
    Path_Congestion cc;          // congestion.cpp, called from Sender
    Plpmtud plpmtud;             // plpmtud.cpp, called from Paths and Sender
    std::optional<Time> t3;      // Sender
};
```

---

## Timers

Timers are plain deadlines held by whoever owns them:

| Timer | Owner | Stored as |
|---|---|---|
| T1-init, T1-cookie | `Initiation` | `std::optional<Time> t1` |
| T2-shutdown, T5-guard | `State_Machine` | `std::optional<Time> t2, t5` |
| T3-rtx | `Sender` | per path, `Peer_Path::t3` |
| Delayed SACK | `Receiver` | `std::optional<Time> delayed_sack` |
| Heartbeat | `Paths` | per path, `hb_next` (as today) |
| Zero window probe | `Sender` | `std::optional<Time> zero_window_probe` |
| PLPMTU probe, PMTU raise | `Plpmtud` | per path |

`Association::next_deadline()` is the minimum over all of these, or `nullopt`
once `closing()` is set.
`on_timeout(now)` repeatedly fires the **earliest** due timer, breaking ties in
the order of the table above. It evaluates the state machine after each and
stops once `closing()` is set. That is the same order today's heap produces.

There is no timer queue. The endpoint takes the minimum of
`handshake.next_deadline()` and every association's `next_deadline()` when it
computes the `poll()` timeout. `Expiration_Queue`, `Expiration_Timer_Type`,
`Expiration_Key` and `Expiration_Fallback` are deleted. If one scan per loop pass
ever shows up in a profile, a `std::set<std::pair<Time, Association_Key>>` with
the cached deadline per key is the exact replacement. It needs no generations.

T1 resends the packet the initiation holds, and starts when that packet actually
leaves (`Handshake::on_sent`), as today. T2 rebuilds its packet from the
association, as today.

---

## Transmission

From the API's point of view, sending ends at `Association::submit`, which
appends to `Sender`'s outbound messages. `Sender` builds DATA packets only when
they can be sent.

```cpp
std::optional<Deliverable> Association::poll_transmit(Time now, uint64_t pass);
void Association::on_sent(Time now);
```

`poll_transmit` returns, in priority order:

1. the head of `control_`: SACK, HEARTBEAT, HEARTBEAT ACK, SHUTDOWN, SHUTDOWN ACK,
   ERROR and ABORT replies, each **built in its handler** with the SACK contents,
   destination and source as of that moment, exactly as today's control queue
   holds them. Capped at `MAX_QUEUED_CONTROL`, beyond which new control packets
   are dropped, as today.
2. a retransmission. The first packet after T3 expiry or Fast Retransmit is
   **not limited by cwnd** (§7.2.4, today's ungated `schedule_pending_retransmission`).
   `Sender::rtx_ungated_` is set by T3 and Fast Retransmit, and cleared by
   `on_sent`. Later retransmissions are limited by their destination's cwnd.
3. new DATA cut from `outbound`, limited by cwnd, peer rwnd, Max.Burst and the
   AMDCS. TSNs are assigned only at this point, as today.

For 2 and 3, it also sets the I bit and bundles any pending delayed SACK, as
`prepare_data_packet` does. `pass` is the send pass number. `Sender` resets its
burst count when it changes, which replaces `start_transmission_opportunity`.

**The packet in hand.** The packet returned stays "in hand" until `on_sent`
commits it. Committing means the outstanding entry is created, T3 starts, peer
rwnd is reduced, the RTT and heartbeat timestamps are taken, and the control
entry is popped. If `sendto` fails, the endpoint simply doesn't call `on_sent`,
and the next `poll_transmit` returns the same packet, bundled SACK included. This
replaces `requeue_bundled_sack`, `refill_*`, `remove_retransmissions_of_type`,
`remove_acked_retransmissions` and `schedule_pending_retransmission(gated)`.

The send pass:

```
pass += 1
for up to MAX_SEND_BATCH packets:
    take the next orphan, or else round-robin the next association with something to send
    sendto
    ok:   orphan → pop it (and handshake.on_sent(location) if it was an INIT or COOKIE ECHO)
          association → on_sent(now)
    fail: set the back-off time to now + SEND_RETRY_DELAY and end the pass
```

`orphans` holds packets no association owns: OOTB replies, every handshake reply,
and the farewell of a retired association.

---

## Data ownership

| Today | Becomes |
|---|---|
| `Association_TCB::state` | `State_Machine::state_`, and `Initiation::state` for COOKIE_WAIT / COOKIE_ECHOED |
| `TCB_Peer` | `Association::peer_` (set at construction, changed only by `adopt`) and `Initiation::peer` |
| `Handshake` struct | `Initiation` |
| `Paths` struct + `Peer_Path` | `Paths` (also held by `Initiation` and `Established`) |
| cwnd fields of `Peer_Path` | `Peer_Path::cc`, through `congestion.cpp` |
| `in_fast_recovery`, `fast_recovery_exit_tsn`, `burst_count` | `Sender` |
| `TCB_Send_Side` | `Sender` |
| `TCB_Receive_Side` | `Receiver` |
| `SCTP_Socket::cookie_authorizer` | `Handshake::cookies` |
| `Expiration_Queue` entries | deadlines in each owner |
| `Send_Queue` control tier | `Association::control_`, plus `orphans` for packets with no association |
| `Send_Queue` retransmission / new data tiers | built on demand by `poll_transmit` |
| `TCB_Send_Side::outbound` filled by the API | `Sender`'s outbound messages, filled by `Association::submit` under the lock |
| `inbound_datagram` (`thread_local`) | `Inbound_Datagram`, passed as a parameter |

---

## Code map: where today's code goes

| Today (`src/socket/…`) | Target |
|---|---|
| `api.cpp`: `sctp_associate` | `endpoint/api.cpp` → `Handshake::initiate` |
| `api.cpp`: `sctp_send_data` | `endpoint/api.cpp`: lock, `Association::submit` |
| `api.cpp`: `sctp_recv_data(_from)`, `finish_read`, `sctp_recv_notification` | `endpoint/api.cpp`, queue reads only; `finish_read` no longer locks |
| `api.cpp`: other `sctp_*` calls, `close_associations`, `advertised_addresses` | `endpoint/api.cpp`, direct calls on `live(key)` or the handshake |
| `api.cpp`: `init_new_association` ×2 | `Established` from a cookie or an initiation, then `Association(const Established&, ...)` |
| `api.cpp`: `add_peer_addresses`, `forget_peer_addresses`, `remove_association` | `endpoint/endpoint.cpp`: `apply` / `retire` |
| `api.cpp`: `record_arrival` | `Paths::record_arrival` |
| `api.cpp`: `sctp_change_heartbeat`, `sctp_request_heartbeat`, `sctp_set_primary` bodies | `Paths` |
| `api.cpp`: `abandon_partial_delivery` | `Receiver` resets; the endpoint calls `abandon_open` on retire, restart and adopt |
| `event_loop.cpp`: `event_loop`, `next_poll_timeout`, `wake_event_loop` | `endpoint/event_loop.cpp` |
| `event_loop.cpp`: `run_receiving` | `endpoint/inbound.cpp` |
| `event_loop.cpp`: `run_sending`, `handle_send_packet`, `sending_socket` | `endpoint/outbound.cpp` |
| (new) `collect` from phase 1 | `endpoint/endpoint.cpp`: `collect`, `flush` |
| `api.cpp`: `find_tcb` | `endpoint/endpoint.cpp`: `live` |
| `event_loop.cpp`: `send_allowances`, `refill_*`, `arm_zero_window_probes`, `prepare_data_packet`, `requeue_bundled_sack`, `packet_sent`, `start_transmission_opportunity` | `Association::poll_transmit` / `on_sent` and `Sender` (mostly deleted) |
| `event_loop.cpp`: `schedule_expirations_after_send` | DATA / HEARTBEAT part → `Association::on_sent`; INIT / COOKIE ECHO part → `Handshake::on_sent` |
| `event_loop.cpp`: `schedule_expiration`, `cancel_expiration(s)`, `run_expire` | deleted |
| `handlers.cpp`: `handle_recv_packet` up to finding the key, unknown-chunk stripping, OOTB part of `validate_verification_tag`, `answer_ootb` | `endpoint/inbound.cpp` (`route`) |
| `handlers.cpp`: `validate_verification_tag` for initiations | `Handshake` |
| `handlers.cpp`: `validate_verification_tag` for associations, `report_unrecognized_chunks`, `reply`, `packet_to`, `handle_abort`, `abort_association` | `association.cpp` |
| `handlers.cpp`: `handle_init`, `handle_init_ack`, `handle_cookie_echo`, `handle_cookie_ack` | `handshake/` |
| `handlers.cpp`: `handle_error` | Stale Cookie / setup part → `Handshake`; REMOTE_ERROR for associations → `association.cpp` |
| `handlers.cpp`: `handle_shutdown*`, `do_next_shutdown_step` | `state_machine.cpp` (facts, `step`, `Close`) |
| `handlers.cpp`: `handle_sack` | `Sender::process_sack` → `Paths::on_ack` → `Sender::after_ack` |
| `handlers.cpp`: `handle_data_packet`, `send_sack`, `make_sack`, `receive_window`, `maybe_send_window_update` | `Receiver` |
| `handlers.cpp`: `handle_heartbeat`, `handle_heartbeat_ack` | `Paths` (and `Handshake` for an initiation) |
| `timers.cpp`: `handle_expiration` | deleted (dispatch becomes `on_timeout`) |
| `timers.cpp`: T1 part of `handle_expiration` | `Handshake::on_timeout` |
| `timers.cpp`: `handle_t3_expiration` | `Sender::on_t3` → `congestion::on_t3`, `Paths::count_error`, `plpmtud::check_for_black_hole` |
| `timers.cpp`: `handle_t2/t5_expiration`, `restart_t2` | `state_machine.cpp` |
| `timers.cpp`: `record_data_sent`, `start_t3_if_stopped`, `restart_t3`, `schedule_pending_retransmission`, `handle_zero_window_probe_expiration` | `Sender` |
| `timers.cpp`: heartbeat functions, `count_path_error`, `clear_path_errors`, `update_rto`, `record_heartbeat_sent` | `Paths` |
| `plpmtud.cpp` | `association/plpmtud.cpp` (free functions); the lookup in `handle_icmp_ptb` / `run_icmp_errors` → `endpoint/inbound.cpp` |
| `internal.hpp` path helpers (`primary`, `data_path`, `retransmission_path`, `reply_destination`, `amdcs`, ...) | `Paths` member functions |
| `internal.hpp` flight helpers (`bytes_in_flight`, `cwnd_open`, `has_unacknowledged_data`), `initial_cwnd` | `Sender` / `congestion.cpp` |
| `internal.hpp` `cookie_source`, `cookie_key`, `generate_nonzero_tag` | `handshake/` |
| `internal.hpp` heartbeat info codec, cause builders | file-local helpers in `association/` |
| `src/queues/send_queue.*`, `include/sctp/queues/send_queue.hpp` | deleted |
| `src/queues/receive_queue.*` | adds `take_read_keys()` |
| `src/queues/expiration_queue.*` | deleted |

---

## Migration plan

Each phase is one or more commits, and **every commit builds and passes
`make test`**. The order removes the need for a back-pointer or temporary
handshake states: each extraction happens while the code it pulls from is still
in one place.

### Phase 0: baseline

- Run `make test`, `make asan` and `make tsan` and record the results.

### Phase 1: clock, inbound datagram, per-TCB outputs (no files move)

- Add `Time now` parameters through the handlers and timer functions. Only the
  entry points call `steady_clock::now()`.
- Replace `thread_local inbound_datagram` with an `Inbound_Datagram` parameter.
- Give the TCB a `control_` deque, `deliveries_` and `notifications_`. Route every
  control `enqueue_packet`, `receives.push` and `notifications.enqueue` from
  protocol logic into them, and drain them in a new `collect` step that runs
  once per loop pass, before the send pass. At this phase it forwards `control_`
  into the existing control tier, and `remove_association` flushes a TCB before
  erasing it.

### Phase 2: timers into the TCB

- Move each timer to its owner's deadline field, one timer type per commit:
  delayed SACK, heartbeat, zero window probe, T5, T2, T1, PLPMTU probe / raise, T3.
- Fire them through a per-TCB `on_timeout` (earliest first), and compute the poll
  timeout as a minimum scan.
- Delete `Expiration_Queue`.

### Phase 3: extract the handshake

- Add `src/handshake/` with `Handshake`, `Initiation`, `Established`,
  `Handshake_View` and `Handshake_Result`. Add `orphans`, `route` and `apply` to
  the endpoint.
- Move the responder first (INIT / COOKIE ECHO with no TCB), then the initiator
  (`sctp_associate`, INIT ACK, COOKIE ACK, T1, Stale Cookie, the other chunks an
  initiation receives), then the collision cases against existing TCBs (§5.2.2,
  §5.2.4 A / B / D).
- From here on, a TCB is never in COOKIE_WAIT or COOKIE_ECHOED.

### Phase 4: the `Association` class and the state machine

- `Association_TCB` → `class Association`, with `associations` becoming
  `unique_ptr<Association>`. Move `association.hpp` and `Association_State` to
  `src/association/`.
- Move the handlers in as `Association` methods. The `find_tcb` preambles
  disappear. Nothing in them calls a queue any more (phase 1), so no back-pointer
  is needed. The send-path functions still in `event_loop.cpp` reach the class as
  a friend until phase 5.
- Add `State_Machine` with the shutdown facts, edge actions, T2 / T5 and `Close`.
  Replace every `state =` and every `remove_association` call.

### Phase 5: transmission into the association

- Add `poll_transmit` / `on_sent`, the in-hand packet, `rtx_ungated_` and the send
  pass with orphans.
- Move control packets first (the per-TCB deque from phase 1 stops forwarding),
  then retransmissions, then new DATA.
- Delete `Send_Queue`; `sctp_send_data` locks and calls `Association::submit`.
  Switch the receive window to `on_read` with `buffered_bytes`, add
  `take_read_keys`, and take the lock out of `finish_read`. Remove the friend.
  The association is now sans-IO.

### Phase 6: split the components

One per commit, from least to most entangled: `plpmtud.cpp` functions →
`congestion.cpp` functions → `Paths` → `Receiver` → `Sender`.

### Phase 7: endpoint tidy-up and docs

- Rename `src/socket/` → `src/endpoint/`, and split it into `api.cpp`,
  `inbound.cpp`, `event_loop.cpp`, `outbound.cpp` and `endpoint.cpp` as in
  [Endpoint modules](#endpoint-modules).
- Rewrite `docs/devs/01`–`08` and `10` for the new layout. Delete this spec or
  fold it into `01-architecture.md`.

---

## Testing

The integration, interop and `tests/rfc/` tests go through the public API or the
wire, so they are the regression net throughout. The white-box tests use
`SCTP_Socket_Test_Access`, which is defined separately in `rfc_harness.hpp` and
nine test files. They touch `associations`, `expirations.active/queue`,
`init_new_association`, `add_peer_addresses` and `handle_recv_packet`.

- **Phases 1–5:** update the `Test_Access` shims with each change and leave the
  test bodies alone. Expiration checks become checks on deadlines.
  `establish(...)` builds an `Established` and constructs the association from it.
- **New in phase 3:** a sans-IO harness that drives two `Handshake`s against each
  other, covering every row of the §5.2 table without sockets.
- **New in phase 5:** the same harness drives two `Association`s in memory, with a
  fake clock and programmable loss, reordering and duplication.
- **Phase 7:** move the white-box tests that only needed internals to build TCBs
  onto the sans-IO harness, and consolidate the remaining `Test_Access` copies
  into one.
- `fuzz_state_cookie` targets `Handshake::receive`. `fuzz_packet` gains a mode that
  feeds an established `Association`.

---

## Invariants

These must hold once the work is finished. They can be checked by review and by grep:

1. An association's state is written only by `State_Machine::step`.
2. No `Association` exists in COOKIE_WAIT or COOKIE_ECHOED. The responder
   allocates nothing before a cookie verifies.
3. Nothing under `src/association/` or `src/handshake/` includes
   `<sctp/socket.hpp>`, `<mutex>`, `<thread>` or a queue header, or calls
   `steady_clock::now()`.
4. Nothing under `src/association/` includes a `src/handshake/` header.
5. The handshake receives an association only as a `Handshake_View` (const
   references), and changes it only through `Birth::ADOPT` or by having the
   endpoint replace it.
6. The endpoint calls into an association only through `live`. An association's
   output is `poll_transmit`, `take_deliveries`, `take_notifications` and
   `closing`, nothing else. The last three are read only by `collect`, `retire`
   and `apply`, and only `retire` destroys an association.
7. No component holds a pointer or reference to another component. The
   congestion and PLPMTUD functions take only their own per-path struct.
8. The endpoint never branches on `Association_State`.
9. `sctp_recv_data(_from)` and `sctp_recv_notification` touch only their queue
   and never take `associations_mutex`. `sctp_send_data` holds it only for
   `submit`.
10. Calls go only from the endpoint into the handshake and the association.
    Nothing under `src/association/` or `src/handshake/` holds a callback, a
    pointer, or a reference to anything in `src/endpoint/`.
11. The handshake and the association never call each other. Every interaction
    between them goes through the endpoint (`Handshake_View`, `apply`).
12. No queue sits between two pieces of code that run on the loop thread.

---

## Decisions

| # | Decision | Outcome |
|---|---|---|
| 1 | Commit DATA when `poll_transmit` returns it, or after `sendto` succeeds | After `sendto` (`on_sent`), to keep §6.3.2 timing unchanged. A failed send leaves the packet in hand |
| 2 | `Peer_Path` split into sub-structs per writer, or kept flat | Flat, with `cc`, `plpmtud` and `t3` set aside for their writers |
| 3 | Directory names `src/endpoint/`, `src/handshake/`, `src/association/` | As proposed. The Makefile's `src/*/*.cpp` glob already picks them up |
| 4 | Send-side check: a gate snapshot in a send queue, or a brief lock on the association | Brief lock, and `submit` checks and appends in one call. A gate snapshot raced with the loop and could accept a message after a SHUTDOWN had been processed |
| 5 | Control calls direct under the lock, or queued as commands like sends | Direct. Each returns a status that depends on current state |
| 6 | Tie-tags generated lazily on the first colliding INIT (today), or when the association / initiation is created | At creation, so `Handshake_View` can stay const. Tie-tags only go on the wire in an INIT ACK answering a collision, so nothing observable changes |
| 7 | Evaluate the state machine after each control chunk, or once after all control chunks | **After each.** It reproduces today's sequential handling of bundled control chunks exactly. **Known cost, to revisit:** one `step` switch per control chunk, plus another each time a transition chains. This is negligible next to chunk processing, but if profiling shows otherwise, the alternative is to evaluate only after the chunks that can set a fact (SACK, SHUTDOWN, SHUTDOWN ACK, SHUTDOWN COMPLETE, ABORT, and anything that can set `close_`) |
| 8 | Global send tiers across associations (today), or round-robin per association | Round-robin. **Accepted deviation:** today every association's control packets go before anyone's retransmissions, and every retransmission before anyone's new DATA. Afterwards, that priority holds within each association but not across them. Nothing changes in what any single peer sees |
| 9 | Queues between the loop's modules and the core (an inbound queue, an outbound queue), or direct calls | Direct calls. They share the loop thread, so a queue decouples nothing. An outbound queue would commit packets before `sendto` (contradicting decision 1), lose the in-hand retry, build SACKs and DATA that go stale before they leave, and lose the per-association priority and round-robin |
| 10 | Send and control calls as commands to the loop with a reply (only the loop thread touches associations, `associations_mutex` removed), or a brief lock | Brief lock. Commands with a reply would cost every `sctp_send_data` a wakeup round trip. A command without a reply cannot return the status synchronously. Checking against a snapshot of the state races with a SHUTDOWN being processed (decision 4). **Kept as an alternative** if lock contention ever outweighs the round trip |
| 11 | One wrapper (`drive`) around every input that refreshes the association first and collects its output after, or direct calls with one `collect` phase per pass | Direct calls. Sends go straight into the association with `submit`, application reads arrive with `on_read`, and output is collected once per pass before the send pass. A closing association is hidden by `live` until `collect` retires it, so later input sees no association, as today. Deliveries and notifications reach their queues at the end of the pass, not after each input. Nothing changes on the wire |
