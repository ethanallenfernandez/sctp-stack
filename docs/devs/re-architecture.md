# Re-architecture spec

Status: **in progress** on `re-architect`. Steps 1–5 of the [build plan](#build-plan) are done.

This spec moves the protocol logic out of `SCTP_Socket` into a sans-IO core
made of two parts: a stateless `Responder` that answers association setup
before any state exists (§5.1), and an `Association` that is the TCB, from
COOKIE_WAIT until it closes. Behaviour on the wire follows RFC 9260: it stays
as the archive's wherever that met the RFC, and is fixed wherever it did not.

The stack is rewritten from scratch to this design, as a simplified, clean
version of the previous implementation. That implementation is kept in
`archive/` as a reference for logic only (see `archive/README.md`): its types,
names, helpers and tests are not kept for compatibility, and are replaced
wherever something simpler does the job. The body of this spec describes the
new design only. Why it replaces the archive, and where each piece of the
archive went, are in the appendices.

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
- [Build plan](#build-plan)
- [Testing](#testing)
- [Invariants](#invariants)
- [RFC coverage](#rfc-coverage)
- [Decisions](#decisions)
- [Appendix A: Why the rewrite](#appendix-a-why-the-rewrite)
- [Appendix B: Data ownership](#appendix-b-data-ownership)
- [Appendix C: Code map](#appendix-c-code-map)

---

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
- RFC 9260 first, the archive second. Where the archive met the RFC, its
  behaviour on the wire is kept. Where it did not, the new code follows the
  RFC: every requirement the archive failed is listed, with the step that
  fixes it, in [RFC requirements the archive failed](#rfc-requirements-the-archive-failed).
  The archived tests are a catalogue of cases to cover: each is ported,
  rewritten freely against the new code, as soon as the code it needs exists
  (see [Build plan](#build-plan)). The accepted deviations are listed in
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

| Content | Representation |
|---|---|
| INIT and INIT ACK parameters | named fields for each parameter of §3.3.2 and §3.3.3. The parser applies the §3.2.1 stop, skip and report rules to types RFC 9260 does not define, skips a defined parameter that is in the wrong chunk, and keeps each parameter to report as the raw bytes that arrived, since they are sent back unchanged |
| State Cookie | stays bytes: the one exception. Ours is authenticated over the exact bytes that arrived, so `Cookie_Auth` is its codec: `generate` serializes and signs; `verify` decodes, finds the secret by the cookie's generation, checks the MAC over the bytes as they arrived, then checks the cookie against the packet's ports and tag (§5.1.5 steps 1–2). The responder still sees only a `State_Cookie`. The peer's, in an INIT ACK received, is echoed unchanged |
| HEARTBEAT info | in a HEARTBEAT received: the peer's, the whole chunk value kept as bytes and returned unchanged (§8.3). In a HEARTBEAT ACK received: ours, decoded |
| Error causes | one `error_cause` struct whose fields are decoded by code (Stale Cookie, Invalid Stream Identifier, Unrecognized Parameters, Unresolvable Address, ...); an unknown cause kept as bytes |
| Encoded sizes | answered by `wire/`, as `data_chunk_wire_size` already is: DATA bundling under the PMTU, PLPMTU probe padding, SACK fitting |
| Malformed contents | recorded in the struct when the RFC answers them rather than dropping the packet, so the protocol code can reply (for example Missing Mandatory Parameter for an INIT ACK without a State Cookie, §3.3.10.2). Only a malformed packet throws |

In `include/sctp/protocol/sctp.hpp`:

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
association itself, under the same lock hold as the action. While forming,
`submit` and `request_heartbeat` return `NOT_ESTABLISHED`: §6 sends DATA only
from ESTABLISHED on, apart from the optional bundling with a COOKIE ECHO, which
this stack does not do. Once a shutdown has started, `submit` returns
`SHUTTING_DOWN` (§9.2).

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
// the UDP socket, the wakeup pair, the loop thread, associations_mutex, the send back-off time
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
same batch is out of the blue (§8.4): for the peer, the association no longer
exists. A closing association's `next_deadline()` is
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
`Receiver` sends a window-update SACK only when the window it would advertise
has grown by at least a quarter of the receive buffer since the last one it
advertised. That is the receiver silly window syndrome avoidance §6.2 requires
(through RFC 1122 §4.2.3.3), and with one `on_read` per pass it never sends a
burst of window updates (9260-6.2-10, 9260-6.2-12).

After a restart the key stays the same, so the old association's unread
messages stay in `Receive_Queue` and count against the new association's
window until the ULP reads them. The window is only ever smaller than it could
be, never larger, so this is left as is.

### Routing a datagram

Inbound checks the checksum (§6.8) and parses, then applies the rules that need
no association, in this order:

1. A packet with Verification Tag 0 is silently discarded unless it is a lone
   INIT, and so is an INIT bundled with other chunks or carrying a nonzero tag
   (§8.5.1, 9260-12.3-2). INIT ACK and SHUTDOWN COMPLETE must also go alone
   (§6.10), but RFC 9260 gives the receiver no rule for one bundled with other
   chunks, so it is processed like any other packet.
2. A packet to a port other than ours belongs to no endpoint, and is out of the
   blue (§8.4).
3. Unknown chunks are stripped by the upper two bits of their type (§3.2):
   `00` and `01` drop the chunk and everything after it, `10` and `11` drop
   only the chunk, and `01` and `11` add an Unrecognized Chunk Type cause to
   report. The chunks before a stopping chunk are still processed. The causes
   are reported by the association, which can check the tag first.

A lead COOKIE ECHO is opened before the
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
like any other, with DATA bundled behind the COOKIE ECHO SACKed immediately
(§5.1.5 step 7). There is no "rest of the packet" hand-off.

`receive` returns false only when §8.4 treats the packet as out of the blue for
that association, for example a SHUTDOWN ACK in COOKIE_WAIT. `route` registers
any addresses the association learned (from an INIT ACK or §5.2.4 B) straight
away, so the next datagram in the batch finds it.

### Out of the blue

`answer_ootb` applies §8.4 in order, and the first rule that matches decides:

1. To or from a non-unicast address: discarded (9260-8.4-1).
2. Contains an ABORT: discarded.
3. An INIT, which reaches here only when it is to another port: an ABORT under
   the INIT's Initiate Tag with the T bit clear (9260-8.4-4). An INIT to our
   port goes to the responder (§5.1).
4. A lead COOKIE ECHO never reaches here: `route` gives it to the responder (§5.1).
5. Contains a SHUTDOWN ACK: a SHUTDOWN COMPLETE under the packet's tag with
   the T bit set.
6. Contains a SHUTDOWN COMPLETE: discarded.
7. Contains an ERROR with a Stale Cookie cause, or a COOKIE ACK: discarded.
8. Anything else: an ABORT under the packet's tag with the T bit set.

The answer goes on `orphans`. Nothing else is done with the packet (9260-8.4-12).

### ICMP

ICMP is handled by §10, with RFC 6951 §5.5 for the UDP encapsulation. Inbound
finds the association from the quoted packet (ICMP5), and ignores the message
when there is none. What the quote says travels with it:

```cpp
struct Quoted {                         // the start of the packet an ICMP message quotes
    uint32_t verification_tag;
    std::optional<uint32_t> init_tag;   // its Initiate Tag, when the quoted packet is an INIT
};
```

The association then applies ICMP6 (9260-10-5): "If the Verification Tag is
not 0 and does not match, discard the ICMP message. If it is 0 and the ICMP
message contains enough bytes to verify that the chunk type is an INIT chunk
and that the Initiate Tag matches the tag of the peer, continue with ICMP7."
The quoted packet is one this association sent, so a quoted INIT carries the
association's own tag as its Initiate Tag, and that is the tag it is compared
with. A quote too short to show the chunk type and Initiate Tag is discarded.
Then:

- Fragmentation Needed: `on_packet_too_big(destination, size, quoted, now)` (ICMP7).
- Protocol Unreachable, and UDP Port Unreachable, which RFC 6951 §5.5 maps to
  it: `on_unreachable(quoted, now)`. It closes the association as an ABORT
  with the T bit would. For a quoted INIT it does so only in COOKIE_WAIT
  (ICMP8, 9260-10-7, 9260-10-8).
- Any other ICMP message is ignored.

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

struct Init_Reply {                 // what the INIT ACK and cookie carry beyond the INIT's own contents
    uint32_t local_tag, local_tsn, local_tie_tag, peer_tie_tag;
    uint16_t out_streams, in_streams;   // our OS and MIS; init_ack caps the OS at the INIT's MIS (§3.3.3)
};

class Responder {
public:
    void configure(uint16_t local_port, std::vector<in_addr> advertised);   // at sctp_run

    // The INIT ACK, or the ABORT refusing the INIT, for an INIT with no TCB.
    std::optional<Outbound_Packet> answer_init(const SCTP_Packet&, const Inbound_Datagram&, Time now);

    // The two halves of answer_init, for an association's INIT handler.
    std::variant<Valid_Init, Outbound_Packet> check_init(const SCTP_Packet&, const Inbound_Datagram&);
    SCTP_Packet init_ack(const Valid_Init&, const Init_Reply&, Time now);

    std::optional<State_Cookie> open_cookie(const SCTP_Packet&, const Inbound_Datagram&);
    const std::vector<in_addr>& advertised() const;

private:
    Cookie_Auth cookies;            // takes `now` instead of reading a clock
    uint16_t local_port;
    std::vector<in_addr> advertised_;
};
```

`answer_init` is `check_init`, then fresh tags and our default stream counts,
then `init_ack`. An association calls `check_init`, applies its own state's
rules (§5.2.1, §5.2.2, §9.2), and then calls `init_ack` with its tags and the
stream counts it already advertised: §5.2.2 copies the association's existing
parameters into the INIT ACK and the cookie (9260-5.2.2-8). An invalid INIT is
refused before any state-dependent reply, so it never changes an existing
association (9260-3.3.2-9).

`check_init` discards an INIT whose Initiate Tag is 0 (§3.3.2), and refuses one
with 0 inbound or outbound streams, or with an a_rwnd below 1500, with an ABORT
under its Initiate Tag (§3.3.2).

### Addresses

The stack is IPv4 only. `check_init`, and the INIT ACK handler for an INIT ACK,
take the peer's addresses by §5.1.2:

- With no address parameters, the peer's address is the packet's source (A).
- A Host Name Address is refused with an ABORT carrying Unresolvable Address (B).
- Otherwise the peer's addresses are the IPv4 addresses listed plus the
  packet's source (C). IPv6 addresses are ignored, with no error indication,
  as 9260-5.1.2-8 and -9 require of an endpoint that supports one family.

Supported Address Types never causes an error. The INIT arrived over IPv4, so
§5.1.2 counts IPv4 as supported whatever the parameter lists (9260-5.1.2-10,
-11). The INIT and INIT ACK this stack sends list only IPv4 addresses, and
list them only when it is bound to more than one: a single-homed association
lists none (RFC 6951 §3.2, §5.7).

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
    void on_packet_too_big(const sockaddr_in& destination, uint32_t size, const Quoted&, Time now);
    void on_unreachable(const Quoted&, Time now);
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

```cpp
struct TCB_Peer {                   // what identifies the association on the wire (§14.2)
    uint32_t local_tag, peer_tag;
    uint32_t local_tie_tag{0}, peer_tie_tag{0};     // drawn on the first collision (§5.2.2)
    uint16_t local_port, peer_port;
    uint16_t out_streams, in_streams;               // as our INIT or INIT ACK advertised them, for Init_Reply (§5.2.2)
};
```

- `Time` is `std::chrono::steady_clock::time_point`, always passed in.
- The `Initiate` constructor starts in COOKIE_WAIT with an INIT due. The
  `State_Cookie` constructor starts in ESTABLISHED: it emits `opening` (COMMUNICATION_UP
  or RESTART) and starts heartbeats.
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

There is one fixed pipeline for every state. Per-state behaviour comes from the
gates and the per-chunk rules in [Per-state behaviour](#per-state-behaviour),
not from separate classes per state.

```cpp
bool Association::receive(const SCTP_Packet& pkt, const Inbound_Datagram& in, Time now) {
    switch (check_tag(pkt, in)) {           // §8.5.1; a lead COOKIE ECHO with in.cookie passes
        case Tag::DROP: return true;
        case Tag::OOTB: return false;
        case Tag::OK: break;
    }
    if (auto i = paths_.record_arrival(in, now)) sender_.reset_congestion(paths_, *i);   // a new source address (§7.2.5)
    on_arrival(now);                        // SHUTDOWN_SENT: clear errors, restart T2
    open_reply(in);
    for (const SCTP_Chunk& chunk : pkt.chunks) {    // in their order in the packet (§6.10)
        dispatch(chunk, in, now);
        advance(now);
        if (close_) return true;
    }
    if (receiver_.end_of_packet(now)) reply_sack();   // the packet's one SACK decision (§6.2)
    report_unrecognized(in.unrecognized);
    close_reply();                          // the replies leave in one packet (§12.4)
    advance(now);
    return true;
}
```

`dispatch` is a switch over the chunk type that calls the handler for it. A
COOKIE ECHO is handled only as the first chunk, with `in.cookie`. Every chunk,
DATA included, is handled in its order in the packet (9260-6.10-6), and
`advance` runs after each one, so each chunk is handled in the state the
previous one left behind. For example, a SACK that drains the last outstanding
DATA in SHUTDOWN_PENDING has already moved the association to SHUTDOWN_SENT by
the time a SHUTDOWN bundled after it is handled, and DATA ahead of a SHUTDOWN
is taken before the SHUTDOWN is. A DATA chunk only updates `Receiver`, and
closes the association if it carries no user data (§6.2). Whether to SACK is
decided once, after the last chunk: at most one SACK for each packet received
(9260-6.2-10), and an immediate one for the association's first DATA
(9260-5.1-18). Every other input also ends with `advance(now)`.

`record_arrival` returns the index of a path whose local address changed: the
one route change the stack can see. `Sender` then resets that path's
congestion state to its initial values (9260-7.2.5-1, 9260-7.2.5.2-1).

**One reply per packet.** While `receive` handles a packet, every control
chunk a handler or an `advance` edge produces is added to one open reply
packet, addressed to the packet's source, instead of becoming a packet of its
own. `close_reply` puts that packet on `control_`. So the response to one
packet is never more than one packet of chunks other than DATA (9260-12.4-2).
§12.4 lets the response chunks that fit in one packet be bundled, and a chunk
that does not fit is discarded, since a second packet is not allowed. A COOKIE
ACK goes first (§5.1). The SACK is exempt from this rule (§12.4: "this rule
does not apply to a SACK chunk"): it joins the reply if it fits, and otherwise
goes in a packet of its own, with its Gap Ack Blocks cut to the PMTU (§6.7). If
the packet closes the association, the open reply is dropped, and the
farewell is the only answer. Outside `receive` (timers, API calls), each
control packet goes on `control_` on its own, to `paths_.data_path()` unless
its handler names another destination.

`on_init` runs neither `record_arrival` nor `on_arrival`. An INIT carries
Verification Tag 0, so nothing shows it came from the peer: it does not
refresh a path, and it does not count as the "packet from its peer" that §9.2
lets clear the error count and restart T2 in SHUTDOWN_SENT. It then takes the
INIT rows of the [setup table](#association-setup).

---

## Association setup

Setup is ordinary association behaviour in `setup.cpp`. `Setup` holds what only
matters while forming:

```cpp
struct Setup {
    std::optional<Time> t1;                              // T1-init or T1-cookie
    uint8_t init_retransmits{0};                         // against Max.Init.Retransmits (§5.1)
    uint8_t stale_cookie_retries{0};                     // against MAX_STALE_COOKIE_RETRIES
    std::optional<std::vector<uint8_t>> peer_cookie;     // fact: the peer's State Cookie, echoed unchanged
    std::vector<std::vector<uint8_t>> to_report;         // the INIT ACK's parameters to report (§3.2.1), in an ERROR after the COOKIE ECHO
    std::optional<Time> cookie_echo_sent;                // for the Cookie Preservative (§5.2.6)
    uint32_t cookie_preservative_ms{0};                  // 0: none
    size_t next_address{0};                              // retransmissions rotate over the peer's addresses (§5.1)
    bool due{false};                                     // an INIT or COOKIE ECHO is to be sent
    bool established{false};                             // fact
};
```

Its packets are built by `poll_transmit` when due, never queued, so reaching
ESTABLISHED before one leaves means it simply never leaves.

| Case | Handled by | Result |
|---|---|---|
| INIT, no TCB (§5.1) | `Responder::answer_init` | INIT ACK or a refusing ABORT, on `orphans` |
| INIT in COOKIE_WAIT (§5.2.1) | `on_init` | INIT ACK with our own tag and TSN, to the primary |
| INIT in COOKIE_ECHOED (§5.2.1) or ESTABLISHED and later (§5.2.2) | `on_init` | ABORT if the INIT lists a new address; otherwise tie-tags drawn on the first collision, INIT ACK (our own tag and TSN in COOKIE_ECHOED) carrying the association's stream counts (§5.2.2) |
| INIT in SHUTDOWN_ACK_SENT (§9.2) | `on_init` | SHUTDOWN ACK |
| INIT ACK in COOKIE_WAIT, a_rwnd below 1500 (§3.3.3) | INIT ACK handler | an ABORT under the INIT ACK's Initiate Tag; nothing recorded, so the state stays COOKIE_WAIT and T1 keeps running |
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
| Stale Cookie ERROR in COOKIE_ECHOED (§5.2.6) | ERROR handler | clears the peer cookie and sets the Cookie Preservative to the RTT measured from the COOKIE ECHO to this ERROR plus 1 second (9260-5.2.6-3); `advance` returns to COOKIE_WAIT with an INIT due. COMMUNICATION_LOST after `MAX_STALE_COOKIE_RETRIES` |
| T1 expiry | `on_timeout` | the INIT or COOKIE ECHO is due again, to the next of the peer's addresses (9260-5.1-14), or COMMUNICATION_LOST after Max.Init.Retransmits |
| ABORT, other ERROR, HEARTBEAT, DATA, unrecognized chunks while forming | the ordinary handlers | as in [Per-state behaviour](#per-state-behaviour) |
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
                quiesce(); queue_shutdown(); start_t2(now); start_t5(now);
                continue;
            case SHUTDOWN_RECEIVED:
                if (!sender_.drained()) return;
                state_ = SHUTDOWN_ACK_SENT;
                quiesce(); queue_shutdown_ack(); start_t2(now);
                continue;
            case SHUTDOWN_SENT:
                if (!shutdown_.peer) return;
                state_ = SHUTDOWN_ACK_SENT;
                queue_shutdown_ack(); start_t2(now);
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

Actions are attached to **edges**, not to states, because the two edges into
SHUTDOWN_ACK_SENT differ: from SHUTDOWN_RECEIVED the association is quiesced
first, and from SHUTDOWN_SENT it already was. `quiesce` stops T3 and the
delayed SACK, since everything sent has been acknowledged and the SHUTDOWN or
SHUTDOWN ACK now carries the acknowledgement. It also stops heartbeats: see
[Implementation limits](#implementation-limits).

`queue_shutdown` and `queue_shutdown_ack` add the chunk to the open reply when
called inside `receive`, so it goes to the packet's source, and otherwise make
a control packet to `paths_.data_path()`. §9.2 names no destination for
either. The loop handles chained transitions. For example, `sctp_shutdown` with
nothing outstanding goes ESTABLISHED → SHUTDOWN_PENDING → SHUTDOWN_SENT in one
call.

### Facts

| Fact | Set by | Read in |
|---|---|---|
| `setup_.peer_cookie` | the INIT ACK handler; cleared by the Stale Cookie handler | COOKIE_WAIT, COOKIE_ECHOED |
| `setup_.established` | the COOKIE ACK handler, §5.2.4 B and D while forming | COOKIE_WAIT, COOKIE_ECHOED |
| `shutdown_.requested` | `Association::shutdown` | ESTABLISHED |
| `shutdown_.peer` | the SHUTDOWN handler, after `Sender` applies its cumulative TSN ack | ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_SENT |
| `Sender::drained()` | derived: cumulative TSN ack is next_tsn − 1 and nothing is waiting to be sent | SHUTDOWN_PENDING, SHUTDOWN_RECEIVED |

`Shutdown` holds the shutdown facts and its two timers:

```cpp
struct Shutdown {
    bool requested{false};          // fact: Association::shutdown
    bool peer{false};               // fact: a SHUTDOWN was received
    std::optional<Time> t2, t5;     // T2-shutdown; T5-shutdown-guard (§9.2)
};
```

Only `peer_cookie` is ever cleared, by the Stale Cookie handler, which is the
one backward step in §5.2.6. A SHUTDOWN arriving again in SHUTDOWN_ACK_SENT is
not a transition: its handler resends the SHUTDOWN ACK and restarts T2 (§9.2:
"MUST continue responding to SHUTDOWN chunks from its peer").

### Per-state behaviour

Three gates, read by the pipeline and `poll_transmit`, come straight from §6:

| Gate | True in | RFC |
|---|---|---|
| `transmits_data()` | ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_RECEIVED | §6: "DATA chunks MUST only be transmitted in" these states. The exception, DATA bundled with a COOKIE ECHO, is a MAY this stack does not take |
| `receives_data()` | ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_SENT | §6: DATA "MUST only be received" in these states; elsewhere it "SHOULD be discarded" |
| `processes_sack()` | ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_RECEIVED | §6: a SACK "MUST be processed" in these states, "MAY be processed in COOKIE-ECHOED" (nothing is outstanding there, so it is not), and elsewhere "SHOULD be discarded" |

`submit` accepts a message only in ESTABLISHED (§9.2: reject new data in the
shutdown states). What each chunk does, by state, once the tag check has
passed:

| Chunk | Handled in | Elsewhere | RFC |
|---|---|---|---|
| DATA | `receives_data()`. In SHUTDOWN_SENT, each packet carrying DATA is answered by a SHUTDOWN, plus a SACK if there are gaps or duplicates, and T2 restarts | discarded | §6, §9.2 |
| SACK | `processes_sack()` | discarded | §6 |
| HEARTBEAT | every state: a HEARTBEAT ACK echoing its TLVs | | §8.3 |
| HEARTBEAT ACK | every state: confirms the path it names if the nonce matches | | §8.3 |
| ABORT | every state, once §8.5.1 B accepts its tag: closes with COMMUNICATION_LOST and its causes | | §8.5.1, §9.1 |
| ERROR | a Stale Cookie cause in COOKIE_ECHOED (the setup table); any other cause in every state: COMMUNICATION_ERROR | a Stale Cookie cause outside COOKIE_ECHOED: discarded | §5.2.6, §3.3.10 |
| SHUTDOWN | ESTABLISHED, SHUTDOWN_PENDING: `shutdown_.peer`. SHUTDOWN_RECEIVED: its cumulative TSN ack is applied again. SHUTDOWN_SENT: `shutdown_.peer`, so `advance` sends the SHUTDOWN ACK. SHUTDOWN_ACK_SENT: the SHUTDOWN ACK again, T2 restarted | COOKIE_WAIT, COOKIE_ECHOED: discarded | §9.2 |
| SHUTDOWN ACK | SHUTDOWN_SENT, SHUTDOWN_ACK_SENT: closes with a SHUTDOWN COMPLETE farewell | COOKIE_WAIT, COOKIE_ECHOED: out of the blue (`receive` returns false), so a SHUTDOWN COMPLETE with the T bit, and the state and T1 stay as they are. ESTABLISHED, SHUTDOWN_PENDING, SHUTDOWN_RECEIVED: discarded, as RFC 9260 gives no rule | §8.5.1 E, §9.2 |
| SHUTDOWN COMPLETE | SHUTDOWN_ACK_SENT, once §8.5.1 C accepts its tag: closes | ignored | §8.5.1 C, §9.2 |
| INIT | `on_init`: the setup table | | §5.2.1, §5.2.2, §9.2 |
| INIT ACK | COOKIE_WAIT: the setup table | discarded | §5.2.3 |
| COOKIE ECHO | every state, as the first chunk only: the setup table | | §5.2.4 |
| COOKIE ACK | COOKIE_ECHOED | discarded | §5.2.5 |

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
| `Paths` | `paths.cpp` | the path vector, the primary index, the association error count, destination selection (a timed-out retransmission takes the most divergent source and destination pair, §6.4.1); per path: status, heartbeat, RTO, PLPMTUD, `record_arrival` | §6.3.1, §8.1–8.3 |
| `Sender` | `sender.cpp` | the checks behind `submit`, outbound messages, SSNs, TSN assignment, outstanding map, acked retransmissions, peer rwnd, zero window probing, `Peer_Path::send`, fast retransmit and fast recovery, burst count, the ungated first retransmission, at most 2^16 − 1 ordered messages of a stream in flight (§6.1) | §6.1, §6.2.1, §6.3.2–6.3.3, §7.2.4 |
| `Receiver` | `receiver.cpp` | cumulative TSN, out-of-order map, duplicate TSNs, delayed SACK timer, the SACK's destination (where the last DATA came from, §6.7), our rwnd, reassembly, inbound streams, held messages, ULP-unread count (last `on_read` plus bytes delivered since) | §6.2, §6.5–6.6, §6.9 |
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

Control chunks are built in the handler, at the moment the RFC says to send
them, and added to the open reply, or to `control_` outside `receive` (see
[One reply per packet](#the-receive-pipeline) and [Transmission](#transmission)).

SACK processing is split so each owner writes only its own state: `Sender`
first works out what the SACK acknowledges (§6.2.1), `Paths` takes the RTT
sample and clears error counts (§6.3.1, §8.2), and `Sender` then grows cwnd,
restarts T3 and runs fast retransmit (§6.3.2, §7.2):

```cpp
void Association::on_sack(const sack_chunk_value& sack, const Inbound_Datagram& in, Time now) {
    Sack_Result r = sender_.process_sack(sack, paths_, now);   // per-path acks, RTT sample, violation
    if (r.violation) return close(Close{COMMUNICATION_LOST, abort_packet(in, CAUSE_PROTOCOL_VIOLATION)});
    paths_.on_ack(r.acks, r.rtt_sample, now);                  // RTO update, error clearing
    sender_.after_ack(r, paths_, now);                         // cwnd via congestion.cpp, T3 restarts, fast retransmit
}
```

### Sender

```cpp
struct Path_Ack {                       // what one SACK did for one path
    size_t path;
    uint32_t bytes_acked;               // newly acknowledged, cumulatively or by a Gap Ack Block
    bool earliest_acked;                // its T3 restarts (§6.3.2 R3)
    bool all_acked;                     // its T3 stops (§6.3.2 R2)
};

struct Sack_Result {
    std::vector<Path_Ack> acks;
    std::optional<std::pair<size_t, std::chrono::microseconds>> rtt_sample;   // only from a chunk sent once (§6.3.1 C5)
    bool cumulative_advanced;
    bool violation;                     // acknowledges a TSN never sent (§12.4)
};

class Sender {
public:
    Sender(uint32_t initial_tsn, uint16_t out_streams, uint32_t peer_rwnd);

    Sctp_Status submit(uint16_t stream, std::vector<uint8_t> data, bool unordered, uint32_t ppid);
    void start_transmission_opportunity();                                  // resets the burst count (§6.1)
    std::optional<Outbound_Packet> poll(const Paths&, Time now);            // tiers 3 and 4 of poll_transmit
    void on_sent(Paths&, const Outbound_Packet&, Time now);                 // commits the packet in hand

    Sack_Result process_sack(const sack_chunk_value&, const Paths&, Time now);
    void after_ack(const Sack_Result&, Paths&, Time now);
    void on_cumulative_ack(uint32_t tsn, Paths&, Time now);                 // a SHUTDOWN's Cumulative TSN Ack (§9.2)
    void on_t3(Paths&, size_t path, Time now);                              // §6.3.3 E1–E3
    void reset_congestion(Paths&, size_t path);                             // §7.2.5
    void on_timeout(Paths&, Time now);                                      // zero window probe (§6.1 A)

    std::optional<Time> next_deadline(const Paths&) const;                  // each path's T3, the zero window probe
    bool drained() const;                   // fact: nothing outstanding, nothing waiting
};
```

`Sender` is the only writer of `Peer_Path::send`, which is why it alone takes
`Paths&`.

### Receiver

```cpp
class Receiver {
public:
    Receiver(uint32_t peer_initial_tsn, uint16_t in_streams);

    std::optional<error_cause> on_data(const data_chunk_value&, uint8_t flags, const Inbound_Datagram&, Time now);  // No User Data closes (§6.2)
    bool end_of_packet(Time now);           // true: SACK now (first DATA, a gap, a duplicate, the second packet); else arms the delayed SACK (§6.2)
    sack_chunk_value make_sack(size_t room);    // Gap Ack Blocks from the lowest TSN, cut to room bytes (§6.7); clears the delayed SACK
    const sockaddr_in& sack_destination() const;    // where the last DATA came from (§6.7)
    bool on_read(size_t ulp_unread);        // true: a window update is due (§6.2)
    void on_timeout(Time now);              // the delayed SACK is due
    std::optional<Time> next_deadline() const;
    uint32_t cumulative_tsn() const;        // for SHUTDOWN (§9.2)

    std::vector<Received_Message> take_messages();
    bool drop_partial();                    // true if a partial delivery was cut short
    void reset(uint32_t peer_initial_tsn);  // §5.2.4 B
};
```

`dispatch` calls `on_data` only when `receives_data()`; otherwise the DATA
chunk is discarded (§6).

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
    // data_path(), retransmission_path(), on_ack(), heartbeats, ...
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
runs `advance` after each and stops once `close_` is set. The order is
deterministic, so a test that fires several timers at once always sees the
same result.

There is no timer queue. The endpoint takes the minimum of every association's
`next_deadline()` when it computes the `poll()` timeout. `Expiration_Queue`,
`Expiration_Timer_Type`, `Expiration_Key` and `Expiration_Fallback` are deleted.

T1 starts when the INIT or COOKIE ECHO actually leaves (`on_sent`, §5.1 A),
and T3 when a DATA chunk does (§6.3.2 R1). When T2 expires, the SHUTDOWN is
rebuilt with the current Cumulative TSN Ack (§9.2: "resend the SHUTDOWN chunk
with the updated last sequential TSN received from its peer").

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

1. the head of `control_`: a received packet's reply (COOKIE ACK, SACK,
   HEARTBEAT ACK, SHUTDOWN ACK, ERROR, ...), or a control packet made outside
   `receive` (HEARTBEAT, SHUTDOWN on T2, INIT ACK for a collision). Each chunk is
   **built in its handler** with the SACK contents, destination and source as of
   that moment. `control_` is capped at `MAX_QUEUED_CONTROL` packets, beyond which
   new ones are dropped.
2. the INIT or COOKIE ECHO, built from `Setup` while forming and one is due.
3. a retransmission. The first packet after T3 expiry or Fast Retransmit is
   **not limited by cwnd** (§6.3.3 E3, §7.2.4).
   `Sender::rtx_ungated_` is set by T3 and Fast Retransmit, and cleared by
   `on_sent`. Later retransmissions are limited by their destination's cwnd.
4. new DATA cut from the outbound messages, limited by cwnd, peer rwnd,
   Max.Burst and the AMDCS. TSNs are assigned only at this point (§14.2: "just
   prior to transmit").

For 3 and 4, it also bundles any pending delayed SACK, and sets the I bit on the
last DATA chunk when the packet fills the congestion or receive window, or in
SHUTDOWN_PENDING, so the SACK that reopens the window or completes the shutdown
is not delayed (§3.3.1: the I bit "MAY be set by the sender whenever the
sender of a DATA chunk can benefit from the corresponding SACK chunk being
sent back without delay"). Outbound calls `start_transmission_opportunity()` on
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
  and an entry is removed once it passes. Each has the step that fixes it in
  [RFC requirements the archive failed](#rfc-requirements-the-archive-failed),
  and that step is not finished while its entries still fail.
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

6. **Responder** (`src/responder/`): `Time`, `Inbound_Datagram`, `Quoted`,
   `Valid_Init`, `Init_Reply`, then `Responder`:
   `configure`, `check_init`, `init_ack`, `answer_init`, `open_cookie`.
   - `check_init` silently discards an INIT whose Initiate Tag is 0 (§3.3.2).
     The archive answered it with an ABORT: see
     [RFC requirements the archive failed](#rfc-requirements-the-archive-failed).
   - `init_ack` offers an OS no larger than the INIT's MIS (§3.3.3)
     [9260-3.3.3-11]: the smaller of the OS in `Init_Reply` and the INIT's MIS.
     The archive always offered `LOCAL_OUT_STREAMS`. The same count goes to
     `Cookie_Auth::generate`, so the cookie agrees with the INIT ACK.
   - `Init_Reply` carries the stream counts, so `build_init_ack` takes them
     instead of `LOCAL_OUT_STREAMS`.
   - Fixes 9260-3.3.2-9 and 9260-5.2.2-8, with the address rules of §5.1.2.
   - New unit tests: INIT validation, the OS capped at the INIT's MIS, cookie
     round trip, staleness at a given `now`. `fuzz_state_cookie` is pointed at `open_cookie`.
7. **Congestion and paths** (`src/association/`): `congestion.cpp`, and the
   core of `Paths`: the path vector, primary index, `find`, `set_primary`,
   RTO (§6.3.1), path status, `count_error`, destination selection,
   `record_arrival`. Heartbeats and PLPMTUD come in step 14.
   - Fixes 9260-6.4.1-2, 9260-7.2.5-1 and 9260-7.2.5.2-1.
   - New unit tests for both, with no association involved.
8. **Association skeleton:** both constructors, `check_tag` (§8.5.1), the
   receive pipeline and `dispatch`, `advance`, `close`, `control_`,
   `poll_transmit` and `on_sent` for control packets, `next_deadline` and
   `on_timeout`, the take methods, ABORT and ERROR handling (§3.3.7, §3.3.10),
   reporting unrecognized chunks and parameters, and `Association::abort`.
   - Fixes 9260-6.10-6 (chunks in order), 9260-12.4-2 (one reply per packet)
     and 9260-9.1-7 (an ABORT's causes reach the ULP).
9. **Setup** (`setup.cpp`): every row of the
   [setup table](#association-setup) that does not need the endpoint, T1, and
   the INIT and COOKIE ECHO built by `poll_transmit`.
   - Fixes 9260-3.3.3-9, 9260-5.1-14 and 9260-5.2.6-3.
   - The INIT asks for `Initiate::out_streams`, so `build_init` takes the
     stream counts too. COMMUNICATION_UP and RESTART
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
   - Fixes 9260-8.4-1.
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
    (§6.5, §6.6). Each SACK is built in its handler and added to the reply.
    - Fixes 9260-5.1-18, 9260-6.2-17, 9260-6.7-2, 9260-6.7-6 and 9260-6.7-7.
    - Brings back `tests/integration/reorder.cpp`.
13. **Sender** (`sender.cpp`): `submit`, SSNs, TSN assignment, tiers 3 and 4
    of `poll_transmit`, the packet in hand, `process_sack` and `after_ack`,
    T3, fast retransmit and fast recovery, Max.Burst, zero window probing,
    the ungated first retransmission.
    - Fixes 9260-6.1-23.
    - Brings back `tests/integration/retransmission.cpp`,
      `tests/integration/reliability.cpp` and
      `tests/integration/fragmentation.cpp`.
14. **Heartbeats and PLPMTUD:** heartbeats in `Paths` (§8.3), path failure
    and confirmation, `change_heartbeat`, `request_heartbeat`; `plpmtud.cpp`,
    `on_packet_too_big` and `on_unreachable`.
    - Fixes 9260-10-5, 9260-10-7, 9260-10-8, 6951-5.5-3 and 6951-5.5-4.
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

16. **Check.** `pending` and `baseline` are both empty. `make asan`, `make tsan` and `make fuzz` run clean.
    Review the [invariants](#invariants).
17. **Docs.** Write the developer docs under `docs/devs/` for the new layout,
    and fold this spec into them.
18. **Remove the archive.** Delete `archive/` once every archived test has
    been brought back.

---

## Testing

The archived integration, interop and `tests/rfc/` tests go through the public
API or the wire, so once ported they show the new stack meets RFC 9260 on the
wire, and behaves as the archive did wherever the archive met it. The white-box tests reach internals only through
`tests/test_access.hpp` (step 11).

- Unit tests cover the leaf modules (steps 2–7) without an association.
- The sans-IO harness (step 9) covers the core without sockets. Each step from
  8 to 14 adds harness tests for the sections it implements.
- White-box tests that needed internals only to build an association are moved
  onto the sans-IO harness as they come back.
- `fuzz_state_cookie` targets `Responder::open_cookie`. `fuzz_packet` gains a
  mode that feeds an established `Association` (step 13).
- Every requirement keeps the ID it has in `rfc_requirements.md`, and the
  check in `tests/rfc/` that prints that ID is its test. A step that fixes a
  requirement in [RFC requirements the archive failed](#rfc-requirements-the-archive-failed)
  also adds a unit or harness test for it.

### The sans-IO harness

`tests/harness.hpp` (step 9) runs two sides, each a `Responder` and its
associations, in one thread, with a fake clock and a simulated network
between them:

```cpp
enum class Side { A, Z };

using Duration = std::chrono::steady_clock::duration;

class Harness {
public:
    explicit Harness(uint64_t seed = 1);
    Association& associate(Side from, uint16_t out_streams);    // the initiator's COOKIE_WAIT association
    Association* association(Side, Association_Key);            // nullptr once retired

    void step();                        // deliver every packet due now, then fire every timer due now
    void advance(Duration);             // move the clock, stepping at each deadline on the way
    bool run_until(std::function<bool()> done, Duration limit);

    // The network, applied to each packet as it is sent.
    void drop_next(Side from, std::function<bool(const SCTP_Packet&)> match);
    void set_loss(double rate);
    void set_reorder(double rate, Duration max_delay);
    void set_duplicate(double rate);
    void set_delay(Duration one_way);

    std::vector<SCTP_Packet> sent(Side);            // every packet a side sent, in order, then cleared
    std::vector<Notification> notifications(Side);  // likewise
    std::vector<Received_Message> messages(Side);   // likewise
    Time now() const;
};
```

It plays the endpoint's part with the same calls the endpoint makes (`route`'s
logic for a COOKIE ECHO or INIT with no association, `poll_transmit`,
`on_sent`, `next_deadline`, `on_timeout`, the `take_*` methods), so it tests
the core alone. Randomness comes only from the seed, so a failing run repeats.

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
13. `receive` dispatches every chunk in its order in the packet, and the only
    loop over a packet's chunks inside the association is that one (§6.10).
14. A received packet produces at most one packet of chunks other than DATA
    and SACK: control chunks made during `receive` go only to the open reply
    (§12.4).
15. Only `Sender` changes `Path_Congestion`, and only through the functions in
    `congestion.cpp`.
16. Every limit the RFC does not set is listed in
    [Implementation limits](#implementation-limits), and no other constant
    changes what goes on the wire.

---

## RFC coverage

Who owns each part of RFC 9260 and RFC 6951, by section. The longest matching
section wins. [rfc-traceability.md](rfc-traceability.md) applies this table to
every one of the 526 MUST, SHOULD and RECOMMENDED sentences, with the build step
for each and the archive's result.

| Section | Owner | Step |
|---|---|---|
| §1 | n/a: introduction | — |
| §1.3 | `route`, `open`: one association per peer, found by any of its addresses; one local port (`sctp_bind`) | 10 |
| §1.6 | `tsn.hpp` (serial number arithmetic) | 1 |
| §2 | n/a: conventions | — |
| §3 | `wire/` codec | 2, 4 |
| §3.1 | `wire/` codec; Inbound and `check_tag` for the tag and checksum | 2, 8, 10 |
| §3.2 | `wire/` codec; Inbound strips unknown chunks (§3.2) | 4, 10 |
| §3.2.1 | `wire/` parameters; reported by `Responder` and `setup.cpp` | 4, 6, 9 |
| §3.2.2 | `wire/` parameters; reported by `Responder` and `setup.cpp` | 4, 6, 9 |
| §3.3.1 | `wire/`; `Receiver`, `Sender` | 4, 12, 13 |
| §3.3.2 | `wire/`; `Responder::check_init` | 4, 6 |
| §3.3.3 | `wire/`; `Responder::init_ack`, the INIT ACK handler | 4, 6, 9 |
| §3.3.4 | `wire/`; `Receiver` builds, `Sender` processes | 4, 12, 13 |
| §3.3.5 | `wire/`; `Paths` heartbeats | 4, 14 |
| §3.3.6 | `wire/`; `Paths` heartbeats | 4, 14 |
| §3.3.7 | `wire/`; the ABORT handler, `close` | 4, 8 |
| §3.3.8 | `wire/`; `shutdown.cpp` | 4, 15 |
| §3.3.9 | `wire/`; `shutdown.cpp` | 4, 15 |
| §3.3.10 | `wire/`; the ERROR handler | 4, 8 |
| §3.3.11 | `wire/`; `setup.cpp` | 4, 9 |
| §3.3.12 | `wire/`; `setup.cpp` | 4, 9 |
| §3.3.13 | `wire/`; `shutdown.cpp` | 4, 15 |
| §4 | `Association::advance` | 8 |
| §5 | `Responder`, `setup.cpp` | 6, 9 |
| §5.1.1 | `Responder::init_ack`, `Sender`, `Receiver` | 6, 12, 13 |
| §5.1.2 | `Responder::check_init`, the INIT ACK handler | 6, 9 |
| §5.1.3 | `Cookie_Auth::generate` | 3, 6 |
| §5.1.4 | `Cookie_Auth::verify`, `Responder::open_cookie`, `route` | 3, 6, 10 |
| §5.1.5 | `Cookie_Auth::verify`, `Responder::open_cookie`, `route` | 3, 6, 10 |
| §5.1.6 | n/a: example | — |
| §5.2 | `Association::on_init`, `setup.cpp` | 9 |
| §5.2.4 | `setup.cpp`; `route` for case A | 9, 15 |
| §5.3 | `crypto/random.hpp` | 3 |
| §5.4 | `Paths` | 14 |
| §6 | the gates, `Sender`, `Receiver` | 8, 12, 13 |
| §6.1 | `Sender` | 13 |
| §6.2 | `Receiver` | 12 |
| §6.2.1 | `Sender::process_sack` | 13 |
| §6.3 | `Paths` (RTO), `Sender` (T3) | 7, 13 |
| §6.3.1 | `Paths` | 7 |
| §6.4 | `Paths` | 7 |
| §6.5 | `Sender`, `Receiver` | 12, 13 |
| §6.6 | `Sender`, `Receiver` | 12, 13 |
| §6.7 | `Receiver` | 12 |
| §6.8 | `wire/checksum.hpp`, Inbound | 2, 10 |
| §6.9 | `Sender`, `Receiver` | 12, 13 |
| §6.10 | `wire/`, the receive pipeline, `poll_transmit` | 2, 8, 13 |
| §7 | `congestion.cpp`, `Sender` | 7, 13 |
| §7.3 | `plpmtud.cpp`, `Paths` | 14 |
| §8 | `Paths` | 7, 14 |
| §8.1 | `Paths::count_error` | 7 |
| §8.3 | `Paths` | 14 |
| §8.4 | `answer_ootb` | 10 |
| §8.5 | Inbound, `Association::check_tag` | 8, 10 |
| §9.1 | the ABORT handler, `Association::abort`, `close` | 8 |
| §9.2 | `shutdown.cpp`, `advance` | 15 |
| §9 | `sctp_close`, which ends every association | 10 |
| §10 | Inbound, `on_packet_too_big`, `on_unreachable` | 14 |
| §11 | `endpoint/api.cpp` (informational) | 10 |
| §12 | see [Security](#security-12) | — |
| §12.2.3 | n/a: outside the stack (ESP, IKEv2) | — |
| §12.2.4 | `Responder::check_init`, the INIT ACK handler | 6, 9 |
| §12.3 | Inbound | 10 |
| §12.4 | ICMP, the open reply, `Sender::process_sack`, `Responder::init_ack` | 6, 8, 13, 14 |
| §13 | n/a: network management | — |
| §14.1 | `Cookie_Auth` (the secret) | 3 |
| §14.2 | `close`, `retire`: no CLOSED state | 8, 10 |
| §14 | informational: see [TCB parameters](#tcb-parameters-14) | — |
| §15 | n/a: IANA (the codes are in `sctp.hpp`) | — |
| §15.3 | `wire/` codec | 2, 4 |
| §15.4 | `wire/` codec | 2, 4 |
| §16 | `sctp_parameters` in `sctp.hpp` | 1 |
| RFC 6951 | Inbound, Outbound (UDP encapsulation) | 10 |
| RFC 6951 §2 | n/a: conventions | — |
| RFC 6951 §3 | `Responder`, `setup.cpp`: which addresses an INIT or INIT ACK lists | 6, 9 |
| RFC 6951 §5.1 | `Paths` (a UDP port per destination) | 7 |
| RFC 6951 §5.3 | Outbound, `wire/checksum.hpp` | 2, 10 |
| RFC 6951 §5.4 | Inbound, `Paths` | 7, 10 |
| RFC 6951 §5.7 | `Responder`, `setup.cpp`: which addresses an INIT or INIT ACK lists | 6, 9 |
| RFC 6951 §5.8 | n/a: ECN is not implemented | — |
| RFC 6951 §5.5 | Inbound, `on_unreachable` | 14 |
| RFC 6951 §5.6 | `plpmtud.cpp` | 14 |

### The ULP interface (§11)

§11 says: "Please note that this section is informational only." The public
calls, `Received_Message` and `Notification` follow its primitives and
notifications where that is simple, but their shapes are this stack's choice,
not requirements. COMMUNICATION_UP carries the address list and stream counts
because §11.2.4 lists them, and the ULP needs the outbound count to pick a
stream.

### Security (§12)

| §12 | What it asks | Where |
|---|---|---|
| 12.2.4.1 | avoid committing resources before a request is legitimate | the responder holds no per-peer state, and an association exists only once a cookie verifies (invariant 2) |
| 12.2.4.1 | do not answer unexpected packets sent to non-unicast addresses | `answer_ootb` rule 1 |
| 12.2.4.1 | an INIT or INIT ACK with a Host Name Address is answered with an ABORT | `check_init`, the INIT ACK handler (§5.1.2 B) |
| 12.2.4.2 | the INIT ACK goes back to the INIT's source; the Verification Tag keeps extraneous packets out | `answer_init`; `check_tag` |
| 12.2.4.3 | policy limits on associations per peer are "expected" | not implemented: no MUST or SHOULD. Such a limit would sit in `route` before `open` |
| 12.2.2, 12.2.3 | SCTP-AUTH, ESP, IKEv2 | not implemented: optional or outside the stack |
| 12.3 | discard an INIT bundled with other chunks or with a nonzero tag | Inbound rule 1 |
| 12.4 | ICMP handling of §10 | [ICMP](#icmp) |
| 12.4 | at most one non-DATA packet in reply to one packet | the open reply (invariant 14) |
| 12.4 | abort on a SACK acknowledging a TSN never sent | `Sender::process_sack` sets `violation` |
| 12.4 | keep the INIT ACK small | the State Cookie is 96 bytes plus 4 per peer address, and the INIT ACK lists our addresses only when there are several (RFC 6951 §3.2). Every Unrecognized Parameter is still reported; leaving some out is a MAY |
| 14.1, 5.1.3 | the cookie secret is random, of sufficient length, changed hourly | `Cookie_Auth`: 32 random bytes from `random_bytes`, rotated every `COOKIE_SECRET_ROTATION` |

### TCB parameters (§14)

§14 is "for illustrative purposes and is not considered to be requirements on an
implementation". Where each parameter it lists lives:

| §14 parameter | Here |
|---|---|
| Associations (14.1) | `SCTP_Socket::associations`, and `peer_addresses` for the lookup |
| Secret Key (14.1) | `Responder::cookies` |
| Address List, SCTP Port (14.1) | `Responder::advertised_`, `Responder::local_port` |
| Peer Verification Tag, My Verification Tag | `TCB_Peer::peer_tag`, `TCB_Peer::local_tag` |
| State | `Association::state_`; no CLOSED state (§14.2) |
| Peer Transport Address List, Primary Path | `Paths` |
| Overall Error Count, Overall Error Threshold | `Paths::error_count_`, `ASSOCIATION_MAX_RETRANS` |
| Peer Rwnd, Next TSN, Outbound Streams, Out Queue | `Sender` |
| Last Rcvd TSN, Mapping Array, Ack State, Inbound Streams, Reasm Queue, In Queue | `Receiver` |
| Receive Buffer | `Receiver`'s held messages, then `Receive_Queue` |
| Local Transport Address List | `Responder::advertised_`; each path's `Peer_Path::source` |
| Association Maximum DATA Chunk Size | derived by `Paths` from each path's PLPMTU |
| Error Count, Error Threshold, state (14.3) | `Peer_Path::status`, `PATH_MAX_RETRANS` |
| cwnd, ssthresh, partial bytes acked | `Peer_Path::send.cc` |
| RTO, SRTT, RTTVAR | `Peer_Path::rto` |
| PMTU, PMDCS | `Peer_Path::plpmtud` |
| Per Destination Timer | `Peer_Path::send.t3` |
| RTO-Pending | `Sender`: the outstanding chunk being timed for each path |
| last-time | `Peer_Path::send.new_data_sent_at`, `Peer_Path::hb` |

---

## Decisions

- **The initiator is an `Association`; only the responder is stateless.** §4
  creates the TCB on ASSOCIATE, and §5.2 is written per TCB state. A separate
  initiation object would repeat the ABORT, ERROR, HEARTBEAT and DATA handling
  and need a hand-off when it completed.
- **A restart replaces the association** (retire, then open) rather than
  resetting it in place, so construction is the only way an association's
  state is initialised.
- **An INIT does not count as an arrival.** `on_init` skips `record_arrival`
  and `on_arrival`, because an INIT's tag is 0 and does not show it came from
  the peer (§8.5). The archive ran `on_arrival` for it, so an INIT in
  SHUTDOWN_SENT cleared the error count and restarted T2.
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

**Accepted deviations from the archive**, both only in ordering across
associations, never in what a single peer sees:

- **Send order.** In the archive every association's control packets go before anyone's
  retransmissions, and every retransmission before anyone's new DATA. Afterwards
  that priority holds within each association but not across them.
- **Notification order.** In the archive a notification is queued the moment its event
  happens. Afterwards an association's notifications reach `Notification_Queue`
  at `collect` (or at `retire` for a restart), so each association's stay in
  order, but notifications from different associations in the same pass can
  arrive in a different order than in the archive.

### Implementation limits

Every constant that changes behaviour but that RFC 9260 does not set, with what
the RFC says about it. The values are those of the archive.

| Limit | Value | Basis |
|---|---|---|
| `MAX_COOKIE_LIFE` | 120 s, the most `Valid.Cookie.Life` plus a Cookie Preservative can reach | §3.3.2.1.3: "The receiver MAY choose to ignore the suggested cookie life span increase for its own security reasons" |
| `COOKIE_SECRET_ROTATION` | 60 min; the previous secret is kept one more period | §5.1.3: "The secret key SHOULD be changed reasonably frequently (e.g., hourly)" |
| `MAX_STALE_COOKIE_RETRIES` | 2 | §5.2.6 lets the endpoint resend the INIT (alternatives 1 and 3) or give up (alternative 2). It resends at most this many times, then gives up |
| `LOCAL_OUT_STREAMS`, `LOCAL_MAX_IN_STREAMS` | 10, 65535 | §5.1.1 leaves the counts to the endpoint. `sctp_associate` overrides the OS |
| `MAX_QUEUED_CONTROL` | 256 control packets per association | No RFC rule. It bounds memory when the peer provokes replies faster than they leave. A reply dropped here is one the peer repeats the request for (HEARTBEAT, DATA), or one a timer resends (SHUTDOWN, SHUTDOWN ACK) |
| `SEND_BUFFER` | 256 KiB of unsent messages per association; `submit` returns `QUEUE_FULL` beyond it | Local buffering, outside the protocol. §11's SEND primitive is informational |
| `MAX_SEND_BATCH` | 64 packets per send pass | Lets the loop go back to receiving and timers. No wire rule: cwnd, rwnd and Max.Burst still decide what may be sent |
| `SEND_RETRY_DELAY` | 10 ms after a failed `sendto` | A local failure is not loss, so nothing in §6.3.3 or §7.2.3 applies. The packet stays in hand and is retried |
| `CLOSE_DRAIN_TIMEOUT` | 100 ms | How long `sctp_close` waits for farewells to leave. Local API |
| Heartbeats stop at SHUTDOWN_SENT and SHUTDOWN_ACK_SENT (`quiesce`) | | No RFC rule for heartbeats in the shutdown states. T2 retransmissions already count errors toward Association.Max.Retrans (§9.2), so they detect a dead peer |

`T5-shutdown-guard` (5 × RTO.Max) and every value in `sctp_parameters` are the
RFC's own (§9.2, §16), not limits.

### RFC requirements the archive failed

Each of these changes what a peer sees. Its entry leaves `baseline` once it
passes, and an archived test that checked the old behaviour changes with the
fix. "Done" means the code already in the tree satisfies it, and the test that
shows it returns in step 11. Each is checked by the `tests/rfc/` requirement of
the same ID, and the step that fixes it adds a unit or harness test.

| Requirement | What RFC 9260 asks | Fix | Step |
|---|---|---|---|
| 9260-3.3.2-7 | an INIT with Initiate Tag 0 is silently discarded | `check_init` discards it; the archive answered with an ABORT | 6 |
| 9260-3.3.2-9 | an INIT with a_rwnd below 1500 is discarded, answered with an ABORT, and changes no association | `check_init` refuses it before any state rule runs | 6 |
| 9260-3.3.3-9 | the same for an INIT ACK | the INIT ACK handler sends the ABORT and records nothing | 9 |
| 9260-3.3.3-11 | the INIT ACK's OS is not above the INIT's MIS | `init_ack` caps it, and the cookie gets the same count | 6 |
| 9260-3.3.5-2, 9260-8.3-6 | Heartbeat Info carries the send time and the destination | `heartbeat_chunk_value` has both; `Paths` fills them | done (4), 14 |
| 9260-8.3-8 | a HEARTBEAT ACK echoes every TLV of the HEARTBEAT | `peer_heartbeat_chunk_value` keeps the whole chunk value | done (4) |
| 9260-5.1-14 | INIT and COOKIE ECHO retransmissions use all the peer's addresses | T1 moves them to the next address | 9 |
| 9260-5.1-18 | the association's first DATA is SACKed at once | `Receiver::end_of_packet` | 12 |
| 9260-5.2.2-8 | a colliding INIT's INIT ACK and cookie copy the association's parameters | `Init_Reply` carries its stream counts | 6, 9 |
| 9260-5.2.6-3 | the Cookie Preservative is the measured RTT plus at most 1 s | `Setup` times the COOKIE ECHO and asks for RTT + 1 s | 9 |
| 9260-6.1-23 | at most 2^16 − 1 ordered messages of a stream in flight | `Sender` holds the next one back | 13 |
| 9260-6.2-17, 9260-6.7-6, 9260-6.7-7 | one SACK, Gap Ack Blocks from the lowest TSN, cut to the PMTU | the SACK goes last in the reply, sized by `wire/` | 12 |
| 9260-6.4.1-2 | a timed-out retransmission takes the most divergent source and destination pair | `Paths::retransmission_path` | 7 |
| 9260-6.7-2 | the SACK goes to where the last DATA came from | `Receiver` keeps that address | 12 |
| 9260-6.10-6 | chunks are processed in their order in the packet | the receive pipeline dispatches every chunk, DATA included, in order | 8 |
| 9260-6.10-7 | a partial chunk is dropped, not the chunks before it | `deserialize_sctp_packet` | done (2) |
| 9260-7.2.5-1, 9260-7.2.5.2-1 | congestion control starts over after a route change | a new local address for a path resets its congestion state | 7 |
| 9260-8.4-1 | an OOTB packet to or from a non-unicast address is discarded | `answer_ootb` rule 1 | 10 |
| 9260-9.1-7 | an ABORT's Upper Layer Abort Reason reaches the ULP | `Close::causes` on the COMMUNICATION_LOST notification | 8 |
| 9260-10-5 | the tag an ICMP message quotes is checked | `on_packet_too_big` and `on_unreachable` check `Quoted` | 14 |
| 9260-10-7, 9260-10-8, 6951-5.5-3, 6951-5.5-4 | Protocol Unreachable, and UDP Port Unreachable mapped to it, abort the association | `on_unreachable` | 14 |
| 9260-12.4-2 | the reply to one packet is at most one packet of control chunks | one open reply per received packet | 8 |

---

## Appendix A: Why the rewrite

The problems with the archived implementation that this design answers.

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

---

## Appendix B: Data ownership

Where each piece of the archive's state lives in the new design.

| Archive | Becomes |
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

## Appendix C: Code map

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
| `plpmtud.cpp` | `association/plpmtud.cpp` (free functions, called by `Paths`); the lookup in `handle_icmp_ptb` / `run_icmp_errors` → `endpoint/inbound.cpp`, the tag check → `on_packet_too_big` / `on_unreachable` |
| `internal.hpp` path helpers (`primary`, `data_path`, `retransmission_path`, `amdcs`, ...) | `Paths` member functions; `reply_destination` is deleted, replaced by the open reply |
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
