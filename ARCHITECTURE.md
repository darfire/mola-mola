# Architecture

Mola-mola (Minimal-Overhead Lazy Analysis, Many Observers Listening Along) is a protocol
analysis library: packets in, protocol events out. It has no user interface of its own;
applications register callbacks on events, and the engine parses only as much of each
packet as the taps' graphs and those callbacks need.

## Crates

```mermaid
graph LR
    cli[mola-cli<br/>demo and test tool, examples] --> protocols
    cli --> io
    afpacket[mola-afpacket<br/>live capture on Linux] --> core
    io[mola-io<br/>pcap and pcapng readers] --> core
    protocols[mola-protocols<br/>built-in dissectors] --> core
    cli --> core
    core[mola-core<br/>engine, no I/O, no protocols]
```

- **mola-core**: the engine. Protocol-agnostic: it knows layers, fields, connections,
  streams and events, but no protocol by name. No I/O, no dependencies (decryption,
  behind the `decrypt` feature, is in mola-protocols).
- **mola-protocols**: the dissectors (Ethernet, IP, TCP, TLS, HTTP/1-3, QUIC, DNS, ...),
  written against mola-core's traits, and `registry()`, which registers them all.
- **mola-io**, **mola-afpacket**: packet sources, as `Capture`s.
- **mola-cli**: the `mola` tool and the examples; off until its redesign, outside the workspace.

## The main structures

### Setting up

| Structure | In a phrase |
|---|---|
| `Registry` | The protocols the engine knows: what each declares (fields, events, keys, connections), how protocols find each other (ports, EtherTypes, probes), and a default dissector for each. |
| `Protocol`, `Dissector`, `IntoNode`, `NodeDissector` | What a graph node is of: a `ProtocolId`, or a protocol object such as `Tcp::new()` or `Http2::new()`, whose `Protocol` impl says whether it dissects packets (`Dissector::Packet`) or what streams carry (`Dissector::Stream`); `Dns::over_stream()` is DNS in streams. Building puts each node's dissector in the engine's copy of the registry, after checking that it is of a registered protocol and declares the same fields, events, keys, endpoints and connections, or for a stream protocol the same fields, events, form and opening events (`BuildError::UnlikeDissector`); one kind per protocol, of packets and of streams, in an engine, for now (`BuildError::TwoDissectors`). |
| `Builder<T>` | The engine's settings (registry, limits, memory, zones) and its taps; builds a `Mola`, or a `Parallel` when `T` is `PerWorker`. No state or callbacks of its own: every analysis is a tap. |
| `Tap<C, K>`, `TapHandle<C>` | One analysis with its own state, graph (the traffic it wants; none = every packet, for `inspect` alone; ready-made `Graph`s join it with `GraphBuilder::include`, each matched on its own), and callbacks, all on that graph: on its nodes, and engine events on `g.on` (a tap has no `on` of its own); the handle takes its state back (`Mola::state_of`, `Finished::take`, `Parallel::take`). `Tap::new(state)` (`K = OneThread`, state only `Send + 'static`) turns the builder into `Builder<OneThread>`, which has no `parallel`: a compile error. `Tap::per_worker(|worker| …)` (`K = PerWorker`) makes a state for each worker and each run. `Tap::inspect(|i| i.packets(..).layers(..).leftovers(..).discards(..))` is for tests and tools that look at whole packets: every packet, every layer of each registered protocol, undissected bytes and discards. Building still refuses, at untyped nodes, events no protocol has (`UnknownEvent`) and stream events of a protocol without streams (`NoStreams`). |
| `Plan` (internal) | What the taps' graphs and callbacks together need parsed, worked out once when building. |
| `BuildError` | Why building failed: an unknown protocol, event or field; a filter field that cannot be tested, is of another node's protocol or of a stream protocol; a filter that loops, or has a label twice; a stream event of a protocol without streams; a distribution key field that is not a key, or no distribution key; too many taps. |

### Filter graphs

| Structure | In a phrase |
|---|---|
| `Graph` | The traffic a tap wants (internally, a tap's graph and the graphs it includes are its filter): layers from the first one on, one protocol per node, with branches (IPv4 or IPv6), joins, optional layers, and labels; no way back. A node takes one layer, and a label names one node. After a connection's layer it can go on into the protocols of its streams, such as TLS. Built with `start` (or `start_maybe`) and the node's methods, or with `Graph::build` and a closure. |
| `NodeMut` | The node just added, or gone back to with `at`: `then` and `maybe` add the next one, required or optional; `link` joins an existing one; `with`, `with_any`, `without` and `test` test its fields; `label` names it, `adds_connection` says whether its layer tells apart connections and flows above it, `end` lets a packet end there. |
| `NodeId` | A node to come back to later, to branch or join there. |
| `Test` | What a field of a node's layer must hold: `Is`, `OneOf`, `Not`, `Within` a range, or `Any` of several tests. |
| `Node`, `Count` (internal) | One node: its protocol, its tests, its label, whether it is keyed and whether a packet may end there, and whether its layer is `One` or `Maybe`. |
| `Matching` (internal) | How far each filter graph got in the current packet: a bit per node. With labels or stream nodes, also which nodes took each layer and where each graph was after it. |
| `Marks` (internal) | What callbacks can ask about the layers that their graph's labels name: the labels, each layer, and its keys. |
| `FlowKey` | Whose traffic something is, up to a layer: the keys of the packet's layers up to it, the same both ways unless `one_way`; for a layer of a stream, then the protocols of streams up to it with their stream numbers. Of a stack layer (`PacketLayer::key`/`StreamLayer::key`) or of a filter label (`key_at`). `without_label`/`without_protocol` leave a layer out (of a stream: any protocol and stream there), `replace_at_label`/`replace_at_protocol` take a layer's keys from another key, `revert` turns it the other way, `any_stream` takes any stream number; protocol methods act on the innermost layer, `without_layer`/`replace_layer` on a layer of the stack (such as the outer IP of a tunnel). Built on demand; its values are decoded only when it is shown. |

### Running

| Structure | In a phrase |
|---|---|
| `Mola` | One engine on one thread: a `Setup` and a `Live`. `process(packet)` is the entry point; `finish()` ends what is open and gives the taps' states as a `Finished`. |
| `Setup<S>` (internal) | What does not change: the plan, the callbacks, the taps' filters and starting states. |
| `Live<S>` (internal) | What does: the states, the flow tables, fragment reassembly, statistics. |
| `Walk` (internal) | One packet's pass through its layers: which taps took it, and which are undecided. |
| `Reassembler` (internal) | Puts fragmented payloads back together, when the filter or an event needs them. |

### Running on several threads

| Structure | In a phrase |
|---|---|
| `Parallel` | Several engines, one per worker thread, sharing the `Setup`; each has its own `Live` and a state of each tap that the tap made for it. |
| `Distributor` (internal) | Reads only the layers that the key needs, and sends each packet to its worker. |
| `DistributionKey`, `KeyBuilder`, `StackKey` | The distribution keys, which keep both sides of a conversation on one worker; the application builds them, the first that fits a packet counts. A stack key is a chain of layers, some optional, each adding its dissector's keys unless `unkeyed()`; a walked key names fields; a custom one is a function. |
| `Program`, `Index` (internal) | One stack of a stack key compiled to masks over the packet's first bytes: protocol bits (no match: next stack), shape bits and fragment numbers (no match: walk the packet), whichever fails first deciding; the programs by link type and first next-protocol number, so that a packet tries only those that can fit it, in order. |
| `Capture`, `CaptureRun` | Where packets come from (a file, live), and each worker's result of a run over it. |

### Dissectors

| Structure | In a phrase |
|---|---|
| `PacketDissector` + `LayerContext` | Parses one layer of a packet: its fields, its events, and what comes next (`Next`). |
| `StreamProtocol`, `StreamDissector` + `StreamContext` | Parses the bytes of a reassembled stream (TLS, HTTP); can open inner streams (HTTP/2, QUIC). |
| `Probe` + `ProbeContext` | Guesses a protocol from its first bytes, when ports do not tell. |
| `Selector` | What leads to the next protocol, such as Ethernet type 0x0800 or TCP port 443. Each carrier names the protocols of its numbers (`next_protocols()`; for a port, a strong hint that probing can overrule) and each link-layer protocol its link types (`link_types()`); the registry looks them up, and `Registry::bind` overrides one. |

### Connections and streams

| Structure | In a phrase |
|---|---|
| `Flows`, `FlowTable` (internal) | The flow tables of a worker, private to the nodes that carry connections: one for each node of a stateful protocol, such as TCP, in a tap's graph, which holds the connections of the layers that node took; one for a graph without such nodes whose nodes say otherwise than their protocols what adds to connections; and one for the other taps. Two TCP nodes of one graph, and equal nodes of two taps, each keep their own, for now. A table maps a key to a `Flow`: timeouts, eviction. Each has room for as many connections as the limit says; they share connection numbers and the memory budget, and their statistics are summed. At most 64 (`BuildError::TooManyTables`). A callback's connection is that of its tap's innermost table that has one for the packet. |
| Connection identity | Each protocol says whether its layer adds to the connections and flows above it (`adds_connection()`: yes for IP, VLAN and VXLAN, no for Ethernet), by its endpoints and its `identity()` keys (VLAN ID, VNI). A node overrides that with `.adds_connection(bool)`, as for the outer IP of a tunnel whose directions take different paths. A connection is told apart by its own endpoints (ports), those of the nearest adding layer below (addresses), and the other adding layers below (outer addresses in one order, VLAN IDs, VNIs), hashed into one word of the key. Each flow table keys connections its own way, so a tap that overrides has connections of its own. |
| Graph taps | `Tap::graph(|g| …)` builds a graph whose nodes carry callbacks: `start/then/maybe(P)` with `.label(..).with(..).on(event, cb)` on the node just added, or `then_with(P, |n| n.label(..)…)` to group them, alternatives with `node.branch()`, tried in order, and `g.join([..])`. A node callback gets the events of the layers that node took, even when the packet goes no further up; `g.on` takes only events of the engine (`EngineEvent`, a compile error otherwise): whole-packet ones always, connection ones where a node of the graph took the connection's layer. The engine advances these graphs at every layer, as zones; connection events use the node of the connection's layer, remembered in the connection for ends and expiry, and stream events walk the graph from there over the stream's protocols (a numbered stream, `http2[1]`, is its protocol's layer, once with `http2 > http2[1]`). Subgraphs are functions taking `impl Into<Ends>` (a node, a branch, joined ends or the start), used with `sub(f)`. A node of a protocol type is typed by the protocol's `Kind` (`Node<C, Tls>`), and its `.on` compiles only for that kind's events (`EventOf<K>`), connection events only for `Stateful` kinds; `.untyped()` and nodes of a bare `ProtocolId` are checked when building instead (`BuildError::NotAtNode`). Building also checks, for every graph, that no alternative is hidden by an earlier one of the same protocol and fewer tests after which less can follow (`BuildError::Hidden`, e.g. `maybe(X)` then `X`; two `maybe(X)` in a row pass). |
| Tunnels | A stream protocol names its `opening_events` (HTTP: `TUNNEL`, `UPGRADE`; HTTP/2: `TUNNEL`, at a 2xx answer to a `CONNECT`, and `STREAM_START`; HTTP/3 and QUIC: `STREAM_START`; TLS and QUIC: `DECRYPTED`), those it `follows` as its node options say (`Http::new().follow_connect().follow_upgrade()`, `Http2::new().follow_connect().open_streams()`, `Http3::new().open_streams()`, `Quic::with_keys(..).open_streams()`; TLS and QUIC always follow what they decrypt), and its `raw_openings`, which open a byte stream of no known protocol (tunnels, streams of HTTP/2, HTTP/3 and QUIC). Each graph node keeps what its protocol object follows; a node by `ProtocolId` follows what the registered dissector does. Where a node that follows an event has nodes after it, the engine wants the event and reads what it opens as the nodes after: for a raw opening those after a `Raw` node (a graph-only node that takes no layer), for the others those right after. A protocol can also name what it hands over (`handed_over`, from the opening event's fields): HTTP/2 and HTTP/3 streams by `:protocol: websocket` or a gRPC `content-type`, HTTP upgrades by `Upgrade: websocket`, TLS and QUIC by a single ALPN (`h2`, `http/1.1`, `h3`); a named protocol goes to the node of that protocol right after, and nothing else, raw or not. One forces that protocol, several are a guess among them. What nothing follows is not read; there is no choosing in callbacks. `TCP → Http2::new().follow_connect() → Raw → TLS` reads TLS inside CONNECT streams, at `tcp > http2 > http2[1] > tls`; `TLS → HTTP2` reads what TLS decrypted. |
| `Flow` (internal) | One connection: its `Facts`, its two reassembled byte streams, and the `Follower` of what they carry. |
| `Facts` (internal) | What is known of a connection: number, endpoints, counts, times, and which taps saw it or are done with it or with streams in it. |
| `Follower`, `Conversation` (internal) | For a connection, and for each inner stream (`Inner`) its protocols open: chooses the protocol of its bytes once they come, then runs that protocol's stream dissector on them, until nothing more is wanted. |
| `Connection<'a>` | What callbacks see of a connection: endpoints and counts. |
| `Stream<'a>` | What callbacks see of a stream in a connection, such as an HTTP/2 stream: its number. |
| `Asks` (internal) | Which tap's callback runs now, for what it asks about its own graph and connections. |
| `ConnectionId` | A connection's number, unique in a run, also across workers. |

### Events and callbacks

| Structure | In a phrase |
|---|---|
| `EventId`, `EventType`, `Event<K>` | Names an event, global (`PACKET`, `CONNECTION_START`) or a protocol's, and what its callbacks get. A protocol's constants are typed by its kind (`tls::CLIENT_HELLO: Event<Tls>`, `tcp::STREAM_DATA: OnStreamData<Tcp>`); `.id()` and `events![..]` give the untyped ids dissectors use. |
| Own events | Every event is of the protocol that reports it, and sits on its layer. HTTP/2 and HTTP/3 have their own `REQUEST`, `RESPONSE`, `BODY` and `END`, with fields of their own (`http2 > http2[1]`, no `http` layer); QUIC has its own TLS-like handshake events (`quic::CLIENT_HELLO`, `quic::DECRYPTED`, …) and fields. The parsers are shared: `FieldList::renaming` lists one protocol's fields as another's. For code that does not care which, `http::every_version`, `http::value`, `http::header`, `tls::everywhere` and `tls::value`. |
| `Callbacks<S>`, `Callback` (internal) | Every registered callback, by event, each marked with its tap's bit. |
| `States<S>` (internal) | A slot for each tap's state, and the bits of the taps that the current event is for; `S` is a leftover main state, now `()`. |
| `Notice<'a, T>` | What a callback gets: the event, with its packet, stack, connection, stream, fields and values. |
| `PacketEvent` | What `PACKET` callbacks get: the packet, whose layers are found as they are asked for. |
| `Layer`, `Field`, `Value` | A layer found in a packet, one of its fields, and that field's value. |
| `Stack` | The protocols an event sits on, outermost first, in two parts: the packet's layers up to the event's own or its connection's, then the layers of streams on that connection, such as `ethernet > ipv4 > tcp > tls > http2 > http2[5]`; and the connection between them. |
| `PacketLayer` | A layer of the packet in a stack: the `Layer` with its fields, whether it carries the connection, and the calling tap's label for it, with the `FlowKey` up to it. |
| `StackLayer` | A layer of either kind, as `Stack::find_protocol` (innermost) and `Stack::find_label` (packet layers and stream nodes) find it, with `label` and `key` for both. |
| `StreamLayer` | A layer of a stream in a stack: a protocol, or a stream that it numbers. `id` names it within the run; `key` gives its `FlowKey`. |
| `LayerId`, `StackEntry` | Names a layer of a stream within a run: the connection's id and the layers of streams up to it. For keeping more about it aside. |
| `StreamStack` (internal) | The stream part of a stack, each entry knowing what it is in, so nothing is copied. |

## How they relate

### Building

```mermaid
graph LR
    Registry --> Builder
    Graph -->|"include"| GraphBuilder
    GraphBuilder -->|"graph()"| Tap
    Tap -->|"tap()"| Builder
    Builder -->|"build()"| Mola
    subgraph Mola
        Setup
        Live
    end
    subgraph Setup
        Plan
        Callbacks
        filters[tap filters]
        starts[tap starting states]
    end
    subgraph Live
        States
        Flows[Flows: a FlowTable per way of telling connections apart]
        Reassembler
        stats[statistics]
    end
```

The `Plan` is where laziness comes from: from the taps' graphs and the events their nodes
wait for, it works out which protocols and fields anybody needs, so that the engine never parses more.

### One packet

```
Packet
  │
  ▼
Walk ── for each layer ──────────────────────────────────────────────┐
  │   Registry: Selector → next dissector (or a Probe)               │
  │   PacketDissector.parse_frame(LayerContext) → fields, events     │
  │   Matching.advance: which taps' filters still match              │
  │   FlowTable.track: the connection this layer carries, in the     │
  │       table of each node that took it, for taps the packet is for│
  │       └─ Flow: reassemble the stream → Follower                  │
  │              └─ StreamDissector(StreamContext) → events,         │
  │                 inner streams → Inner → Follower → ...           │
  ◄──────────────────────────────────────────────────────────────────┘
  │
  ▼
dispatch: each event goes to the callbacks of the taps that took the packet,
          minus those whose graph's stream nodes its path cannot match
          Callback.call(States, Notice) → callback(&mut tap_state, notice)
```

### Taps

Each tap has its own state, graph and callbacks, while packets are read and dissected
once for all of them. Each tap has a bit; the first bit is left from the builder's own
callbacks, which are gone, so there are at most `MAX_TAPS` (63) taps.

```mermaid
graph TD
    P[packet] --> W[Walk: one dissection]
    W -->|"graph of tap A matches"| A[callbacks of tap A<br/>state A]
    W -->|"graph of tap B matches"| B[callbacks of tap B<br/>state B]
    A --> TA["FlowTable of tap A: its TCP node's flows"]
    B --> TB["FlowTable of tap B: its TCP node's flows"]
```

In a parallel run the distributor uses the union of the taps' graphs, or one of its own
given with `Parallel::distribute_only`, and each worker
has the state that each tap made for it; `Parallel::take` gives them all back.

### Labels and stream nodes

A node of a graph can have a label, such as `outer4` and `inner4` for the two IPv4
layers of a tunnel; a label is of one node of its graph. Once the graph matched, `Matching` goes back from the node where the
packet's way through the graph ended, keeping only nodes on that way, and notes which
layer each label names. Each layer is taken by one node for good: of those that could take it, the one added first,
so alternatives are tried in the order they were added, with no going back. Callbacks of that tap ask with `labels()`, `layer_at` and
`value_at`; nothing is noted when no graph has labels.

```mermaid
graph LR
    E[ethernet] --> O4["ipv4: outer4"]
    E --> O6["ipv6: outer6"]
    O4 --> U["udp 4789"]
    O6 --> U
    U --> V[vxlan] --> E2[ethernet]
    E2 --> I4["ipv4: inner4"]
    E2 --> I6["ipv6: inner6"]
```

Nodes after that of a connection can be stream protocols, by protocol alone: TCP, then
TLS, then HTTP/2. For the packet, reaching one is a match. Where each graph was at the
connection's layer goes with the events of its streams, and an event is for the tap
only while the protocols on its path, such as `tcp > tls > http2[3]`, can still go
through the graph.

### Flow keys

A callback can ask for the key of a flow at a label of its tap's graph: `notice.key_at("inner4")`.
The flow's key is that of the layers on the packet's way through the graph, from the
first one to the labelled one: the key fields of each layer's dissector, such as MACs,
VLAN ids, IP addresses, the VNI and ports, of the labelled layer and of those below
that add to connections; the others count by being there. Pairs
that swap places in replies are kept in one order, so that both directions are one
flow; a bit per layer says which way the packet went. A key can leave out whole labelled
layers: `notice.key_at("inner4")?.without_label("outer4").without_label("outer6")` is the
inner flow through any tunnel, over IPv4 or IPv6, and `one_way()` makes it of the packet's
direction alone.

### Connections and inner streams

```mermaid
graph TD
    FlowTable -->|key| Flow
    Flow --> Facts
    Flow --> S1[stream, initiator's side]
    Flow --> S2[stream, responder's side]
    Flow --> F[Follower]
    F --> C[Conversation: TLS]
    C -->|inner stream| I1[Inner]
    I1 --> F2[Follower]
    F2 --> C2[Conversation: HTTP/2]
    C2 -->|"inner stream #1"| I2[Inner]
    C2 -->|"inner stream #3"| I3[Inner]
    I2 --> F3[Follower: HTTP]
    I3 --> F4[Follower: gRPC]
```

A stream is named by its path within the connection, such as `tls > http2[3]`.

## Principles

- **Lazy and zero-copy.** Layers and fields are found when somebody needs them; events
  point into the packet or the reassembled stream instead of copying.
- **Protocol-agnostic core.** mola-core has no protocol names; connections, streams and
  inner streams are generic, and dissectors only report what they find.
- **Explicit graphs.** A tap's graph (with any graphs it includes) is the traffic it wants: layers from the first one on,
  and on into the protocols of streams; no matching of a protocol anywhere in the packet.
- **Callbacks run in the processing thread**, with the state of their tap. No async; the
  application chooses the threads with `Parallel` and its distribution keys.
- **Bounded memory.** Connections, buffers and fragments have limits; what goes over them
  is counted in the statistics.
