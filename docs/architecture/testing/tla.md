English | [Русский](../../ru/architecture/testing/tla.md)

# TLA+ models

`formal/tla/` holds three [TLA+](https://lamport.azurewebsites.net/tla/tla.html) models of places where tasks on
different shards, or two peers, meet in an order no test chooses.
[tla-checker](https://github.com/fabracht/tla-rs) goes through every order there is within small bounds.

A model is written by hand and is not the code: nothing compares the two. It shows that a design holds, or an
order of steps in which it breaks. Whether the Rust does what the model says is for the reader of both, and a bug a
model shows counts once a Rust test shows it too.

| Model | Rust | What it is about |
|---|---|---|
| `H2Windows` | `State` and `Driver` in `libs/h2/src/conn.rs` | how the streams of an HTTP/2 connection share its flow-control window |
| `Reload` | `Instance::reload` in `crates/kernel/src/instance.rs`, `Dispatcher` in `modules/system/dispatch/src/lib.rs`, `Tracker` in `crates/tracker/src/lib.rs` | a reload that removes a user and changes the routes, while connections are routed and a rule-set is updated |
| `HalfClose` | `modules/protocols/anytls/src/session.rs` | the end of an AnyTLS stream: its user, the read loop and the timer of the settings |

The comment above each action of a model names the function it stands for.

## What is checked

| Property | Says |
|---|---|
| `H2Windows`: `InvNoStarvation` | when nothing is left to happen, every stream somebody reads has sent all it had, unless unread data holds the whole window of the connection |
| `H2Windows`: `InvConserved`, `InvWithin` | no window is lost or made, and no stream sends more than its peer allowed |
| `Reload`: `InvRevoked` | after a reload no connection of a removed user is open, nor opens later |
| `Reload`: `InvJudged` | after a reload and an update of a rule-set every open connection goes where the new routing and rules send it |
| `Reload`: `Decided` | a connection is not routed again and again for ever |
| `HalfClose`: `InvSettingsStand` | the timer does not overrule settings that came |
| `HalfClose`: `Ends` | a stream its user shut ends for him with every kind of server |
| `HalfClose`: `ServerHears` | the server does not keep a stream the client is done with |

`Decided`, `Ends` and `ServerHears` are liveness properties: they hold because what has begun goes on (`WF_vars` in
`Spec`), while a server may never end a stream and a user may never shut it.

The models are checked for blindness as well. Each has constants that put a fault in: a check left out, two steps
swapped, a bug the code had. The table in `run.py` says which property each fault breaks, and the run fails when
the checker does not report that one, or when no run reaches some action. `InvConserved` and `InvWithin` have no
such fault.

The models found three bugs, each held by a test since:

| Bug | Fault | Test |
|---|---|---|
| a stalled HTTP/2 stream kept window of the connection that its own window did not let it use, and the others hung | `GrantWithinWindow` | `a_stalled_stream_keeps_no_window_the_others_wait_for` |
| a rule-set update that began before a reload sent packet flows back to the replaced outbound | `UpdateChecksRouting` | `a_sweep_by_a_replaced_routing_leaves_the_connections_alone` |
| an AnyTLS stream released while its user shut it never sent its FIN, and the server kept it | `FinFirst` | `a_stream_released_as_it_is_shut_still_sends_its_fin` |

## What is assumed

- The steps are as fine as the code's. In `H2Windows` a step is a method of `State`, which runs under its lock; in
  the other two it is a load, a store or a critical section.
- Steps have one order that all shards see. Neither the model nor the checker knows weaker memory orderings.
- Small bounds stand for all: two HTTP/2 streams of which one is not read, windows of 4 and 6 frames of 16 KiB,
  8 frames a stream; one connection, one reload and one update; one AnyTLS stream.

## What is not covered

- `H2Windows`: window estimation, windows narrowed or changed by SETTINGS, `SEND_BUFFER`, resets, and frames shorter
  than 16 KiB.
- `Reload`: building the new instance, handing the listeners over, a reload that fails, the reload policies, dialing,
  and rule-sets the reload itself replaces.
- `HalfClose`: data and back pressure, the SYNACK timer, closing and reusing sessions. The server is reduced to when
  it sends a FIN and what it does at ours.

## Running

It needs `tla` 0.24.12, a binary of its
[releases](https://github.com/fabracht/tla-rs/releases/tag/v0.24.12) or
`cargo install tla-checker --version 0.24.12 --locked`:

```sh
formal/tla/run.py                                           # all models, under a minute
formal/tla/run.py Reload                                    # one
cd formal/tla && tla Reload.tla -c UpdateChecksRouting=FALSE  # one fault, with the steps that lead to it
```

`.github/workflows/tla.yml` runs it for a change to `formal/tla/` and by hand; no other workflow depends on it. A
change of the Rust does not start it, as the models do not read the Rust: whoever changes a modelled function
changes its model too.

The specs also run in [TLC](https://github.com/tlaplus/tlaplus), which is much faster on larger bounds: put the
constants into a copy of the `.cfg`.
