---- MODULE Reload ----
(* A reload that removes a user and changes the routes, against connections being routed and a
   rule-set updated at the same time: Instance::reload from the switch on
   (crates/kernel/src/instance.rs), Dispatcher::{route, settle, rule_set_updated, close_revoked}
   (modules/system/dispatch/src/lib.rs), Tracker::{routed, for_each} (crates/tracker/src/lib.rs).
   Shards are threads, so every shared read and write is a step of its own; the lock of a
   connection's stripe of the tracker keeps out only what takes the same stripe. Connections meet
   only in the order of the sweeps, so one stands for all: the others are the delay before and
   after its turn. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Conns,
          \* FALSE takes out what the code does:
          LoopChecksAccess,      \* route: revoked() at the top of its loop
          CommitChecksAccess,    \* route: revoked() under the stripe
          CommitChecksRouting,   \* route: the routing is still the one it walked
          CommitChecksRules,     \* route: no rule-set was updated since it looked
          RevokeBeforeSweep,     \* reload: accesses are revoked before close_revoked
          UpdateChecksRouting    \* reconsider: the routing it sweeps by is not replaced

VARIABLES gone,             \* the connections of the user the reload removes
          pc,               \* where a connection's task is
          seenRules, seenRouting, \* what it loaded for this walk
          by,               \* what the entry says routed it: <<routing, rules>>
          closed, stripe,   \* the entry's `closing`, and whether its stripe is held
          routing, rules, generation, revoked, users,
          reload, settled,  \* the reload's step, and the entries its sweep has passed
          update, updateRouting, swept, \* the same of the rule-set's update
          judging           \* the entry the update holds, past its look at the routing

vars == <<gone, pc, seenRules, seenRouting, by, closed, stripe, routing, rules, generation, revoked,
          users, reload, settled, update, updateRouting, swept, judging>>
conn == <<gone, pc, seenRules, seenRouting, by, closed, stripe>>
reloading == <<routing, revoked, users, reload, settled>>
updating == <<rules, generation, update, updateRouting, swept, judging>>

Init ==
    /\ gone \in SUBSET Conns
    /\ pc = [c \in Conns |-> "new"]
    /\ seenRules = [c \in Conns |-> <<0, 0>>]
    /\ seenRouting = [c \in Conns |-> 0]
    /\ by = [c \in Conns |-> <<0, 0>>]
    /\ closed = [c \in Conns |-> FALSE]
    /\ stripe = [c \in Conns |-> FALSE]
    /\ routing = 0 /\ rules = 0 /\ generation = 0
    /\ revoked = FALSE /\ users = 0
    /\ reload = "running" /\ settled = {}
    /\ update = "idle" /\ updateRouting = 0 /\ swept = {} /\ judging = {}

Refused(c) == c \in gone /\ revoked
Go(c, at) == pc' = [pc EXCEPT ![c] = at]

\* An inbound finds the user in its table and registers the connection.
Enter(c) ==
    /\ pc[c] = "new"
    /\ Go(c, IF c \in gone /\ users = 1 THEN "refused" ELSE "check")
    /\ UNCHANGED <<gone, seenRules, seenRouting, by, closed, stripe, reloading, updating>>

\* Dispatcher::route: the top of its loop, two loads, then the walk over the rules, which may await.
Check(c) ==
    /\ pc[c] = "check"
    /\ Go(c, IF LoopChecksAccess /\ Refused(c) THEN "refused" ELSE "generation")
    /\ UNCHANGED <<gone, seenRules, seenRouting, by, closed, stripe, reloading, updating>>
LoadGeneration(c) ==
    /\ pc[c] = "generation"
    /\ seenRules' = [seenRules EXCEPT ![c] = <<generation, 0>>]
    /\ Go(c, "routing")
    /\ UNCHANGED <<gone, seenRouting, by, closed, stripe, reloading, updating>>
LoadRouting(c) ==
    /\ pc[c] = "routing"
    /\ seenRouting' = [seenRouting EXCEPT ![c] = routing]
    /\ Go(c, "walk")
    /\ UNCHANGED <<gone, seenRules, by, closed, stripe, reloading, updating>>
Walk(c) ==
    /\ pc[c] = "walk"
    /\ seenRules' = [seenRules EXCEPT ![c] = <<@[1], rules>>]
    /\ Go(c, "lock")
    /\ UNCHANGED <<gone, seenRouting, by, closed, stripe, reloading, updating>>

\* Tracker::routed: under the stripe, `current` looks at the access, the routing and the
\* generation in turn; then the entry shows.
Lock(c) ==
    /\ pc[c] = "lock" /\ ~stripe[c]
    /\ stripe' = [stripe EXCEPT ![c] = TRUE]
    /\ Go(c, "same access")
    /\ UNCHANGED <<gone, seenRules, seenRouting, by, closed, reloading, updating>>
Look(c, at, stale, next) ==
    /\ pc[c] = at
    /\ Go(c, IF stale THEN "check" ELSE next)
    /\ stripe' = [stripe EXCEPT ![c] = ~stale]
SameAccess(c) ==
    /\ Look(c, "same access", CommitChecksAccess /\ Refused(c), "same routing")
    /\ UNCHANGED <<gone, seenRules, seenRouting, by, closed, reloading, updating>>
SameRouting(c) ==
    /\ Look(c, "same routing", CommitChecksRouting /\ seenRouting[c] # routing, "same rules")
    /\ UNCHANGED <<gone, seenRules, seenRouting, by, closed, reloading, updating>>
SameRules(c) ==
    /\ Look(c, "same rules", CommitChecksRules /\ seenRules[c][1] # generation, "show")
    /\ UNCHANGED <<gone, seenRules, seenRouting, by, closed, reloading, updating>>
Show(c) ==
    /\ pc[c] = "show"
    /\ by' = [by EXCEPT ![c] = <<seenRouting[c], seenRules[c][2]>>]
    /\ stripe' = [stripe EXCEPT ![c] = FALSE]
    /\ Go(c, "open")
    /\ UNCHANGED <<gone, seenRules, seenRouting, closed, reloading, updating>>

\* Instance::reload. Each sweep, a Tracker::for_each, takes the stripes one after another.
Step(from, to) == reload = from /\ reload' = to
Switch ==
    /\ Step("running", "users") /\ routing' = 1
    /\ UNCHANGED <<conn, updating, revoked, users, settled>>
HotChanged ==
    /\ Step("users", "settle") /\ users' = 1
    /\ UNCHANGED <<conn, updating, routing, revoked, settled>>
Settle(c) ==
    /\ reload = "settle" /\ c \notin settled /\ ~stripe[c]
    /\ settled' = settled \cup {c}
    /\ IF pc[c] = "open" /\ ~closed[c]
       THEN /\ by' = [by EXCEPT ![c] = <<1, rules>>]
            /\ closed' = [closed EXCEPT ![c] = c \in gone]
       ELSE UNCHANGED <<by, closed>>
    /\ UNCHANGED <<gone, pc, seenRules, seenRouting, stripe, updating, routing, revoked, users, reload>>
Settled ==
    /\ settled = Conns /\ settled' = {}
    /\ Step("settle", IF RevokeBeforeSweep THEN "retain" ELSE "close revoked")
    /\ UNCHANGED <<conn, updating, routing, revoked, users>>
Retain ==
    /\ Step("retain", IF RevokeBeforeSweep THEN "close revoked" ELSE "done")
    /\ revoked' = TRUE
    /\ UNCHANGED <<conn, updating, routing, users, settled>>
CloseRevoked(c) ==
    /\ reload = "close revoked" /\ c \notin settled /\ ~stripe[c]
    /\ settled' = settled \cup {c}
    /\ closed' = [closed EXCEPT ![c] = @ \/ (pc[c] = "open" /\ Refused(c))]
    /\ UNCHANGED <<gone, pc, seenRules, seenRouting, by, stripe, updating, routing, revoked, users,
                   reload>>
Swept ==
    /\ settled = Conns /\ settled' = {}
    /\ Step("close revoked", IF RevokeBeforeSweep THEN "done" ELSE "retain")
    /\ UNCHANGED <<conn, updating, routing, revoked, users>>
Reload == \/ Switch \/ HotChanged \/ Settled \/ Retain \/ Swept
          \/ \E c \in Conns : Settle(c) \/ CloseRevoked(c)

\* A rule-set's task puts the new rules in place and calls Dispatcher::rule_set_updated, which
\* counts the update, loads the routing and sweeps by it.
NewRules ==
    /\ update = "idle" /\ update' = "count" /\ rules' = 1
    /\ UNCHANGED <<conn, reloading, generation, updateRouting, swept, judging>>
Count ==
    /\ update = "count" /\ update' = "load" /\ generation' = 1
    /\ UNCHANGED <<conn, reloading, rules, updateRouting, swept, judging>>
Load ==
    /\ update = "load" /\ update' = "sweep" /\ updateRouting' = routing
    /\ UNCHANGED <<conn, reloading, rules, generation, swept, judging>>
Reach(c) ==
    /\ update = "sweep" /\ judging = {} /\ c \notin swept /\ ~stripe[c]
    /\ swept' = swept \cup {c}
    /\ LET judges == /\ pc[c] = "open" /\ ~closed[c]
                     /\ ~UpdateChecksRouting \/ updateRouting = routing
       IN /\ judging' = IF judges THEN {c} ELSE judging
          /\ stripe' = [stripe EXCEPT ![c] = judges]
    /\ UNCHANGED <<gone, pc, seenRules, seenRouting, by, closed, reloading, rules, generation,
                   update, updateRouting>>
Judge(c) ==
    /\ c \in judging /\ judging' = {}
    /\ stripe' = [stripe EXCEPT ![c] = FALSE]
    /\ by' = [by EXCEPT ![c] = <<updateRouting, rules>>]
    /\ UNCHANGED <<gone, pc, seenRules, seenRouting, closed, reloading, rules, generation,
                   update, updateRouting, swept>>
Update == NewRules \/ Count \/ Load \/ \E c \in Conns : Reach(c) \/ Judge(c)

Route(c) == \/ Check(c) \/ LoadGeneration(c) \/ LoadRouting(c) \/ Walk(c) \/ Lock(c)
            \/ SameAccess(c) \/ SameRouting(c) \/ SameRules(c) \/ Show(c)
Next == \/ Reload \/ Update
        \* Route(c), spelled out for the checker to name its actions.
        \/ \E c \in Conns :
              \/ Enter(c) \/ Check(c) \/ LoadGeneration(c) \/ LoadRouting(c) \/ Walk(c) \/ Lock(c)
              \/ SameAccess(c) \/ SameRouting(c) \/ SameRules(c) \/ Show(c)
\* What has begun goes on; a connection may never come.
Spec == /\ Init /\ [][Next]_vars /\ WF_vars(Reload) /\ WF_vars(Update)
        /\ \A c \in Conns : WF_vars(Route(c))

Live(c) == pc[c] = "open" /\ ~closed[c]
\* Once the reload is through, nothing of the removed user is open, nor opens later.
InvRevoked == reload = "done" => \A c \in gone : ~Live(c)
\* Once both are through, every connection goes where the new routing and rules send it.
InvJudged == (reload = "done" /\ swept = Conns /\ judging = {})
             => \A c \in Conns : Live(c) => by[c] = <<1, 1>>
\* A connection is not routed again and again for ever.
Decided == \A c \in Conns : (pc[c] = "check") ~> (pc[c] \in {"open", "refused"})
====
