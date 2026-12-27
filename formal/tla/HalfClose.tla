---- MODULE HalfClose ----
(* The end of one stream of an AnyTLS client session: modules/protocols/anytls/src/session.rs.
   The stream's user (poll_shutdown, drop), the session's read loop (FIN, SERVER_SETTINGS) and
   the timer for settings that never come run on different shards and share `shut`, `released`,
   `peer_halves` and what was received: each load, store and critical section is a step.
   The server is of one of three kinds: "ours" keeps halves and says so, "reference" says it keeps
   none, "v1" says nothing; the last two drop a stream at a FIN from either side. *)
EXTENDS Naturals, Sequences

CONSTANTS \* FALSE brings back a bug the code had:
          TimerCompares,   \* settings_overdue stores its verdict over settings that came meanwhile
          TimerRuns,       \* nothing ends the wait for settings that never come
          SettingsEndShut, \* settings that say "no halves" do not end the streams already shut
          FinFirst         \* poll_shutdown sends the FIN last, and only if nobody released

VARIABLES kind, up, down,          \* the server, and the frames on their way each way
          theirs,                  \* the server's stream: "open", "sent FIN", "got FIN", "gone"
          shut, released, end, halves, \* the client's shared state
          user, sawReleased, sawEnd,   \* the user's task and what it loaded
          reader, timer,           \* the step of the read loop and of the timer
          told                     \* history: the settings were stored

vars == <<kind, up, down, theirs, shut, released, end, halves, user, sawReleased, sawEnd,
          reader, timer, told>>
server == <<kind, theirs>>
seen == <<sawReleased, sawEnd>>

Init ==
    /\ kind \in {"ours", "reference", "v1"}
    /\ up = <<>>
    /\ down = IF kind = "v1" THEN <<>> ELSE <<"settings">>
    /\ theirs = "open"
    /\ shut = FALSE /\ released = FALSE /\ end = FALSE
    /\ halves = "untold"
    /\ user = "using" /\ sawReleased = FALSE /\ sawEnd = FALSE
    /\ reader = "read"
    /\ timer = "set"
    /\ told = FALSE

\* The server: a FIN once it is done, and what it does at ours.
ServerEnds ==
    /\ theirs \in {"open", "got FIN"}
    /\ down' = Append(down, "FIN")
    /\ theirs' = IF kind = "ours" /\ theirs = "open" THEN "sent FIN" ELSE "gone"
    /\ UNCHANGED <<kind, up, shut, released, end, halves, user, seen, reader, timer, told>>
ServerTakesFin ==
    /\ up # <<>> /\ up' = Tail(up)
    /\ theirs' = IF kind = "ours" /\ theirs = "open" THEN "got FIN" ELSE "gone"
    /\ UNCHANGED <<kind, down, shut, released, end, halves, user, seen, reader, timer, told>>

\* Shared::release.
Release(tell) ==
    /\ released' = TRUE
    /\ up' = IF tell /\ ~released THEN Append(up, "FIN") ELSE up

\* Stream::poll_shutdown.
User(from, to) == user = from /\ user' = to
LookReleased ==
    /\ User("using", "swap") /\ sawReleased' = released
    /\ UNCHANGED <<server, up, down, shut, released, end, halves, sawEnd, reader, timer, told>>
Swap ==
    /\ User("swap", IF FinFirst THEN "say" ELSE "look at end") /\ shut' = TRUE
    /\ UNCHANGED <<server, up, down, released, end, halves, seen, reader, timer, told>>
Say ==
    /\ User("say", "look at end")
    /\ up' = IF sawReleased THEN up ELSE Append(up, "FIN")
    /\ UNCHANGED <<server, down, shut, released, end, halves, seen, reader, timer, told>>
LookEnd ==
    /\ User("look at end", "look at halves") /\ sawEnd' = end
    /\ UNCHANGED <<server, up, down, shut, released, end, halves, sawReleased, reader, timer, told>>
LookHalves ==
    /\ user = "look at halves"
    /\ user' = CASE halves = "not kept" -> "finish"
                 [] halves # "not kept" /\ sawEnd -> "release"
                 [] OTHER -> IF FinFirst THEN "reading" ELSE "say late"
    /\ UNCHANGED <<server, up, down, shut, released, end, halves, seen, reader, timer, told>>
Finish ==
    /\ User("finish", "release") /\ end' = TRUE
    /\ UNCHANGED <<server, up, down, shut, released, halves, seen, reader, timer, told>>
UserReleases ==
    /\ User("release", "reading") /\ Release(~FinFirst)
    /\ UNCHANGED <<server, down, shut, end, halves, seen, reader, timer, told>>
SayLate ==
    /\ User("say late", "reading")
    /\ up' = IF released THEN up ELSE Append(up, "FIN")
    /\ UNCHANGED <<server, down, shut, released, end, halves, seen, reader, timer, told>>
Shutdown == Swap \/ Say \/ LookEnd \/ LookHalves \/ Finish \/ UserReleases \/ SayLate
\* Drop for Stream, with or without a shutdown before it.
Drop ==
    /\ user \in {"using", "reading"} /\ user' = "dropped"
    /\ Release(~shut)
    /\ UNCHANGED <<server, down, shut, end, halves, seen, reader, timer, told>>

\* read_frames. A stream released is out of the session's map, now or a little later.
Reader(from, to) == reader = from /\ reader' = to
Frame(frame) == down # <<>> /\ Head(down) = frame /\ down' = Tail(down)
ReadFin ==
    /\ reader = "read" /\ Frame("FIN")
    /\ \/ reader' = IF shut THEN "release" ELSE "halves?"
       \/ released /\ reader' = "read"
    /\ UNCHANGED <<server, up, shut, released, end, halves, user, seen, timer, told>>
FinHalves ==
    /\ Reader("halves?", IF halves = "kept" THEN "end" ELSE "release")
    /\ UNCHANGED <<server, up, down, shut, released, end, halves, user, seen, timer, told>>
FinReleases ==
    /\ Reader("release", "end") /\ released' = TRUE
    /\ UNCHANGED <<server, up, down, shut, end, halves, user, seen, timer, told>>
FinEnds ==
    /\ Reader("end", "read") /\ end' = TRUE
    /\ UNCHANGED <<server, up, down, shut, released, halves, user, seen, timer, told>>
ReadSettings ==
    /\ Reader("read", IF kind = "ours" \/ ~SettingsEndShut THEN "read" ELSE "shut?")
    /\ Frame("settings")
    /\ halves' = IF kind = "ours" THEN "kept" ELSE "not kept"
    /\ told' = TRUE
    /\ UNCHANGED <<server, up, shut, released, end, user, seen, timer>>
\* Shared::end_shut_streams: the streams shut, then the end and the release of each.
SettingsLook ==
    /\ reader = "shut?"
    /\ \/ shut /\ reader' = "end shut"
       \/ (~shut \/ released) /\ reader' = "read"
    /\ UNCHANGED <<server, up, down, shut, released, end, halves, user, seen, timer, told>>
SettingsEnd ==
    /\ Reader("end shut", "release shut") /\ end' = TRUE
    /\ UNCHANGED <<server, up, down, shut, released, halves, user, seen, timer, told>>
SettingsRelease ==
    /\ Reader("release shut", "read") /\ released' = TRUE
    /\ UNCHANGED <<server, up, down, shut, end, halves, user, seen, timer, told>>
Read == \/ ReadFin \/ FinHalves \/ FinReleases \/ FinEnds
        \/ ReadSettings \/ SettingsLook \/ SettingsEnd \/ SettingsRelease

\* Shared::settings_overdue, with end_shut_streams.
Timer(from, to) == timer = from /\ timer' = to
Overdue ==
    /\ TimerRuns
    /\ Timer("set", IF halves # "untold" THEN "over" ELSE IF TimerCompares THEN "shut?" ELSE "store")
    /\ halves' = IF halves = "untold" /\ TimerCompares THEN "not kept" ELSE halves
    /\ UNCHANGED <<server, up, down, shut, released, end, user, seen, reader, told>>
OverdueStore ==
    /\ Timer("store", "shut?") /\ halves' = "not kept"
    /\ UNCHANGED <<server, up, down, shut, released, end, user, seen, reader, told>>
OverdueLook ==
    /\ timer = "shut?"
    /\ \/ shut /\ timer' = "end shut"
       \/ (~shut \/ released) /\ timer' = "over"
    /\ UNCHANGED <<server, up, down, shut, released, end, halves, user, seen, reader, told>>
OverdueEnd ==
    /\ Timer("end shut", "release shut") /\ end' = TRUE
    /\ UNCHANGED <<server, up, down, shut, released, halves, user, seen, reader, told>>
OverdueRelease ==
    /\ Timer("release shut", "over") /\ released' = TRUE
    /\ UNCHANGED <<server, up, down, shut, end, halves, user, seen, reader, told>>
Late == Overdue \/ OverdueStore \/ OverdueLook \/ OverdueEnd \/ OverdueRelease

Next == ServerEnds \/ ServerTakesFin \/ LookReleased \/ Shutdown \/ Drop \/ Read \/ Late
\* A user who shut the stream drops it at its end. Everything else he and the server's side of the
\* stream choose may take for ever; what this side has begun goes on.
Spec == /\ Init /\ [][Next]_vars
        /\ WF_vars(ServerTakesFin) /\ WF_vars(Shutdown) /\ WF_vars(Read) /\ WF_vars(Late)
        /\ WF_vars(user = "reading" /\ end /\ Drop)

\* What the server's settings said stands.
InvSettingsStand == (told /\ kind = "ours") => halves = "kept"
\* A stream the user shut ends for him, once a server that keeps halves is done with it too.
Ends == (user = "reading")
        ~> (end \/ user = "dropped" \/ (kind = "ours" /\ theirs \in {"open", "got FIN"}))
\* The server does not keep a stream the client is done with.
ServerHears == (user = "dropped") ~> (theirs \in {"gone", "got FIN"})
====
