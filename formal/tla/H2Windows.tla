---- MODULE H2Windows ----
(* How the streams of one HTTP/2 connection share its window, both ends ours:
   libs/h2/src/conn.rs.
   Every method of State runs under its lock and does not await, so it is one step; frames on
   their way and the choice of the task that is polled interleave between the steps. Windows
   count frames of 16 KiB, which is MIN_WINDOW. *)
EXTENDS Naturals, Sequences

CONSTANTS Streams,
          Stalled,          \* the streams nobody reads
          Direct,           \* the streams written through poll_reserve, the others through poll_send
          Conn, Win,        \* the windows of the connection and of a stream
          Chunk, Total,     \* what a stream writes at a time, and in all
          Alone,            \* what poll_reserve waits for while no other stream waits
          CreditOnReceipt,  \* FALSE: DATA received does not check what is due to be given back
          GrantWithinWindow \* FALSE: distribute gives a stream more than its own window takes

VARIABLES chunk, left, awake,              \* the writer of a stream and its data
          free, granted, sendWin, waiters, wanted, \* the sender's State
          data, credit,                    \* frames on their way: DATA, WINDOW_UPDATE
          recvWin, unacked, buf, unackedOf \* the receiver's State

vars == <<chunk, left, awake, free, granted, sendWin, waiters, wanted,
          data, credit, recvWin, unacked, buf, unackedOf>>

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
RECURSIVE SumOver(_, _)
SumOver(f, S) == IF S = {} THEN 0
                 ELSE LET s == CHOOSE s \in S : TRUE IN f[s] + SumOver(f, S \ {s})
Sum(f) == SumOver(f, Streams)
Waiting(s) == \E i \in 1..Len(waiters) : waiters[i] = s

Init ==
    /\ chunk = [s \in Streams |-> Min(Chunk, Total)]
    /\ left = [s \in Streams |-> Total - Min(Chunk, Total)]
    /\ awake = [s \in Streams |-> TRUE]
    /\ free = Conn
    /\ granted = [s \in Streams |-> 0]
    /\ sendWin = [s \in Streams |-> Win]
    /\ waiters = <<>>
    /\ wanted = [s \in Streams |-> 0]
    /\ data = <<>>
    /\ credit = <<>>
    /\ recvWin = Conn
    /\ unacked = 0
    /\ buf = [s \in Streams |-> 0]
    /\ unackedOf = [s \in Streams |-> 0]

Send == [free |-> free, waiters |-> waiters, wanted |-> wanted, sendWin |-> sendWin,
         granted |-> granted, awake |-> awake]
Take(q) == /\ free' = q.free
           /\ waiters' = q.waiters
           /\ wanted' = q.wanted
           /\ sendWin' = q.sendWin
           /\ granted' = q.granted
           /\ awake' = q.awake

\* State::distribute. `free` is send_window - assigned.
RECURSIVE Distribute(_)
Distribute(q) ==
    IF q.free = 0 \/ q.waiters = <<>> THEN q
    ELSE LET s == Head(q.waiters)
             fair == Min(Max(q.free \div Len(q.waiters), 1), q.free)
             asked == Min(fair, Max(q.wanted[s], 1))
             takes == Max(q.sendWin[s], q.granted[s]) - q.granted[s]
             share == IF GrantWithinWindow THEN Min(asked, takes) ELSE asked
         IN Distribute([q EXCEPT !.free = @ - share, !.waiters = Tail(@),
                                 !.granted[s] = @ + share, !.awake[s] = TRUE])
\* State::reclaim.
Reclaim(q, s) == IF q.granted[s] = 0 THEN q
                 ELSE Distribute([q EXCEPT !.free = @ + q.granted[s], !.granted[s] = 0])

\* `n` frames of the stream leave, out of its grant first.
Sent(s, n) == LET granting == Min(n, granted[s])
              IN [Send EXCEPT !.free = @ - (n - granting), !.granted[s] = @ - granting,
                              !.sendWin[s] = @ - n]
Queue(s, n) ==
    /\ data' = data \o [i \in 1..n |-> s]
    /\ IF n = chunk[s]
       THEN /\ chunk' = [chunk EXCEPT ![s] = Min(Chunk, left[s])]
            /\ left' = [left EXCEPT ![s] = @ - Min(Chunk, @)]
       ELSE /\ chunk' = [chunk EXCEPT ![s] = @ - n]
            /\ left' = left
Park(q, s) == [q EXCEPT !.awake[s] = FALSE]
ParkWaiting(q, s, more) ==
    [Park(q, s) EXCEPT !.wanted[s] = more,
                       !.waiters = IF Waiting(s) THEN @ ELSE Append(@, s)]
\* A writer takes free window only while no stream waits for its turn.
Open(s) == granted[s] + (IF waiters = <<>> THEN free ELSE 0)

\* State::poll_send, its whole loop, and reclaim once the write is queued whole.
Write(s) ==
    /\ s \notin Direct /\ awake[s] /\ chunk[s] > 0
    /\ LET n == Min(chunk[s], Min(sendWin[s], Open(s)))
           q == Sent(s, n)
       IN /\ Queue(s, n)
          /\ Take(IF n = chunk[s] THEN Reclaim(q, s)
                  ELSE IF q.sendWin[s] = 0 THEN Park(q, s)
                  ELSE ParkWaiting(q, s, chunk[s] - n))
    /\ UNCHANGED <<credit, recvWin, unacked, buf, unackedOf>>

\* State::poll_reserve and push_records, which a relay runs in one poll.
WriteDirect(s) ==
    /\ s \in Direct /\ awake[s] /\ chunk[s] > 0
    /\ LET others == \E i \in 1..Len(waiters) : waiters[i] # s
           n == Min(chunk[s], Min(sendWin[s], Open(s)))
       IN IF sendWin[s] = 0
          THEN Take(Park(Send, s)) /\ UNCHANGED <<chunk, left, data>>
          ELSE IF Open(s) < (IF others THEN 1 ELSE Alone)
          THEN Take(ParkWaiting(Send, s, chunk[s])) /\ UNCHANGED <<chunk, left, data>>
          ELSE Queue(s, n) /\ Take(Reclaim(Sent(s, n), s))
    /\ UNCHANGED <<credit, recvWin, unacked, buf, unackedOf>>

\* State::on_window_update; stream 0 is the connection.
TakeCredit ==
    /\ credit # <<>>
    /\ credit' = Tail(credit)
    /\ LET s == Head(credit)[1]
           n == Head(credit)[2]
       IN IF s = 0
          THEN Take(Distribute([Send EXCEPT !.free = @ + n]))
          ELSE Take([Send EXCEPT !.sendWin[s] = @ + n, !.awake[s] = TRUE])
    /\ UNCHANGED <<chunk, left, data, recvWin, unacked, buf, unackedOf>>

\* State::credit_connection: what is due to be given back, `u` of it waiting and `w` left.
Due(u, w) == IF u > 0 /\ (u >= Conn \div 2 \/ u >= Max(w, 1)) THEN u ELSE 0
Update(id, n) == IF n > 0 THEN <<<<id, n>>>> ELSE <<>>

\* Driver::data with State::on_data_received.
Receive ==
    /\ data # <<>>
    /\ data' = Tail(data)
    /\ buf' = [buf EXCEPT ![Head(data)] = @ + 1]
    /\ LET due == IF CreditOnReceipt THEN Due(unacked, recvWin - 1) ELSE 0
       IN /\ recvWin' = recvWin - 1 + due
          /\ unacked' = unacked - due
          /\ credit' = credit \o Update(0, due)
    /\ UNCHANGED <<chunk, left, awake, free, granted, sendWin, waiters, wanted, unackedOf>>

\* State::poll_read with State::release: a stream's window comes back by halves.
Read(s) ==
    /\ s \notin Stalled /\ buf[s] > 0
    /\ buf' = [buf EXCEPT ![s] = @ - 1]
    /\ LET due == Due(unacked + 1, recvWin)
           mine == unackedOf[s] + 1
           back == IF mine >= Win \div 2 THEN mine ELSE 0
       IN /\ recvWin' = recvWin + due
          /\ unacked' = unacked + 1 - due
          /\ unackedOf' = [unackedOf EXCEPT ![s] = mine - back]
          /\ credit' = credit \o Update(0, due) \o Update(s, back)
    /\ UNCHANGED <<chunk, left, awake, free, granted, sendWin, waiters, wanted, data>>

Next == TakeCredit \/ Receive \/ \E s \in Streams : Write(s) \/ WriteDirect(s) \/ Read(s)
Spec == Init /\ [][Next]_vars

RECURSIVE Frames(_, _)
Frames(q, s) == IF q = <<>> THEN 0 ELSE (IF Head(q) = s THEN 1 ELSE 0) + Frames(Tail(q), s)
RECURSIVE Credits(_, _)
Credits(q, id) == IF q = <<>> THEN 0
                  ELSE (IF Head(q)[1] = id THEN Head(q)[2] ELSE 0) + Credits(Tail(q), id)

\* No window is lost or made: what is free, granted, on its way or held adds up.
InvConserved ==
    /\ free + Sum(granted) + Len(data) + Credits(credit, 0) = recvWin
    /\ recvWin + Sum(buf) + unacked = Conn
\* A stream never sends more than its peer allowed.
InvWithin == \A s \in Streams :
    sendWin[s] + Frames(data, s) + Credits(credit, s) + buf[s] + unackedOf[s] = Win
\* When nothing is left to happen, every stream somebody reads is done, unless unread data holds
\* the whole window. A safety property: a stream that hangs is a state no step leaves.
Quiet == /\ data = <<>> /\ credit = <<>>
         /\ \A s \in Streams : ~(awake[s] /\ chunk[s] > 0) /\ (s \in Stalled \/ buf[s] = 0)
InvNoStarvation ==
    Quiet => Sum(buf) >= Conn \/ \A s \in Streams \ Stalled : chunk[s] = 0
====
