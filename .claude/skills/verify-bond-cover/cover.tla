------------------------------- MODULE cover -------------------------------
(***************************************************************************)
(* The bonds behind the secrets that Wardens hold.                         *)
(*                                                                         *)
(* The promise: while a secret is active, every warden that has a share of *)
(* it has enough bond left in its seat to pay for it, together with every  *)
(* other active secret it has a share of. If that breaks, t wardens can    *)
(* put a secret together for less than it is worth, and whoever paid for   *)
(* the secret gets less than the program promises.                         *)
(*                                                                         *)
(* Each action is one instruction of the `wardens` program, which LEZ runs *)
(* whole or not at all. The comment above an action names its function in  *)
(* module/rust-lib/core/src. SKILL.md, next to this file, lists what is    *)
(* left out, and why.                                                      *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
  Cohorts,        \* Cohort numbers.
  Seats,          \* Seats of each cohort.
  Secrets,
  Reservation,    \* Secret.reservation, for each secret.
  SeatBond,       \* Config::seat_bond.
  MaxRuns,        \* Bound: runs a cohort may start.
  MaxFormer,      \* cohort.rs MAX_FORMER.
  ExcuseFinding,  \* TRUE leaves out the known finding, to look for others.
  Break           \* Name of a rule of the code to leave out, or "none".

VARIABLES
  cohort,   \* Cohort: phase, seats, former, held, runs, busy, waiting, heir.
  batches,  \* Cohort::batches, by run. One with nothing in it is not there.
  room,     \* Capacities: whether the cohort is listed, and Capacity::free.
  run,      \* The cohort's run that is under way, if it has one.
  secret,   \* Secret::state.
  event,    \* The release event of a secret, if it was raised.
  excused   \* <<secret, cohort, seat, from>>: shares that the promise is not about.

vars == <<cohort, batches, room, run, secret, event, excused>>

None == [is |-> "none"]
OneEach == [s \in Secrets |-> 1]
Alike == Permutations(Cohorts) \cup Permutations(Seats) \cup Permutations(Secrets)
Has(rule) == Break /= rule
Min(a, b) == IF a < b THEN a ELSE b
Less(a, b) == IF a > b THEN a - b ELSE 0          \* saturating_sub

RECURSIVE Worth(_)
Worth(S) == IF S = {} THEN 0
            ELSE LET s == CHOOSE s \in S : TRUE IN Reservation[s] + Worth(S \ {s})

----------------------------------------------------------------------------
(* cohort.rs *)

NewWarden(from) == [bond |-> SeatBond, standing |-> "Seated", from |-> from]

\* Cohort::holder. The seat's position in `former`, or 0 for the current warden.
Position(c, i, r) ==
  IF cohort[c].seats[i].from <= r THEN 0
  ELSE CHOOSE k \in 1..Len(cohort[c].former) :
         LET f == cohort[c].former[k] IN f.seat = i /\ f.warden.from <= r /\ r < f.until

Holder(c, i, r) ==
  LET k == Position(c, i, r) IN IF k = 0 THEN cohort[c].seats[i] ELSE cohort[c].former[k].warden

ActiveIn(c) == {s \in Secrets : secret[s].is = "Active" /\ secret[s].cohort = c}
AssignedTo(c) == {s \in Secrets : secret[s].is = "Assigned" /\ secret[s].cohort = c}
Raised(s) == event[s].is = "Raised"

\* Cohort::exclude, on the record `rec` of cohort c.
Exclude(rec, c, i, r, covers) ==
  LET k == Position(c, i, r)
      out(w) == [w EXCEPT !.bond = Min(w.bond, covers), !.standing = "Excluded"]
  IN IF k = 0 THEN [rec EXCEPT !.seats[i] = out(@), !.phase = "Closed"]
     ELSE [rec EXCEPT !.former[k].warden = out(@)]

\* Cohort::uncover.
Uncover(rec, amount) ==
  LET held == rec.held - amount
      trim(w) == IF w.standing = "Excluded" THEN [w EXCEPT !.bond = Min(w.bond, held)] ELSE w
  IN [rec EXCEPT !.held = held,
                 !.seats = [i \in Seats |-> trim(rec.seats[i])],
                 !.former = [k \in DOMAIN rec.former |->
                               [rec.former[k] EXCEPT !.warden = trim(rec.former[k].warden)]]]

\* Cohort::charge.
Charge(rec, c, r, amount) ==
  LET pay(w) == [w EXCEPT !.bond = Less(w.bond, amount)]
      paying == {Position(c, i, r) : i \in Seats} \ {0}
  IN [rec EXCEPT !.seats = [i \in Seats |-> IF Position(c, i, r) = 0 THEN pay(rec.seats[i]) ELSE rec.seats[i]],
                 !.former = [k \in DOMAIN rec.former |->
                               IF k \in paying THEN [rec.former[k] EXCEPT !.warden = pay(@)] ELSE rec.former[k]]]

Needed(b) == b.secrets > 0 \/ b.events > 0
\* Cohort::settled.
Settled(c) == \A r \in DOMAIN batches[c] : Needed(batches[c][r]) => \A i \in Seats : cohort[c].seats[i].from <= r

----------------------------------------------------------------------------
(* program.rs: secrets find a cohort *)

\* draw_cohort leaves out a cohort that has closed, and one without room. The
\* beacon decides among the others, so any of them may be drawn.
MayTake(c, amount) ==
  /\ room[c].listed /\ (Has("room") => room[c].free >= amount)
  /\ cohort[c].phase = "Open"

\* assign
Assign(s, c) ==
  /\ secret[s].is = "Pending" /\ MayTake(c, Reservation[s])
  /\ secret' = [secret EXCEPT ![s] = [is |-> "Assigned", cohort |-> c]]
  /\ room' = [room EXCEPT ![c].free = @ - Reservation[s]]
  /\ UNCHANGED <<cohort, batches, run, event, excused>>

\* reassign. It may close the cohort, if that made no other secret for a while.
Reassign(s, closes) ==
  /\ secret[s].is = "Assigned"
  /\ LET c == secret[s].cohort
         closed == closes \/ cohort[c].phase = "Closed"
     IN /\ Has("reassign-waits-for-run") => ~(run[c].is = "Live" /\ s \in run[c].secrets)
        /\ cohort' = IF closed THEN [cohort EXCEPT ![c].phase = "Closed"] ELSE cohort
        /\ room' = IF closed THEN [room EXCEPT ![c] = [listed |-> FALSE, free |-> 0]]
                   ELSE [room EXCEPT ![c].free = @ + Reservation[s]]
  /\ secret' = [secret EXCEPT ![s] = [is |-> "Pending"]]
  /\ UNCHANGED <<batches, run, event, excused>>

\* retire_cohort
RetireCohort(c) ==
  /\ cohort[c].phase = "Closed" /\ room[c].listed
  /\ room' = [room EXCEPT ![c] = [listed |-> FALSE, free |-> 0]]
  /\ UNCHANGED <<cohort, batches, run, secret, event, excused>>

----------------------------------------------------------------------------
(* anchor.rs: runs make secrets, and move them *)

Live(source, S) == [is |-> "Live", source |-> source, secrets |-> S]

\* start_run
StartRun(c, S) ==
  /\ cohort[c].phase = "Open" /\ ~cohort[c].busy /\ cohort[c].runs < MaxRuns
  /\ S /= {} /\ S \subseteq AssignedTo(c)
  /\ cohort' = [cohort EXCEPT ![c].busy = TRUE, ![c].runs = @ + 1]
  /\ run' = [run EXCEPT ![c] = Live("new", S)]
  /\ UNCHANGED <<batches, room, secret, event, excused>>

\* needed: whole batches, and one that is old, or two to merge.
MoveNeeded(c, S) ==
  LET runs == {secret[s].run : s \in S}
  IN /\ \A r \in runs : batches[c][r].secrets = Cardinality({s \in S : secret[s].run = r})
     /\ \/ \E r \in runs, i \in Seats : r < cohort[c].seats[i].from
        \/ Cardinality(runs) >= 2

\* start_move, within the cohort
StartMoveWithin(c, S) ==
  /\ cohort[c].phase = "Open" /\ ~cohort[c].busy /\ cohort[c].runs < MaxRuns
  /\ S /= {} /\ S \subseteq ActiveIn(c) /\ MoveNeeded(c, S)
  /\ cohort' = [cohort EXCEPT ![c].busy = TRUE, ![c].runs = @ + 1]
  /\ run' = [run EXCEPT ![c] = Live(c, S)]
  /\ UNCHANGED <<batches, room, secret, event, excused>>

\* start_move, from a closed cohort to its heir
StartHandover(from, c, S) ==
  /\ from /= c /\ cohort[from].heir = c
  /\ cohort[c].phase = "Open" /\ ~cohort[c].busy /\ cohort[c].runs < MaxRuns
  /\ ~cohort[from].busy   \* Always so: a busy cohort finds no heir, and a move keeps the heir busy too.
  /\ S /= {} /\ S \subseteq ActiveIn(from)
  /\ cohort' = [cohort EXCEPT ![c].busy = TRUE, ![c].runs = @ + 1, ![from].busy = TRUE]
  /\ run' = [run EXCEPT ![c] = Live(from, S)]
  /\ UNCHANGED <<batches, room, secret, event, excused>>

\* finish: the run in c is over.
Finish(cohorts, c) ==
  LET from == run[c].source
  IN IF from \in Cohorts THEN [cohorts EXCEPT ![c].busy = FALSE, ![from].busy = FALSE]
     ELSE [cohorts EXCEPT ![c].busy = FALSE]

\* expire
Expire(c) ==
  /\ run[c].is = "Live"
  /\ cohort' = Finish(cohort, c)
  /\ run' = [run EXCEPT ![c] = None]
  /\ UNCHANGED <<batches, room, secret, event, excused>>

\* challenge, if one dealer is at fault: a seat of the cohort that deals.
ChallengeDealer(c, i) ==
  /\ run[c].is = "Live"
  /\ LET at == IF run[c].source \in Cohorts THEN run[c].source ELSE c
         covers == IF Has("cover-kept") THEN cohort[at].held ELSE 0
     IN cohort' = Finish([cohort EXCEPT ![at] = Exclude(@, at, i, @.runs, covers)], c)
  /\ run' = [run EXCEPT ![c] = None]
  /\ UNCHANGED <<batches, room, secret, event, excused>>

\* challenge, if everyone that accepted the anchor is at fault.
ChallengeAccepted(c, S) ==
  /\ run[c].is = "Live" /\ S /= {}
  /\ LET covers == cohort[c].held
         out(i, w) == IF i \in S THEN [w EXCEPT !.bond = Min(@, covers), !.standing = "Excluded"] ELSE w
     IN cohort' = Finish([cohort EXCEPT ![c].seats = [i \in Seats |-> out(i, @[i])], ![c].phase = "Closed"], c)
  /\ run' = [run EXCEPT ![c] = None]
  /\ UNCHANGED <<batches, room, secret, event, excused>>

\* activate. It does not ask whether the cohort is still open: SKILL.md, finding 1.
Activate(c) ==
  /\ run[c].is = "Live"
  /\ LET from == run[c].source
         new == from = "new"
         \* One that was retired, released or shown to be out since stays where it was.
         S == IF new THEN run[c].secrets ELSE run[c].secrets \cap ActiveIn(from)
         r == cohort[c].runs - 1
         worth == Worth(S)
         left == IF new THEN batches
                 ELSE [batches EXCEPT ![from] = [q \in DOMAIN @ |->
                        [@[q] EXCEPT !.secrets = @ - Cardinality({s \in S : secret[s].run = q})]]]
         received == IF from = c THEN cohort ELSE [cohort EXCEPT ![c].held = @ + worth]
         dealt == IF new \/ from = c THEN received
                  ELSE [received EXCEPT ![from] = Uncover(@, worth)]
         \* The seats of the finding. They pay for a late secret with what was left
         \* for the others, so those are part of it.
         late == IF S = {} THEN {} ELSE {i \in Seats : cohort[c].seats[i].standing = "Excluded"}
     IN /\ secret' = [s \in Secrets |->
                        IF s \in S THEN [is |-> "Active", cohort |-> c, run |-> r] ELSE secret[s]]
        /\ batches' = [left EXCEPT ![c][r] = [secrets |-> Cardinality(S), events |-> 0]]
        /\ cohort' = Finish(dealt, c)
        /\ excused' = IF ExcuseFinding
                      THEN excused \cup {<<s, c, i, cohort[c].seats[i].from>> : s \in S \cup ActiveIn(c), i \in late}
                      ELSE excused
  /\ run' = [run EXCEPT ![c] = None]
  /\ UNCHANGED <<room, event>>

----------------------------------------------------------------------------
(* release.rs *)

\* free: c holds s no more. `rec` is c's record as the instruction has it so far.
Free(rec, c, s) ==
  LET to == IF rec.phase = "Open" THEN c ELSE rec.heir
  IN /\ cohort' = [cohort EXCEPT ![c] = Uncover(rec, Reservation[s])]
     /\ room' = IF to \in Cohorts /\ room[to].listed
                THEN [room EXCEPT ![to].free = @ + Reservation[s]] ELSE room
     /\ secret' = [secret EXCEPT ![s] = [is |-> "Over"]]
     /\ excused' = {e \in excused : e[1] /= s}

\* raise, a release
RaiseRelease(s) ==
  /\ secret[s].is = "Active" /\ ~Raised(s)
  /\ event' = [event EXCEPT ![s] = [is |-> "Raised", cohort |-> secret[s].cohort, run |-> secret[s].run]]
  /\ batches' = [batches EXCEPT ![secret[s].cohort][secret[s].run].events = @ + 1]
  /\ UNCHANGED <<cohort, room, run, secret, excused>>

\* raise, a retirement
Retire(s) ==
  /\ secret[s].is = "Active" /\ ~Raised(s)
  /\ LET c == secret[s].cohort
     IN Free(cohort[c], c, s) /\ batches' = [batches EXCEPT ![c][secret[s].run].secrets = @ - 1]
  /\ UNCHANGED <<run, event>>

\* complain
Complain(s, i) ==
  /\ Raised(s)
  /\ LET c == event[s].cohort
         here == secret[s].cohort = c
         own == IF here THEN Reservation[s] ELSE 0
         others == IF Has("complaint-covers-others") THEN cohort[c].held - own ELSE 0
     IN cohort' = [cohort EXCEPT ![c] = Exclude(@, c, i, event[s].run, others)]
  /\ UNCHANGED <<batches, room, run, secret, event, excused>>

\* complete, of a release
Complete(s) ==
  /\ Raised(s)
  /\ LET c == secret[s].cohort
     IN /\ Free(cohort[c], c, s)
        /\ batches' = [[batches EXCEPT ![c][secret[s].run].secrets = @ - 1]
                         EXCEPT ![event[s].cohort][event[s].run].events = @ - 1]
  /\ event' = [event EXCEPT ![s] = None]
  /\ UNCHANGED run

----------------------------------------------------------------------------
(* lifecycle.rs, formation.rs and summons.rs: wardens come and go *)

\* report_misuse
ReportMisuse(s) ==
  /\ secret[s].is = "Active" /\ ~Raised(s)
  /\ LET c == secret[s].cohort
         r == secret[s].run
         charged == [Charge(cohort[c], c, r, Reservation[s]) EXCEPT !.phase = "Closed"]
     IN Free(charged, c, s) /\ batches' = [batches EXCEPT ![c][r].secrets = @ - 1]
  /\ UNCHANGED <<run, event>>

\* leak. It takes the whole bond, on purpose, so the promise is not about the
\* active secrets that this warden has shares of now. It is about later ones.
Leak(s, i) ==
  /\ secret[s].is = "Active" /\ ~Raised(s)
  /\ LET c == secret[s].cohort
         r == secret[s].run
         w == Holder(c, i, r)
     IN /\ w.bond > 0
        /\ cohort' = [cohort EXCEPT ![c] = Exclude(@, c, i, r, 0)]
        /\ excused' = excused \cup {<<other, c, i, w.from>> :
                        other \in {o \in ActiveIn(c) : Holder(c, i, secret[o].run) = w}}
  /\ UNCHANGED <<batches, room, run, secret, event>>

\* lose_seat and miss, both by take_seat. The cohort closes if too few are left.
LoseSeat(c, i, closes) ==
  /\ cohort[c].seats[i].standing = "Seated"
  /\ cohort' = [cohort EXCEPT ![c].seats[i].standing = "Lost",
                              ![c].phase = IF closes THEN "Closed" ELSE @]
  /\ UNCHANGED <<batches, room, run, secret, event, excused>>

\* replace. A warden may ask to leave at any time, so any that is not excluded may go.
Replace(c, i) ==
  /\ cohort[c].phase = "Open" /\ ~cohort[c].busy /\ Settled(c)
  /\ cohort[c].seats[i].standing /= "Excluded" /\ Len(cohort[c].former) < MaxFormer
  /\ LET left == [seat |-> i, until |-> cohort[c].runs, warden |-> cohort[c].seats[i]]
     IN cohort' = [cohort EXCEPT ![c].former = Append(@, left),
                                 ![c].seats[i] = NewWarden(cohort[c].runs),
                                 ![c].phase = IF Len(cohort[c].former) + 1 >= MaxFormer THEN "Closed" ELSE @]
  /\ UNCHANGED <<batches, room, run, secret, event, excused>>

\* take_bond, of a seat's warden once its cohort is closed and has nothing left
TakeBond(c, i) ==
  /\ cohort[c].phase = "Closed"
  /\ Has("no-bond-back-while-busy") => ~cohort[c].busy
  /\ \A r \in DOMAIN batches[c] : ~Needed(batches[c][r])
  /\ cohort[c].seats[i].standing /= "Excluded" /\ cohort[c].seats[i].bond > 0
  /\ cohort' = [cohort EXCEPT ![c].seats[i].bond = 0]
  /\ UNCHANGED <<batches, room, run, secret, event, excused>>

\* take_bond, of a warden that was replaced, once no batch from its time is left
TakeFormerBond(c, k) ==
  /\ k <= Len(cohort[c].former)
  /\ LET f == cohort[c].former[k]
     IN /\ Has("former-bond-stays") =>
             \A r \in DOMAIN batches[c] : Needed(batches[c][r]) => r >= f.until
        /\ f.warden.standing /= "Excluded" /\ f.warden.bond > 0
  /\ cohort' = [cohort EXCEPT ![c].former[k].warden.bond = 0]
  /\ UNCHANGED <<batches, room, run, secret, event, excused>>

\* succeed
Succeed(c) ==
  /\ cohort[c].phase = "Closed" /\ ~cohort[c].waiting
  /\ Has("busy-finds-no-heir") => ~cohort[c].busy
  /\ \E r \in DOMAIN batches[c] : batches[c][r].secrets > 0
  /\ cohort[c].heir \in Cohorts => cohort[cohort[c].heir].phase = "Closed"
  /\ cohort' = [cohort EXCEPT ![c].waiting = TRUE]
  /\ room' = [room EXCEPT ![c] = [listed |-> FALSE, free |-> 0]]
  /\ UNCHANGED <<batches, run, secret, event, excused>>

\* find_heir
FindHeir(c, h) ==
  /\ cohort[c].waiting /\ MayTake(h, cohort[c].held)
  /\ cohort' = [cohort EXCEPT ![c].waiting = FALSE, ![c].heir = h]
  /\ room' = [room EXCEPT ![h].free = @ - cohort[c].held]
  /\ UNCHANGED <<batches, run, secret, event, excused>>

----------------------------------------------------------------------------

Init ==
  /\ cohort = [c \in Cohorts |->
       [phase |-> "Open", seats |-> [i \in Seats |-> NewWarden(0)], former |-> <<>>,
        held |-> 0, runs |-> 0, busy |-> FALSE, waiting |-> FALSE, heir |-> "none"]]
  /\ batches = [c \in Cohorts |-> [r \in 0..MaxRuns - 1 |-> [secrets |-> 0, events |-> 0]]]
  /\ room = [c \in Cohorts |-> [listed |-> TRUE, free |-> SeatBond]]
  /\ run = [c \in Cohorts |-> None]
  /\ secret = [s \in Secrets |-> [is |-> "Pending"]]
  /\ event = [s \in Secrets |-> None]
  /\ excused = {}

Next ==
  \/ \E s \in Secrets, c \in Cohorts : Assign(s, c)
  \/ \E s \in Secrets, closes \in BOOLEAN : Reassign(s, closes)
  \/ \E c \in Cohorts : RetireCohort(c)
  \/ \E c \in Cohorts, S \in SUBSET Secrets : StartRun(c, S)
  \/ \E c \in Cohorts, S \in SUBSET Secrets : StartMoveWithin(c, S)
  \/ \E from \in Cohorts, c \in Cohorts, S \in SUBSET Secrets : StartHandover(from, c, S)
  \/ \E c \in Cohorts : Expire(c)
  \/ \E c \in Cohorts, i \in Seats : ChallengeDealer(c, i)
  \/ \E c \in Cohorts, S \in SUBSET Seats : ChallengeAccepted(c, S)
  \/ \E c \in Cohorts : Activate(c)
  \/ \E s \in Secrets : RaiseRelease(s)
  \/ \E s \in Secrets : Retire(s)
  \/ \E s \in Secrets, i \in Seats : Complain(s, i)
  \/ \E s \in Secrets : Complete(s)
  \/ \E s \in Secrets : ReportMisuse(s)
  \/ \E s \in Secrets, i \in Seats : Leak(s, i)
  \/ \E c \in Cohorts, i \in Seats, closes \in BOOLEAN : LoseSeat(c, i, closes)
  \/ \E c \in Cohorts, i \in Seats : Replace(c, i)
  \/ \E c \in Cohorts, i \in Seats : TakeBond(c, i)
  \/ \E c \in Cohorts, k \in 1..MaxFormer : TakeFormerBond(c, k)
  \/ \E c \in Cohorts : Succeed(c)
  \/ \E c \in Cohorts, h \in Cohorts : FindHeir(c, h)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* What must hold after every instruction *)

\* The active secrets that the warden who had seat i of c at run r answers for.
\* Once a secret is to be released, its recipient has it, and nobody answers.
AnswersFor(c, i, r) ==
  LET w == Position(c, i, r)
      from == Holder(c, i, r).from
  IN {s \in ActiveIn(c) : /\ Position(c, i, secret[s].run) = w
                          /\ ~Raised(s) /\ <<s, c, i, from>> \notin excused}

\* The promise. Every warden with a share of active secrets has the bond for all of them.
Covered ==
  \A s \in Secrets : secret[s].is = "Active" =>
    LET c == secret[s].cohort IN
    \A i \in Seats : Holder(c, i, secret[s].run).bond >= Worth(AnswersFor(c, i, secret[s].run))

\* Reservations never add up to more or less than a seat's bond, so nothing is
\* promised twice and no room is lost.
RoomAddsUp ==
  \A c \in Cohorts : cohort[c].phase = "Open" =>
    room[c].free + cohort[c].held + Worth(AssignedTo(c))
      + Worth(UNION {ActiveIn(p) : p \in {p \in Cohorts : cohort[p].heir = c}}) = SeatBond

\* The cohort's own counts are what its secrets say. A checked_sub that failed
\* here would be Error::Corrupt, and lock the bonds for good.
CountsAddUp ==
  \A c \in Cohorts :
    /\ cohort[c].held = Worth(ActiveIn(c))
    /\ \A r \in DOMAIN batches[c] :
         /\ batches[c][r].secrets = Cardinality({s \in ActiveIn(c) : secret[s].run = r})
         /\ batches[c][r].events = Cardinality({s \in Secrets :
              Raised(s) /\ event[s].cohort = c /\ event[s].run = r})
=============================================================================
