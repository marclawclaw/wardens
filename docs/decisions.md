# Decisions

Choices the design left open, and the few places where the code does more than the design asked. Newest last.

## Threshold engine

### The engine is its own crate, inside the module's

`module/rust-lib/threshold`. The module builder copies only `module/rust-lib`, so a crate elsewhere in the repository
would need a git pin to itself. The LEZ program depends on the same crate by path for its checks, which is why it is
`no_std`, does no I/O and hashes with SHA-256 (RISC Zero accelerates it).

### `frost-core` for types and arithmetic, not for its DKG and refresh

`frost-core` 3.0.0's DKG and refresh need every participant's message and stop at the first bad one. They have no
complaints, no `QUAL`, and a proof of knowledge that does not name the request. The engine takes `frost-core`'s key
packages, public key packages, Lagrange coefficients and repair functions, and does its own dealing. A test signs with
the resulting key packages through `frost-core`, to show that they are ordinary ones.

The version is pinned exactly, because the `internals` feature is outside semver.

### Every ephemeral key is proven

A complaint reveals the Diffie-Hellman point `r·K`, which opens everything encrypted to the recipient under `K`. A
warden could therefore copy an honest warden's `K`, send garbage with it, and have the complaint against it decrypt the
honest share for everyone to see. Each bad contribution would leak one more share of the secret.

So every `K` comes with a Schnorr proof that its sender knows `k`, bound to the operation, cohort, run and sender, and
for a release to the secret too. A contribution without one is refused when it is posted, and the recipient never
complains about it. It costs 64 bytes per message and one proof check on LEZ.

**The `wardens` program must check this proof when a contribution is posted.**

### A message's seat is not proof of its sender

Anyone can make a message that names another seat and passes every check: the ephemeral key's proof shows that the sender
made the key, not who the sender is. Judged by its contents, a forged message has the seat it names blamed.

**The `wardens` program must refuse a message whose seat is not held by the posting account, and `wardens_module` must
drop one whose seat is not its Chat sender's.** Complaints need no such check: their evidence can only be made with the
complaining seat's key.

### An unfounded complaint after a handover exposes a live share

A recipient can open any contribution made to it, correct ones included. After a release that hardly matters. After a
handover the share is in use until the refresh. The incoming warden knows it anyway and could publish it by other means,
so nothing can prevent this; what matters is the consequence. **The program must refresh the cohort at once, and must not
slash the leaving warden for a leaked share once its handover is posted.**

### No share key twice in a cohort

A warden with two seats' key would hold two shares, so a cohort with a repeated key is refused, and so is a repair for a
warden that already has a seat. Share keys are public, and a copied one would block every cohort that draws both
wardens. **Registration must therefore require a proof that the warden knows its share key's secret, and refuse a key
already registered.**

### A release share is checked by its recipient only

Nobody else can tell whether a contribution holds `s_i`: proving it publicly needs a proof about a hash. The design's
complaint covers a wrong one. A public proof is the same work as the dealers' zk proofs and belongs with them.

### A dealer at fault is out for the whole batch

There is one ephemeral key per dealer and run, so a complaint about one secret opens everything that dealer sent the
complaining seat. Keeping the dealer for the batch's other secrets would leave those shares public.

### `QUAL` needs `t` dealers

With fewer, `t - 1` colluders could be all of it and know the secret. The same holds for a refresh: they would know
every update, and old shares would still combine with new ones.

### Runs are numbered

Every message is bound to `(operation, cohort, run)`. Each attempt takes a new run number, so a message from an aborted
run cannot be used in the next. The program hands the numbers out.

### `t` is at least 2, `n` at most 255

With `t = 1` every warden would hold the secret.

## Cohort draw

### The pool is one Merkle sum tree, and its hashes cover both children's sums

A node that committed only to the total would let whoever builds the tree move stake between two siblings from one
proof to the next, and so choose who is drawn.

### The beacon comes after the pool is fixed

A draw uses a root recorded before its beacon value existed. Otherwise a warden that knows the beacon could move stake
until it was drawn. **The `wardens` program must enforce this order.**

### Splitting stake

Splitting stake over several wardens changes nothing about the odds at each candidate, but it does give more seats than
one large warden can take, because a warden takes at most one seat. At best its owner gets what independent draws would
give, which is what the odds for choosing `n` and `t` assume. So "a warden cannot change its draw odds by splitting
stake" holds for each candidate, and for a cohort up to that bound.

## Secret requests

### Assignment waits for a beacon value whose entropy is younger than the request

The design takes the first beacon value after the request. But entropy reaches LEZ late: a block hash from another
chain is final only after confirmations, and by then everyone has seen it. A requester could look at the next value to come and time
its request, or vary it, to get the cohort it wants. So each value carries the time its entropy was made, and a request
takes the first one made more than `beacon_margin` later, where the margin covers how far ahead a source's clock may be
(two hours, for a chain whose blocks may be timed that far ahead). Two minutes are added, because a message's `now` may be that old when it takes effect: without
them, someone who has just seen the entropy could still make a request that claims to be from before it. The same holds
for cohort draws. Generating a secret takes a day with its challenge window, so
the wait does not add much.

### Odds go by the capacities at the time of the request

With those at the time of the assignment, anyone who knows the beacon could wait, or take room elsewhere, until the draw
falls where it wants. Every change to the capacities keeps them in a record named by their hash, with when it was made,
and a request names one of the last ten minutes (`SNAPSHOT_LIFE`). It does not read the capacities themselves: every
assignment changes them, and while secrets were being assigned, a request that claimed them lost to an assignment in
nearly every block (the 16-warden run with 64 secrets failed so). Which recent snapshot a requester names gives it no say
in the draw, as the beacon value that decides comes later. An older one counts only if it is still what there is, and
then the request reads the capacities and renews it: that is when nothing is assigned.

What remains is to fill a cohort so that a secret drawn to it goes elsewhere. So a request pays `fee` millionths of the
value it declares. The design has no such fee. Any account may pay it, as long as it signs: a program that requests
secrets has no signature of its own.

### A seat puts up a fixed bond for its cohort

`seat_bond`, which moves from the warden's bond to the cohort's record when it is drawn. Every seat of a cohort then has the same room, one number
says how much the cohort can take, and a warden's other cohorts cannot use it up. The room is taken at the assignment,
not at the activation, so that a cohort is never assigned more than it can cover.

### A DKG's transcript carries sums that nobody needs but a challenger

Checking a seat's public share from the dealers' commitments takes all `q·t` of them, about 700 points for 22 of 32,
which no transaction can decode. The transcript also holds, for each secret, the sums of the dealers' commitments. Then
either a sum is wrong, which `q` points show, or the public share does not follow from the sums, which `t` points show.

### Who accepts an anchor answers for it

The program checks nothing about an anchor when it is posted. Everything a warden can check in a transcript has a
challenge, and `find_fault` makes the same checks, so a warden that runs it before accepting is never at fault. If a
challenge holds, every warden that accepted is. A wrong encrypted share is the exception: only the seat it is for can
see it, so the dealer alone is at fault.

An anchor needs `quorum` acceptances, at least `t`, so that an honest warden is among them and has the transcript to
hand out. Each seat may put forward its own anchor, so a bad one does not block a good one.

After a run that just ran out of time, the secrets stay with their cohort, which starts another. The warden that started
the failed one starts no more until the cohort has made secrets, or it could keep the others from ever making them.

### A cohort has a limited time to make a secret

A few wardens, one more than may be missing from an anchor, can refuse every anchor. So a secret that is not made within
`generation_time` may go to another cohort. If the cohort made no others in that time, it closes. If it did, it stays:
whoever requests many secrets can give a sound cohort more than it has time for, and must not be able to close it.

Nobody is fined: the program cannot tell who refused from who was kept from accepting.

### Dealers sign what they deal

The proofs in a deal do not cover the encrypted shares. The wardens that accept a transcript could change what an honest
dealer sent one of them, and have that one complain. So each dealer signs, with its share key, what it deals for each
secret. A wrong share is the dealer's fault only under its signature, and whoever accepts a transcript without one is at
fault. **A dealer must sign one deal per run and never another, and `wardens_module` must drop a deal that is not
signed.**

### A program's signature is not a call from it

A program's id on LEZ is an account, and whoever deployed the program may hold that account's key. If the program took
an id alone as the caller, the deployer of an application's program could sign requests and events in its name. So every
caller is marked as an account that signed or a program that sent the message, and one never stands for the other.

### A bond leaves slowly

A warden asks for its bond back and collects it after `unbonding_time`. It leaves the pool at once, but still backs a
draw from the pool as it was before. If it could leave at once, a warden that has seen the beacon could avoid the draw.
So the program requires `unbonding_time` to be longer than `draw_time`, the most a draw may take.

### All bonds are in one account

The program's records say whose is what, and the tests check that they add up to what went in. The asset is fixed when
the program starts: LEZ's native token, or a token of `lez-programs`, such as a liquid staking token.

## Cohorts and penalties

### The pool on LEZ is kept up to date, change by change

The design has someone post the stake of every eligible warden each day, which others may challenge. Instead the
program holds the root of the sum tree, and whoever changes a warden's stake proves its place and gives the new root in
the same transaction. There is nothing to challenge and nobody has to post. The cost: such transactions go one after
another, since each needs the root that the last one left, and none of them goes through while a cohort is being drawn
(see below). A client whose proof is out of date makes a new one.

### One cohort is formed at a time

A draw counts on the bonds in its pool. Two draws from the same pool could count on one bond twice. So a draw starts
only when the last one's cohort has formed or failed, and the pool knows of its seats. A formation takes the beacon's
margin and the time to say READY, so about ten a day with a two-hour margin.

### No bond changes while a cohort is being drawn

The draw needs the record of every warden drawn as it is, and a record that changed makes the transaction fail. So a
warden that does not like the draw could keep changing its bond until `draw_time` is over, and another draw follows, for
no more than transaction fees. From `beacon_margin` after the start, which is before most beacon values come, until the
cohort has formed or the draw is void, the program refuses everything that changes a registration or the pool.

A fine for an unanswered summons waits for the end of that too. If it comes in the first part of a draw, it leaves the
warden a seat's bond, which the draw may be about to need.

### A secret that finds no room calls for a cohort

New cohorts are drawn while the others together have less room than `capacity_target`. But they may have enough together
and none enough for a large secret. So a secret that finds no room allows a draw, whatever the target.

### READY is posted on LEZ

The design has it on Logos Delivery. But LEZ has to know who was there: whether the cohort forms and who pays depends on
it, and no message off LEZ shows that a warden sent nothing. Each warden posts it in a record of its own, so they do not
get in each other's way.

### Void draws cost a fine per absent warden

With `n - ready_quorum + 1` seats, an attacker can void a draw it does not like, and another follows. It pays `fine` for
each of those seats and has to rejoin. **`fine` must be high enough that trying until a draw gives it `t` seats costs more
than that is worth.** With a third of the stake, that is one draw in 22,000 for 22 of 32.

### Wardens check in with their cohort, not on LEZ

The design has a daily record on LEZ of who is online and still holds its shares. Instead:

- **Wardens with a seat** check in with each other in their cohort's chat. When one goes silent, the others summon it on
  LEZ, one of them first.
- **Wardens without a seat** have nobody to check in with. Every registered warden with enough bond is in the pool. One
  that is drawn and does not show up pays a fine and leaves the pool until it says that it is back.
- **Anyone else** cannot see the chat, and a whole cohort could hide that it lost its shares. So anyone may summon a
  warden.

The cost: wardens that are offline stay in the pool until they are drawn once, so more cohorts have empty seats.

### One summons is enough, whoever sends it

A summoned warden answers within `answer_time` from its own account and, if asked about secrets, proves that it has its
shares of them: one proof for a sum of up to four, weighted by hashes of the question. If it does not, its seat is lost.
Whether others of the cohort agree makes no difference, so nobody has to collect their votes. The fee goes to a warden
that answers, and back to the summoner, with part of the fine, if it does not.

Each summoner has a summons of its own. With one per seat, a warden that lost its shares could have a friend summon it
for nothing in particular and so keep others from asking.

### Penalties

| What | What it costs |
| --- | --- |
| Not READY in time, or no answer to a summons | `fine` from the warden's free bond, and its place in the pool until it rejoins |
| A fault shown in an anchor | The seat, and its bond, but for what covers the cohort's active secrets |

- **The bond that covers active secrets stays** because their safety counts on every seat's. The design takes only the
  batch's part. That would let someone close a cohort for next to nothing, with a batch of one cheap secret.
- **Whoever shows a fault gets `reward` percent**, not all of it: otherwise a warden at fault would show it itself. The
  program keeps the rest, and nothing spends it yet.
- **A fine that the free bond does not cover is not taken from the seat's.** That one is locked until the seat has a new
  warden.
- **A fault closes the cohort.** The seat no longer covers new secrets. It takes no more, and those it has not made go to
  another cohort. It also closes when losing one more warden would leave it at the threshold, or it has too few to
  anchor a run. Opening it again comes with replacing a warden.
- **A challenge reads no record that others keep changing.** If it did, someone could keep it from getting in until the
  window is over. So the list of capacities learns of a closed cohort later, from the next request that meets it.

### Everything on LEZ can be found by counting

LEZ has no index: a client can only read an account whose address it knows. So the program keeps records that say what
it has: the warden in each slot of the pool, the secret of each request, and the open summonses of each seat. A warden's
node starts from the counts in the program's root and needs no indexer, nor a history of its own.

The summonses of a seat are a list that several transactions may add to in one block. Instructions do not read it, so it
does not have to be claimed, and one summons does not get in the way of another.

### A secret's policy comes with its request

There is no registry of applications. Whoever requests a secret, usually an application's program, gives its policy: the
actions that may be taken with it (release to the recipient named in the request, release to a key named later, a
derived value `s·H`, deletion), and the one raiser whose events count. Without a raiser, the requester is the raiser.
The policy is a byte and an optional caller, fixed in the secret's record. An application with rules of its own, or
several parties, puts them in its program, which raises the events; Wardens never judge why. A registry of policies
gave no more: its id was a hash, but the program that raises events can be upgraded whatever the registry says, so an
auditor has to judge that program anyway. Derivations must be allowed per secret, since each one gives `s·H` for a point
of the raiser's choice.

### Other programs read Wardens' records

Every record answers LEZ's `ReadState` with a `StateReply` that holds it, as Borsh writes it, as LEZ's native token does.
So an application's program can read a secret's key and state, and the events and parts of its derivations, in a
transaction. Wardens do not call applications back: a program that wants to know asks.

### A secret that got out costs its cohort

Whoever shows a secret that was never released, with a proof of possession under `P` that names them, takes it from the
cohort that holds it: every seat that had its shares pays what the secret reserves of its bond. `leak_reward` percent
goes to whoever shows it, so that one of those who put the secret together has reason to give the others away, and the
rest to whoever paid for the secret. The cohort closes, and the secret is over. An application's word is not enough: any
program could then take the wardens' bonds. Turning what an application sees on its side into such a proof is its own
business.

### Reviewed before the milestone closed

An independent review, by another AI agent, of the program's rules found six faults. Four of the sections above are its
doing: signed deals, the two minutes, no changes during a draw, and the limited time to make a secret. So are the draw for
a secret without room, and the fines that spare a waiting draw. Each has a test. No person outside the project has
reviewed the program.

## Releases

### An event is a record with a number

The program that a secret's policy names raises an event, and the program writes down all that follows from it: the
recipient or the point, and where the shares are. Wardens act on that record alone. Events are numbered over all secrets,
so a node finds new ones by counting, and each names the secret's event before it, so an auditor finds them all.

A release binds every message to the event's number. What a warden gave for one event is no good for another.

### One release, and then nothing

Once a release is raised, the secret's policy allows no other event. The secret is the recipient's from then on, so
nothing could be taken back. Derived values can be asked for as often as the policy's program likes before that.

### Parts are posted one by one

Each warden's part is a record of its own, so wardens do not get in each other's way, and nobody has to collect them. The
program checks a part of a derived value when it is posted. It cannot tell whether an encrypted share is right, so it
checks only that the warden made it for this event. The recipient can show a wrong one for `challenge_time`, and only
after that is the release over and the bond free.

### Whoever raises an event pays the wardens for it

A part costs its warden a transaction. Without a fee, a program could ask for derived values without end and take the
seats of honest wardens that cannot keep up. So the raiser pays `event_fee` for every seat, named as `payer`, which signs
the payment. A warden gets the fee with its part, and what nobody earned goes back when the event is closed. Retiring a
secret is free, since nobody has to do anything.

A fee alone only sets a price on a seat. So each event also gives the cohort `event_time` more for those after it: the
wardens always have the time that the work takes, however much is asked. The design has neither. A cap on open events
would do the same, but then one secret's raiser could keep another's release waiting outside.

### Missing a release costs the seat

If fewer than `t` parts are there by the event's deadline, `due` and at least `release_time` after it, each warden that gave none can lose its seat and pay a fine, as if
it had not answered a summons. Where there are enough parts, nobody pays: the others need not give theirs. A warden that
lost its seat can still give its part, since the secret may depend on it. One that was at fault cannot.

Wardens hold back while there are enough parts, so when one is shown to be wrong the others have `release_time` again.
Otherwise a recipient could wait with its complaint until they are all late.

### A wrong share costs the whole bond, but not at once

A seat's bond covers all of the cohort's active secrets. When a warden gives a wrong share, it loses at once what does not
cover other secrets. The rest follows as those are released or retired.

What it keeps does not cover secrets of a run that is under way, of which it has shares too. So a run comes to nothing if
a seat of the cohort that receives was excluded since it began: new secrets go to another cohort, and those that were to
move stay where they are. A move that fails so leaves shares that nobody can show, as any failed move does (see Known
limits).

### A secret can be retired under an open event

Then nobody owes a part any more, and the event is closed without any.

### A released secret goes into a file, and nowhere else

`open_release` writes the secret to a new file that only its owner can read. No answer of the module, message or log has
it, since those pass through other processes. A file that exists already is refused.

## Audits

### A dossier, and not a store that everyone must trust

Most of what an audit needs is on LEZ. The rest is too large for it: the pool's branches behind a draw, and the signed
deals behind a batch. Each warden of the cohort keeps both and can save them as a file, the dossier. An auditor need not
trust who gave it, because everything in it is checked against hashes on LEZ. The design puts these files in Logos
Storage. Passing a file on needs no other module and is checked in the same way, and a dossier can be put in Logos Storage
as it is.

Deals in a dossier are public, but the shares in them are encrypted. They stay readable for whoever has a warden's share
key. So shares that are replaced are out of reach for good only once the share keys have changed too.

### An audit says what it could not check

Each check passes, fails, or is unknown with a reason. Without a dossier, the checks that need one are unknown, and so is
the whole audit. One check is for the recipient alone: whether a release opens to the secret of the public key. For anyone
else it is unknown, and that does not count against the whole. No audit can show that wardens did not put their shares
together in secret, and the app says so next to each result.

LEZ goes on while an audit reads it. If the secret's record has changed by the end, the audit starts over, so that it
never takes two moments for a contradiction.

## The wardens' node

### The node knows nothing of networks

`module/rust-lib/node` does a warden's work given LEZ, a chat and files, as three traits. Its tests run whole cohorts in
memory, with lost messages, restarts and a cheating dealer. `wardens_module` gives it `lez_core` and `chat_module`.

It looks at everything every few seconds and does what is due. It keeps only its share key and the deals behind each
batch of secrets, and finds the rest on LEZ, so it can stop at any time.

### Wardens take turns

Where any warden could act, such as posting a draw, each has a place in an order that differs from one act to the next.
The first acts at once and the next one a minute later, if it is still to be done. Nobody has to agree on the order: if
two act at once, LEZ refuses one.

### Chat is for passing things on, and nothing in it is secret

A cohort has a group in Logos Chat. Deals, complaints and check-ins go over it. Shares are encrypted to their seats, and
everything else ends up in a transcript that anyone may see.

- **Who is who.** A warden gives its chat address when it says READY on LEZ. Logos Chat vouches for who sent a message,
  and a message from any other address is dropped.
- **Who makes the group.** The first warden in turn. While no group has a quorum of wardens who speak in it, the next one
  makes another, and each makes at most one.
- **Which group counts.** The one in which a warden hears the most others. Anyone can make a group with the cohort's name
  and list all its wardens, so the list of members says nothing. Nobody can speak for a warden, so each says in every such
  group that it is there.
- **Strangers in the group are ignored, not refused.** Any member can invite others. If wardens refused a group with
  anyone else in it, as the design has it, one warden could leave the cohort without a chat by inviting a stranger. The
  stranger learns nothing secret.
- **Only seats are listened to, and each has its own room.** What others send is dropped before it is read. A seat that
  sends too much loses its own messages and nobody else's.
- **An address is not proven.** A warden could give another's address at READY. Then what comes from there counts for both
  seats, so the honest one is still heard.
- **After a restart** a warden is in none of its groups: Logos Chat does not restore them. It asks another warden, one to
  one, to be let in again.

### One warden proposes which deals count

When every warden has checked the deals, or after a time, the first in turn names the deals that nobody showed at fault.
Others make the same transcript from them, check their own shares, and accept its anchor on LEZ. A proposal with a bad
deal is not accepted by whoever knows that it is bad, and after a while the next warden proposes. They accept one after
another, because all write to one record.

A warden whose share turns out wrong tells the others. If they anchor the deal all the same, it shows the fault on LEZ.

A dealer that signed two deals in a run is left out. If it gave each warden another one, no two would agree on which
counts.

### A warden that missed a batch gets its shares from the others

Its shares are in the deals, encrypted to it. The others keep those and give them to it on request, and it checks them
against the anchor on LEZ. So a warden that was away during a run still ends up with its shares.

### LEZ comes first

A warden that does not answer a summons loses its seat, so the node does its work on LEZ even when the chat is down. It
answers first whoever has waited longest.

An answer on LEZ counts as having been heard, for all the cohort's wardens. Otherwise a seat that is silent in the chat
could answer each of them in turn and keep their fees. As it is, such a seat gets one fee for each time of silence.

### Nothing is done for an event until it is final

A share that was given cannot be taken back, so an event on a block that LEZ then replaces must not move a warden. The
node waits until it has seen the same event for ten minutes, `settle` in its `times`. `lez_core` does not say which block
is final. Once it does, that should replace the wait.

Should LEZ replace an even older block, the number may be another event's. The node looks for that as long as an event is
open and for a day after, `keep` in its `times`, and starts over with the new one.

### Shares are deleted with the last secret of their run

The deals of a run are one file, so it stays as long as any of its secrets is in use, and a day longer. After that this
warden has no dossier of them either: save one before if a released secret is to be audited later. Whoever has both an
old dossier and a warden's share key can still read that warden's share.

### It answers for whoever has the module

Other Logos Core modules on the same machine can call `wardens_module`, as they can call `lez_core`, which holds the keys
of the account.

## Lifecycle

### One reshare for repair, refresh, merge and handover

A move is a run whose dealers are `t` seats of the cohort that holds the secrets, each dealing `λ_i·s_i` with `λ_i` for
that set, checked against `λ_i·Y_i` from the run the secrets come from. Its receivers are the seats of the cohort that
will hold them: the same cohort, for a repair (a new warden on a seat) or a refresh, or its heir, for a handover. The
program checks a move as it checks a DKG, and one more challenge shows a dealer whose constant term is not what it held.
One operation means one set of checks and one set of challenges. The set of dealers is named when the move starts, so
`λ_i` is fixed; if one of them fails, the move fails and another starts with other dealers (see Known limits).

### Dealers are the seats most likely to deal

The warden that starts a move picks `t` seats whose current wardens had their shares at the run the secrets come from
and are not excluded: first those that are still seated, then those it has heard from, then those that failed fewer
moves, then by seat. A warden that has left a seat does not deal.

### A seat is drawn again only when the pool has room

The draw for a seat freezes the pool. If the pool has no warden that is not already in the cohort, nobody could finish it,
so a node does not start one unless the latest pool has more wardens than the cohort has seats.

### Share keys stay

A warden keeps its share key for every cohort it is in. A move deals to the same keys, so a warden whose share key got
out must leave, not rotate it. Rotating would need another proof per seat in each move.

### Old shares can still cost the bond

After a move the old shares open nothing with the new ones, but a share of a secret that is still active, from any run in
its line, shows that a warden let one out. Anyone who shows it, with a proof of possession bound to their account, takes
`leak_reward` percent of that warden's bond, and the rest stays with the program. A warden that left gets its bond back
only once no batch from its time is left and `unbonding_time` has passed since it asked, so there is time to show one.

### Rows are kept, batches are not

A run's deals are one file, which is the largest thing a node keeps. Once a move has dealt its secrets anew, the file of
the old run is deleted after `Timing.keep`. The public part of it, the transcript's rows, is kept on disk: a dossier needs
the rows of every run the secrets went through. A warden that joined later asks the others for them, one run at a time,
and checks them against the anchor on LEZ.

### A dossier follows the secret's line

A dossier holds the rows of each run from the DKG to the run that holds the secret now, at most `MAX_HOPS` (16). The audit
checks each move against the run before it, as the program's challenges would. A secret that moved more often cannot be
audited past that. The wardens drawn for seats later are checked from LEZ's records, not by redoing their draws.

### Caps

A cohort holds at most `MAX_BATCHES` (64) batches and fills its seats again at most `MAX_FORMER` (32) times; the last
time closes it, and it hands its secrets over. A closed cohort finds at most `MAX_HEIRS` (16) heirs, one after another as each fails to take over, so
that its record stays bounded. A node starts a repair when a seat has no
shares or the cohort has half of `MAX_BATCHES`, so that one move merges the batches.

### A move within a cohort needs a reason

Any warden of a cohort can start a move within it, and the cohort starts nothing else until it is over. So LEZ takes one
only of whole batches, and only if one of them is from before a seat was filled again, or if it merges two or more. A
refresh for its own sake, with nobody new, is not done: every move leaves the cohort with fewer batches or fewer old
ones, so a warden cannot keep it busy for ever.

### One move of a cohort's secrets at a time

A move to an heir makes the closed cohort busy until it is over, and a closed cohort that is busy, with a run of its own
or a move, finds no heir. So a batch that was still being made when the cohort closed is in what the heir sets aside, and
no two cohorts are dealt the same secrets.

### An audit checks each heir's draw

The audit checks the draw that gave a secret its first cohort, and for each handover the draw that found the heir, by the
closed cohort's estate, the beacon value and the capacities that LEZ recorded for it.

## Known limits

- **Summonses cost a warden a transaction each.** It can answer about one in a block. Whoever pays for more summonses than
  fit in `answer_time` takes its seat, at the price of the fees of all that were answered in time. `answer_time` and
  `summons_fee` must be set with that in mind.
- **A full list of summonses shields a warden.** A seat has room for 2,048 open ones. Friends of a warden that lost its
  shares could keep it full of summonses that ask for nothing, so that nobody can ask for a share.

- **A warden can put off losing its seat** by changing its own record each time someone is about to close its summons. It
  has to win that race every time, and answering costs less, unless it has lost its shares.
- **A dossier is checked on the node's own thread.** One is refused if it is larger than a real one can be. Even so, a
  bad one of the largest size for 32 wardens keeps the node busy for some seconds.
- **Whoever sees a challenge before it is in a block can send it first** and take the reward.

- **A warden that misses its first invitation to the group waits for the next group.** Logos Chat does not invite a member
  twice, and cannot remove one. The warden makes a group itself when its turn comes, five minutes per seat, and the others
  move there. Until then it misses batches, whose shares it asks for later, and it still answers summonses on LEZ.

- **A dealer can withdraw to influence `P`.** In a Pedersen DKG, the last dealer to speak sees the others' commitments
  and can choose between dealing and not, so it picks among a few public keys. It learns nothing about the secret, and
  `P` is not used as randomness. A commit round before the deals would close it, at the cost of one more message each.
- **A reshare restarts if one dealer fails**, because the constant terms `λ_i·s_i` depend on who deals. With old wardens
  dealing `s_i` and the successor applying `λ_i`, it could drop a bad dealer and go on. That matters most when a cohort
  is at `t + 1` and has one warden to spare. Not done: it departs from the design.
- **`frost-core` leaves the parts of a split share in freed memory.** Its repair function returns them in a type that does
  not erase itself. The engine erases what it holds itself.
- **Shares of a move that failed cannot be shown.** If a move fails after its dealers dealt, its receivers hold a full
  sharing of secrets that are still active, but `leak` takes shares only of runs that are active. Keeping the anchors of
  failed moves would close it.
- **Between the draw for a seat and the repair, nobody answers for the old batches' parts.** The new warden has no
  shares of them yet, and the one that left can give its part but loses nothing if it does not. The repair is the next
  thing the cohort does.
- **A secret that got out is charged to the cohort that holds it.** `t` wardens of a cohort that held it before a move
  could have put it together as well: their old shares still add up to it.
- **Secrecy is argued, not proven.** The tests check the structure the arguments rest on. One independent review, by
  another AI agent, is done and its findings are fixed; no person outside the project has reviewed the engine.
