# Keeping an application's keys with Wardens

Wardens know nothing of applications. An application keeps its rules in its own LEZ program, and that program uses
four calls of the `wardens` program. Nothing is registered first, and Wardens never change for an application.

[`lockbox`](../program/lockbox) is a made-up application that does all of it, end to end: on a sequencer against a
simulated cohort in [the smoke test](../program/smoke/src/main.rs), and against real warden nodes with
[`cohort.py --lockbox`](../module/README.md#a-cohort-on-one-machine).

[The sealed-bid auction](../examples/auction) is one that people can use, with a Basecamp app. It reads its key as the
lockbox does, and it has the secret released to everyone: its recipient is a key whose private half is public.

## The four calls

| Call | Sent by | What it does |
| --- | --- | --- |
| `RequestSecret(Request)` | Anyone; usually the application's program | A cohort generates a new secret `s`. The request fixes its policy for good: the actions that may be taken with it, and its raiser |
| `Message::Read`, to a record's account | Any program | The record answers with LEZ's `StateReply`, holding it as Borsh writes it. A secret's record holds its key `P = s·G` once it is made |
| `RaiseEvent { secret, action, point, payer }` | The secret's raiser alone | The cohort takes the action, once the event is final |
| `ReportMisuse { secret, proof }` | Anyone who holds `s` | Shows that `s` got out without a release: the cohort that holds it pays |

A request's policy:

- `actions`: a set of `release` (`s`, encrypted to the recipient named in the request), `releaseToNamed` (`s`, encrypted
  to a key named in the event), `derive` (`s·H` for a point `H` named in the event; `s` stays secret) and `retire` (the
  shares are deleted).
- `raiser`: an account or a program, the only one whose events count. Without it, the requester is the raiser.
- `recipient`, `value` (what the secret is worth, which sets the bonds behind it), `context` (32 bytes of the
  application's own) and `payer`, who signs the payment of the fee.

A program that calls is known by LEZ's `from`, never by a signature: a program's id is an account, and whoever deployed
it may hold its key. So a program that requests a secret as itself and names no raiser is the only one that can ever
raise its events, and its code is its policy. An auditor reads that code, and checks whether it can be upgraded.

## What the application does

1. It asks for a secret when it needs a key, and keeps the secret's id. The id is known before the transaction, from a
   dry run of the request.
2. Once the secret is active, it reads `P` from the secret's record. `P` is the key's public point: an address, a
   verification key, whatever the application makes of it.
3. When its own rules say so, it raises an event: a release, a derivation, or a retirement. Wardens do not ask why.
4. Whoever receives a release opens it off chain, from the encrypted shares that the wardens put on LEZ, and can show
   any wrong share. A derived value is `s·H`, put together off chain from `t` parts that each carry a proof.

## Misuse

If someone shows `s` while the secret was never released, `t` wardens of its cohort put it together. The proof is a
Schnorr proof of possession under `P`, over a question that names the secret and the one who reports it, so that it
cannot be replayed by anyone else. Every seat that held a share loses what the secret reserves of its bond: half goes to
whoever reported it, the rest to whoever paid for the secret. The cohort closes, and the secret is over.

An application's word is not proof: if it were, any program could take the wardens' bonds. Turning what an application
sees on its side, for example a key that was used where it should not have been, into a proof of possession of `s` is
the application's business.

## The lockbox

Its rules, in [`methods/guest/src/bin/lockbox.rs`](../program/methods/guest/src/bin/lockbox.rs):

- Its owner opens a box for a recipient. The lockbox requests the box's secret as itself, with every action and no
  other raiser, and pays nothing itself: the payer's signature for the fee goes through it.
- Anyone has it read the box's key from Wardens. It keeps the key only if the record is a secret that it requested
  itself, for that box.
- A referee says when a box is due. Then anyone can have it released to its recipient. The referee can instead hand a
  box to another key.
- Its owner can ask for tags `s·H` of points of its choice, and can cancel a box that is not due.

None of that is in Wardens.
