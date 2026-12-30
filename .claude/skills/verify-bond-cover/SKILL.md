---
name: verify-bond-cover
description: Model-check that wardens' bonds cover the secrets they hold, whatever order instructions come in. Use before and after changing how a cohort, seat, run, secret, reservation or bond changes state in module/rust-lib/core/src (anchor, cohort, formation, lifecycle, program, release, summons), and to judge whether such a change is safe.
---

# Verify the bond cover

**The promise.** While a secret is active, every warden that has a share of it has enough bond left in its seat to pay for
it, together with every other active secret it has a share of.

**The harm if it breaks.** `t` wardens can put a secret together for less than it is worth, and whoever paid for it gets
less than the program promises when that is shown.

`cover.tla` is a TLA+ model of the instructions that change bonds, reservations, runs and secrets. TLC goes through every
order in which they can come, for a few cohorts, seats and secrets. The Rust tests go through the orders someone wrote.

## Does a change touch it?

Yes, if it changes what one of these reads, checks or writes, or adds an instruction that writes the same fields
(`Warden.bond`, `standing` or `from`, `Cohort.phase`, `held`, `batches`, `busy`, `heirs`, `waiting` or `former`,
`Capacity.free`, `Secret.state`).

| File in `module/rust-lib/core/src` | Functions | In `cover.tla` |
| --- | --- | --- |
| `cohort.rs` | `holder`, `exclude`, `uncover`, `charge`, `settled`, `lose`, `tidy` | `Holder`, `Exclude`, `Uncover`, `Charge`, `Settled`, `LoseSeat`, `Needed` |
| `program.rs` | `assign` and `draw_cohort`, `reassign`, `unlist`, `retire_cohort` | `Assign`, `MayTake`, `Reassign`, `RetireCohort` |
| `anchor.rs` | `start_run`, `start_move`, `needed`, `finish`, `expire`, `activate`, `challenge` | `StartRun`, `StartMoveWithin`, `StartHandover`, `MoveNeeded`, `Finish`, `Expire`, `Activate`, `ChallengeDealer`, `ChallengeAccepted` |
| `release.rs` | `raise`, `free`, `complain`, `complete`, `miss` | `RaiseRelease`, `Retire`, `Free`, `Complain`, `Complete`, `LoseSeat` |
| `lifecycle.rs` | `leave`, `succeed`, `find_heir`, `take_bond`, `report_misuse`, `leak` | `Replace`, `Succeed`, `FindHeir`, `TakeBond`, `TakeFormerBond`, `ReportMisuse`, `Leak` |
| `formation.rs` | `check_replaceable`, `replace` | `Replace` |
| `summons.rs` | `lose_seat`, `take_seat` | `LoseSeat` |

Sync commit: `8d1e49bd017f46f04a8ddee81f796d8cf048c69a`

Write it in full: after a squash merge, `check.sh` fetches it from GitHub by that name. It is the last commit at which someone confirmed that `cover.tla` describes these functions.

## Run it

From the repository's root, with Java 11 or later (`sudo dnf install java-latest-openjdk-headless` on Fedora). The first
run downloads TLC 1.7.4 and checks its checksum.

```sh
.claude/skills/verify-bond-cover/check.sh          # about a minute
.claude/skills/verify-bond-cover/check.sh breaks   # after a change to cover.tla: seconds
.claude/skills/verify-bond-cover/check.sh deep     # three secrets: a few minutes
```

`check.sh` first shows what changed in the covered files since the sync commit, uncommitted changes included. **TLC reads
`cover.tla`, not the Rust code.** So a pass says nothing about a change that it shows until you have worked through the next
section.

| Exit | Meaning |
| --- | --- |
| 0 | Everything holds. This is the expected result at the sync commit |
| 1 | Something breaks |
| 2 | It could not run |
| 4 | Nothing breaks in the model, but covered code has changed since the sync commit. The result counts once the model describes the changes |

## When covered code has changed

1. For each change shown, find the action in the table and make it say what the code now does. Write it from the code,
   before you run anything. One instruction is one action: LEZ runs it whole or not at all. A new instruction is a new
   action, and goes into `Next`.
2. If the change adds or drops a check, do the same. A check that this promise rests on is written `Has("name") => ...`, so
   that `check.sh breaks` can leave it out and show that the model notices.
3. Run `check.sh`, then `check.sh breaks`. Each rule left out must break something.
4. If it breaks, see the next section. If it does not, set the sync commit above to the commit that has the change, and update
   the table. Move the sync commit only when you have confirmed that every function in the table is as the model says.

Do not change `Covered`, `RoomAddsUp` or `CountsAddUp` to make a run pass. They change only if the program's promise does, on
purpose, and `docs/decisions.md` says so.

## When it breaks

`check.sh` names what broke and the instructions that lead there, the shortest way. To read it in plain words, use the
`/statechart` skill of the pstack plugin on `cover.tla` with the configuration that broke (`handover.cfg`, `tight.cfg` or
`replacement.cfg`).

- `Covered`: a warden has a share of an active secret and not the bond for it. The promise itself.
- `RoomAddsUp`: an open cohort's free room and its reservations do not add up to a seat's bond, so room is promised twice or
  lost.
- `CountsAddUp`: `Cohort.held` or a batch's counts are not what the secrets say. A later instruction frees a bond too early, or
  fails with `Error::Corrupt` for good.

Then decide which it is, by replaying the steps in the code. Write them as a test in
`module/rust-lib/core/src/lifecycle/tests.rs`, one call per step. Its `World` has a helper for most of them, and
`a_run_makes_nothing_once_a_seat_is_excluded` is an example with a complaint. Run it with `cargo test -p wardens-core` in `module/rust-lib`, set up as
`.github/workflows/ci.yml` does.

- **A step fails in the code**, with `WrongState` or another error: the model allows what the code does not. Correct the action.
- **Every step goes through**: it is a bug. Report the steps, and what the wardens' bonds are at the end. Do not change the
  model.

## What a pass covers

Every order of instructions, within these bounds, where each secret reserves one unit of each seat's bond:

| Configuration | Cohorts | Seats | Secrets | Seat's bond | Runs per cohort | Seats filled again |
| --- | --- | --- | --- | --- | --- | --- |
| `handover.cfg` | 2 | 2 | 2 | 2 | 2 | 0 |
| `tight.cfg` | 2 | 2 | 2 | 1 | 2 | 0 |
| `replacement.cfg` | 1 | 2 | 2 | 2 | 4 | 2 |
| `check.sh deep` | 2 | 2 | 3 | 2 | 2 | 0 |

The model allows more than the code where that is simpler. These cannot hide a break:

- **Time.** What the code allows after a while may happen at once, and either way at a deadline.
- **Thresholds.** `t`, `quorum` and the closing of a cohort that has too few seats are free choices.
- **Draws.** Any open cohort with room may be drawn.
- **Merged steps.** Dealing and anchored are one stage of a run, a warden asks to leave and is replaced in one step, and
  `take_bond` pays at once.

Left out, so a pass says nothing about them:

- **Two promises the program does not make.** `leak` takes a warden's whole bond, so its cover for the secrets active then is gone
  on purpose. Once a release is raised, nobody answers for that secret.
- **Cryptography.** That a proof, a share or a transcript is what it claims to be.
- **Amounts.** Rounding in `reservation`, reservations of different sizes, overflow, who is paid what, fees and fines.
- **Bonds outside of a seat**: `bond.rs`, the pool, forming a cohort, and the freeze during a draw.
- **Derivations.** Their events only keep a batch, and with it a former warden's bond, for longer.
- **The caps** `MAX_BATCHES` and `MAX_HEIRS`, more than two cohorts in a chain of heirs, and whether anything ever gets done.
- **The node** in `module/rust-lib/node`, and LEZ itself.
