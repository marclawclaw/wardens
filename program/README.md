# The `wardens` program on LEZ

For LEZ v0.4.1. The rules are in [`wardens-core`](../module/rust-lib/core), which knows nothing of LEZ; the guest in
`methods/guest` only runs them.

- **Root and records.** Each record (a secret, a run, a cohort) is an account of the program's own, at an address derived
  from the record's key. An account can read only itself, so a message to the root carries the records it needs, as
  claims. The root runs the instruction on them and tells each record what was claimed and what to store. A record that
  holds something else fails the transaction, and nothing changes.
- **Finding the claims.** A client runs the instruction first, fetching each record the run asks for
  (`smoke/src/client.rs`).
- **Callers.** An instruction names its caller: an account, which must have signed, or a program, which must have sent
  the message.
- **Time.** A program cannot read it. A message carries `now`, and the transaction is valid only in blocks of the two
  minutes from then.

## Build

```sh
cargo build --release -p wardens-methods     # needs the RISC Zero toolchain (rzup)
```

## Run it on a local sequencer

Build LEZ v0.4.1's sequencer with `--features standalone`, start it, and have a wallet with a funded account in
`LEE_WALLET_HOME_DIR`. Then:

```sh
cargo run --release -p wardens-smoke -- <funded account> [<seats> <threshold> <secrets>]
```

It deploys the program and takes it through all it can do: wardens put up bonds and a cohort is drawn, with one warden
that does not show up; the cohort makes a batch of secrets; one warden answers a summons and another loses its seat for
not answering; a dealer cheats in the next batch, is shown to, and its cohort's secrets go to a new one; that one claims a
wrong key and is shown to. At the end the escrow must hold what the records say. On the way it sends four messages that
the program must refuse. The default is 2 secrets at 3 of 6. It takes some 15 minutes, most of it waiting: the beacon for a
draw or an assignment is at least two minutes younger than what it decides.

`cycles/` measures single checks without a sequencer. [docs/cycles.md](../docs/cycles.md) has the numbers.
