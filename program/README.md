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

The `devnet` feature adds an instruction that seats a cohort without a draw. **Never deploy it where anything is at
stake.** It is there because the draw's instruction is not written yet.

## Run it on a local sequencer

Build LEZ v0.4.1's sequencer with `--features standalone`, start it, and have a wallet with a funded account in
`LEE_WALLET_HOME_DIR`. Then:

```sh
cargo run --release -p wardens-smoke -- <funded account> [<seats> <threshold> <secrets>]
```

It deploys the `devnet` build, seats a cohort, requests secrets and assigns them by a beacon. The cohort then generates
them three times: with a wrong key in the anchor, which anyone can challenge; with a dealer that cheats one seat, which
that seat challenges; and honestly, after which the secrets are active. It also sends four messages that the program
must refuse. The default is 2 secrets at 3 of 5.

`cycles/` measures single checks without a sequencer. [docs/cycles.md](../docs/cycles.md) has the numbers.
