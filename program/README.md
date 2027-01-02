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

Build LEZ v0.4.1's sequencer and wallet in a checkout of its tag (its programs come prebuilt):

```sh
RISC0_SKIP_BUILD=1 cargo build --release -p sequencer_service -p wallet --features sequencer_service/standalone
```

Then `smoke/local.sh` starts a new sequencer, funds a wallet from its genesis and runs the test:

```sh
cargo build --release -p wardens-smoke
smoke/local.sh <LEZ checkout> target/release/wardens-smoke [<seats> <threshold> <secrets>]
```

With a sequencer and a wallet of your own, run `wardens-smoke <funded account> [<seats> <threshold> <secrets>]` with
`LEE_WALLET_HOME_DIR` set. CI's Smoke workflow runs it every night, and on demand with other sizes.

It deploys the program and takes it through all it can do, as its first lines say: wardens put up bonds and a cohort is
drawn, it makes secrets, releases and derives from them, and an application's program keeps keys with it; wardens cheat
or go missing and are shown to, cohorts close and hand their secrets over, a warden leaves and is replaced, and a secret
that got out costs its cohort. At the end the escrow must hold what the records say. On the way it sends messages that
the program must refuse. The default is 2 secrets at 3 of 6. It takes some 15 minutes, most of it waiting: the beacon for a
draw or an assignment is at least two minutes younger than what it decides.

## `lockbox`, an example application

`lockbox/` and `methods/guest/src/bin/lockbox.rs` are a program of another application, which keeps its keys with Wardens
under rules of its own. It is built with the `wardens` program, but Wardens know nothing of it.
[docs/applications.md](../docs/applications.md) says what it does, and how any application does the same.
`lockbox-demo` has its users use it against real wardens (see [`module/README.md`](../module/README.md)).

`auction/` and `methods/guest/src/bin/auction.rs` are another: the program of [a sealed-bid
auction](../examples/auction). `auction-deploy` deploys it.

`cycles/` measures single checks without a sequencer. [docs/cycles.md](../docs/cycles.md) has the numbers.
