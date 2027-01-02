# wardens_module

A warden as a [Logos Core](https://github.com/logos-co) module. It runs the node in [`rust-lib/node`](rust-lib/node) on
two other modules: `lez_core`, which holds the warden's LEZ account, and `chat_module`, over which the wardens of a cohort
talk to each other.

## Use

Open a wallet in `lez_core`, then:

```sh
logosctl module load wardens_module
logosctl call wardens_module configure 'str:{"program": "<hex>", "account": "<hex>"}'
logosctl call wardens_module status
logosctl call wardens_module register_warden str:3000000
logosctl call wardens_module job 1
```

`program` is the `wardens` program on LEZ, and `account` is an account of the wallet with funds for the bond and fees. The
node starts once it is configured, and again whenever the module is loaded while a wallet is open.

Every method answers with JSON: `{ "ok": true, "result": … }` or `{ "ok": false, "error": … }`. What takes a transaction
is a job, and `job` says how it went. [`rust-lib/src/glue.rs`](rust-lib/src/glue.rs) describes each method.

### Releases

```sh
logosctl call wardens_module raise_event 'str:{"secret": "<hex>", "action": "release"}'
logosctl call wardens_module open_release str:<secret> str: str:/path/to/new/file
```

`action` is one that the secret's policy allows. The program accepts it only from the secret's raiser. The
wardens give their shares once the event is final, by default ten minutes later. This account pays them `event_fee` each.

A `derive` event takes a `point` as well. Once it is over, `event` has its value under `derived`: the secret times the point.

`open_release` is for the recipient: a secret can be opened here if it was requested for the `recipient_key` in `status`.
It writes the secret to a new file and never shows it. If a share is wrong, it says whose. That takes a dossier as the
second argument, and then `dispute_release` shows it to the program, which makes that share public.

### Audits

```sh
logosctl call wardens_module save_dossier str:<secret> str:/path/to/dossier   # a warden of its cohort
logosctl call wardens_module audit str:<secret> str:/path/to/dossier          # anyone
```

Without a dossier an audit checks what LEZ alone can tell. Nothing in a dossier is secret.

**Keep the module's directory.** It has the warden's share key. Without the key its shares are lost, it cannot answer when
it is summoned, and it pays a fine for each seat.

## Build

```sh
nix build .#lgx        # a package for a logosctl built with Nix
```

The libraries build and test without Logos Core:

```sh
cd rust-lib
cargo test --workspace --exclude wardens_module
cargo test -p wardens_module --no-default-features
```

Cargo wants to see the module's optional dependency even when it is not used, so first put it where the module builder
does:

```sh
git clone https://github.com/logos-co/logos-rust-sdk logos-rust-sdk-src
```

## A cohort on one machine

[`e2e/cohort.py`](e2e/cohort.py) starts a whole network on this machine: LEZ's standalone sequencer, a delivery node, a
contact registry for Logos Chat, and a Logos Core daemon for each warden. The wardens register, a cohort is drawn and
generates a batch of secrets. Then one of them restarts and is let back in. At last a value is derived from one secret, the
secret is released and opened, and two others audit it.

```sh
nix build github:logos-co/logos-logoscore-cli/0.4.0#ctl -o logoscore
CHAT=github:logos-co/logos-chat-module/v0.4.1
nix build .#lgx -o lgx-wardens
nix build $CHAT#lgx -o lgx-chat
nix build $CHAT#delivery_module-lgx -o lgx-delivery
nix build $CHAT#rln_module-lgx -o lgx-rln
nix build $CHAT#rln_lez_module-lgx -o lgx-rln-lez
nix build $CHAT#membership_allocation_client_module-lgx -o lgx-allocation
nix build github:logos-blockchain/logos-execution-zone-module/5abb440364b73549b4c1787f6a3affd9f654f629#lgx -o lgx-lez
(cd ../program && cargo build --release -p wardens-smoke)

e2e/cohort.py --dir /tmp/cohort --lez <LEZ v0.4.1, built as ../program/README.md says> \
    --logosctl logoscore/bin/logosctl --devnet ../program/target/release/wardens-devnet lgx-*/*.lgx
```

`--seats 4 --threshold 2 --secrets 2` is a small one.

With `--lockbox ../program/target/release/lockbox-demo`, no warden requests the secrets: they are the boxes of
[`lockbox`](../docs/applications.md), an example application with a program of its own, which `lockbox-demo` deploys and
uses. At 2 of 4 with 3 boxes, the wardens made the boxes' keys, and the lockbox read them from the `wardens` program. Its
owner had the wardens compute a tag, its referee said a box was due and the wardens released it to the recipient, a
warden, which opened it; the referee handed another box to a key of the demo's, which opened it, and the owner cancelled
the last one. The audits passed. At 11 of 16 with 64 boxes, the 64 keys were active 684 seconds after the boxes were
opened, in two runs, and the rest went as at 2 of 4. Neither the wardens nor their modules know anything of the lockbox.

By default it is 16 wardens, any 11 of which hold a secret, and 64 secrets. On one machine with 16 cores, with a delivery
node for every 8 wardens, all 64 were active 497 seconds after they were requested, in two runs of 22 and 42, and the
nodes took 5 GB together. A restarted warden was let back into its group, two wardens' audits passed, a derived value had
its 11 parts, and the recipient opened the released secret from what is on LEZ.

`--auction ../program/target/release/auction-deploy` puts the program of [the sealed-bid auction](../examples/auction)
there as well. With `--guests 3 --keep`, three people can then use its app: `guest-<i>/guest.json` has the wallet to open
and what to enter under Settings.
