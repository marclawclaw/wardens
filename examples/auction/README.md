# A sealed-bid auction

An example application of Wardens, in three parts. Bids are encrypted to a key that the wardens hold and nobody else
has. The seller cannot read one before closing time, and a bidder who does not like how it went cannot keep theirs
closed.

| Part | Where | What it does |
| --- | --- | --- |
| `auction`, a LEZ program | [`program/auction`](../../program/auction) | Keeps the auctions and their sealed bids, asks Wardens for their keys, has them released at closing time, opens the bids and works out the winner |
| `auction_module`, a Logos Core module | here | Seals bids on the bidder's machine, and talks to the program through `lez_core` |
| `auction_ui`, a Basecamp app | [`ui/`](ui) | What people use: [how](ui/README.md#use) |

It is a toy, and no one has audited it. No money moves: a bid is only a number.

## Why it takes Wardens

Someone has to be able to open the bids after closing time, and nobody may before it. A seller with the key could look
early. Bidders with their own keys could refuse to open. Here the key is made by a cohort of wardens, and only the auction
program can have it released. The program does so only once closing time has passed, whoever asks.

1. **Open.** The program requests a secret from Wardens as itself and names no raiser, so nobody else can ever have it
   released. Its only action is a release.
2. **Start.** Once the key is made, the program reads it from Wardens' record, and the time starts to run.
3. **Bid.** A bid is the amount, encrypted to the key, and bound to the auction and the bidder: a copy of another's bid
   does not open. LEZ takes the transaction only in a block before closing time.
4. **Close.** After closing time, anyone has the program raise the release, and pays for it.
5. **Settle.** The release is to everyone: its recipient is a key whose private half is 8. Anyone puts the secret
   together from the wardens' shares and hands it to the program. The program checks it against the key, opens all bids
   in the same transaction, and keeps the amounts and the winner.

The highest bid that reaches the reserve wins, at its own price. Of equal ones, the earliest wins. An auction takes 8 bids,
each bidder's last one, because one transaction opens them all. 8 take [5.9 of the 10 million
cycles](../../docs/cycles.md) that it may use.

## Build and test

```sh
nix build .#lgx        # auction_module
nix build ./ui#lgx     # auction_ui
```

The tests need the Logos Core SDK's source next to this directory, but do not use it:

```sh
git clone https://github.com/logos-co/logos-rust-sdk ../logos-rust-sdk-src
cargo test --no-default-features
(cd ../../program && cargo test -p auction)
```

[`cohort.py --auction`](../../module/README.md#a-cohort-on-one-machine) deploys the program on a network of its own, on
one machine, for the app to use.
