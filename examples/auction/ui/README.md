# auction_ui

An example [Basecamp](https://github.com/logos-co/logos-basecamp) app that shows what keys held by Wardens are good for:
a sealed-bid auction. Nobody can read a bid before closing time, not even the seller. After it, every bid opens, whether
its bidder likes it or not.

It is a toy, and no one has audited it. No money moves: a bid is only a number.

## Use

1. **Settings:** enter the auction program, and an account of the wallet that is open in the LEZ wallet app. Everyone who
   takes part uses the same program.
2. **Sell:** the seller says what is for sale, the reserve, and for how many minutes bids are taken. The wardens then make
   the auction's key, which takes them some minutes.
3. **Auctions:** once the key is ready, anyone starts the bidding, and the time starts to run.
4. Bidders enter an amount. It is sealed on their own machine before it is sent. Another bid of the same account takes
   the place of its earlier one.
5. After closing time, anyone has the wardens release the key, and pays their fee.
6. Once enough wardens have given their shares, anyone opens the bids. The program on LEZ works out the winner: the highest
   bid that reaches the reserve, and of equal ones the earliest.

One person can be all of them.

## How it works

The app talks to [`auction_module`](..) only. The module seals the bids, and talks to the auction program on LEZ. The
backend ([`src/auction_ui_backend.cpp`](src/auction_ui_backend.cpp)) relays between it and the view. The app shows no
amount before the auction is over, and it has none to show.

## What it does not do

- It takes no deposit, so a winner can walk away.
- It does not hide who bids, nor how many do.
- As many wardens of the cohort as it takes to release a key can also read the bids early, if they break the rules
  together. Their bonds make that cost them.

## Build

```sh
nix build .#lgx
nix run .          # in Basecamp
```

## Test

[`tests/run.sh`](tests/run.sh) lints the view and runs it on a stand-in for its backend. It takes the QML of the
[design system](https://github.com/logos-co/logos-design-system), at the revision that Basecamp has:

```sh
sudo dnf install qt6-qtdeclarative-devel qt6-qtsvg   # on Fedora
tests/run.sh <logos-design-system>/src/qml
```
