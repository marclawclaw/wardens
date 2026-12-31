# sealed_letter_ui

An example [Basecamp](https://github.com/logos-co/logos-basecamp) app that keeps its keys with Wardens. A writer seals a
letter for a reader, and names a keeper. Nobody can read the letter until the keeper lets the reader open it: not the
reader, not the keeper, and none of the wardens. The writer need not be there by then, so the letter can be a will, and
its keeper the executor.

It is a toy, and no one has audited it. Do not put anything in a letter that matters.

## Use

It uses the program and the account in the settings of the [Wardens app](../../ui), so set that up first.

1. **Read:** the reader gives the writer the reader key.
2. **Keep:** the keeper gives the writer the account.
3. **Write:** the writer enters both and gets a key for the letter, which takes the wardens some minutes. The writer
   then writes the letter, seals it, and gives the sealed text to the reader in any way.
4. **Keep:** when the time has come, the keeper lets the reader open it.
5. **Read:** the reader pastes the sealed text, and opens it once enough wardens have given their shares.

One person can be all three.

## How it uses Wardens

The app has no program of its own on LEZ, and keeps nothing itself. It calls `wardens_module`:

| Step | Call |
| --- | --- |
| Get a key | `request_secret`, with `release` as the only action, the reader's key as the recipient and the keeper's account as the raiser. The `context` starts with `sealed-letter`, by which the app finds its letters |
| Seal | `secret`, for the public key `P = s·G`. The app encrypts the letter to it ([`src/envelope.cpp`](src/envelope.cpp)) |
| Let it open | `raise_event`, which LEZ takes only from the keeper. The wardens encrypt their shares to the reader |
| Open | `open_release`, which puts `s` together from the shares. The app decrypts the letter with `s`, and deletes the file that had it |

## What it does not do

- The keeper decides alone, and pays for the release. A rule such as a date or a vote takes a program on LEZ, as
  [docs/applications.md](../../docs/applications.md) says.
- `t` wardens of the cohort who break the rules together can put the key together. The bonds of the cohort make that cost
  them, up to what the letter is said to be worth. Here that is always next to nothing.
- A letter does not say who wrote it.
- The app lists the letters among the latest 50 requests to the program. A sealed letter opens however old it is.

## Build

```sh
nix build .#lgx                                                    # with the module on GitHub
nix build .#lgx --override-input wardens_module path:../../module  # with the one in this repository
nix run . --override-input wardens_module path:../../module        # in Basecamp
```

## Test

[`tests/run.sh`](tests/run.sh) tests the encryption, lints the view, and runs it on a stand-in for its backend. It takes a
C++ compiler, `pkg-config` and libsodium, and the QML of the [design system](https://github.com/logos-co/logos-design-system),
at the revision that Basecamp has:

```sh
sudo dnf install gcc-c++ pkgconf-pkg-config libsodium-devel qt6-qtdeclarative-devel qt6-qtsvg   # on Fedora
tests/run.sh <logos-design-system>/src/qml
```
