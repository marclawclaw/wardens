# Wardens

Wardens hold secrets for applications on LEZ (Logos Execution Zone). When an application asks for a secret, a randomly
selected cohort of wardens generates it together, so that no warden ever knows it. Only its public key is handed out.
The secret is released, encrypted to one recipient, only when an event fixed in advance happens on LEZ. Anyone can
audit each step.

Secrets are Ed25519 scalars. What an application does with one is its own business: wardens watch nothing but LEZ, and
anything specific to an application is in the application's own program, which asks for secrets and says when to release
them. [docs/applications.md](docs/applications.md) says how, with `lockbox`, an example application that does it end to
end, and [`examples/auction`](examples/auction) is a small app that people can use.

**Status: early development. A cohort can form, generate secrets and release them; a warden can leave or be lost and
another takes its seat, and a cohort that closes hands its secrets over to another. No one has audited the code; do not
use it for anything of value.**

| Part | Where | State |
| --- | --- | --- |
| Threshold engine | [`module/rust-lib/threshold`](module/rust-lib/threshold) | DKG, release, derivation, handover, repair, refresh, reshare |
| Program rules | [`module/rust-lib/core`](module/rust-lib/core) | Joining, the stake pool, the beacon, cohort draws, secret requests with their policies and their assignment, DKG anchors and fraud proofs, penalties, summonses, releases and derivations, leaving and replacing wardens, moving secrets within a cohort or to an heir, leaked shares, freeing bonds |
| `wardens` LEZ program | [`program/`](program) | Runs the rules above on a local LEZ v0.4.1 sequencer |
| `lockbox`, an example application | [`program/lockbox`](program/lockbox) | A program that keeps its keys with Wardens, under rules of its own |
| A warden's node | [`module/rust-lib/node`](module/rust-lib/node) | Forms cohorts, generates secrets over Logos Chat, checks in, summons wardens that are silent, recovers lost shares, serves the events of a policy, fills seats, repairs and merges batches, hands secrets over, and audits secrets along their moves |
| `wardens_module`, the Logos Core module | [`module/`](module) | Runs the node on `lez_core` and `chat_module`. 16 wardens served 64 secrets end to end on one machine ([how](module/README.md#a-cohort-on-one-machine)) |
| `wardens_ui`, the Basecamp app | [`ui/`](ui) | Bonds, cohorts and leaving them, secrets and their audits, and releases |
| `auction_ui`, an example Basecamp app | [`examples/auction`](examples/auction) | A sealed-bid auction: nobody can read a bid before closing time, and every bid opens after it. With [its own LEZ program](program/auction) |

## Install the nightly build

`wardens_module`, `wardens_ui` and the example app `auction_ui` are built from `master` every night, for Linux on x86-64,
so using them takes no local build. They are in a catalogue of their own. Add it once, next to the one of Logos, which has
the modules that they need:

```sh
logosctl catalog add https://raw.githubusercontent.com/marclawclaw/wardens/master/logos-repo.json
logosctl package install wardens_ui      # and wardens_module with what it needs; or only wardens_module
logosctl package install auction_ui      # the example app, and its auction_module
logosctl package upgrade wardens_ui      # to a later night's
```

In Basecamp, add the same address in Settings → Repositories, then install φ Wardens, or φ Sealed Auction for the
example. The packages are for a portable `logosctl` or Basecamp, as Logos releases them, not for one built with plain
`nix build`. They are not signed, and Basecamp says so before it installs them.

A nightly's version counts the commits: 0.1.50 is `master` at its 50th.
[Its release](https://github.com/marclawclaw/wardens/releases) names the commit, and
`logosctl package install wardens_ui --version 0.1.50` goes back to it.

## Threshold engine

A secret `s` exists only as shares `s_i`, one per seat of a cohort of `n`, any `t` of which determine it. The engine
does the arithmetic, the proofs and the blame: every message can be checked by anyone or, where it is encrypted,
disputed by its receiver with evidence that anyone can check.

| Operation | Result |
| --- | --- |
| DKG | A new secret nobody knows, its public key `P = s·G` and each seat's public share `Y_i = s_i·G` |
| Release | `t` shares, encrypted to a recipient who alone can open them and get `s` |
| Derivation | `s·H` for a point `H`, without putting `s` together |
| Handover | A seat's share, given to a new warden |
| Repair | A lost seat's share, rebuilt by `t` others for a new warden |
| Refresh | New shares of the same secret; old ones become useless |
| Reshare | The same secret, held by another cohort |

```sh
cd module/rust-lib
cargo test --workspace --exclude wardens_module
```

The tests take a secret through every operation, for cohorts of 4, 16 and 32 at every threshold, with absent seats and
cheating dealers. `WARDENS_TEST_SEED=<number>` tries other random choices.

[Decisions](docs/decisions.md) records the choices made along the way, and what the engine does not protect against.
[Cycles](docs/cycles.md) has what its checks cost on LEZ.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
