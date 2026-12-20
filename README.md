# Wardens

Wardens hold secrets for applications on LEZ (Logos Execution Zone). When an application asks for a secret, a randomly
selected cohort of wardens generates it together, so that no warden ever knows it. Only its public key is handed out.
The secret is released, encrypted to one recipient, only when an event fixed in advance happens on LEZ. Anyone can
audit each step.

Secrets are Ed25519 scalars. What an application does with one is its own business: wardens watch nothing but LEZ, and
anything specific to an application is an extension.

**Status: early development. Only the threshold engine and part of the LEZ program exist. Nothing is audited; do not use it for anything of
value.**

| Part | Where | State |
| --- | --- | --- |
| Threshold engine | [`module/rust-lib/threshold`](module/rust-lib/threshold) | DKG, release, derivation, handover, repair, refresh, reshare |
| Program rules | [`module/rust-lib/core`](module/rust-lib/core) | Started: the stake pool, the cohort draw, extensions, the beacon, secret requests and their assignment, DKG anchors and fraud proofs, registration and bonds |
| `wardens` LEZ program | [`program/`](program) | Runs the rules above on a local LEZ v0.4.1 sequencer. Cohorts are seated without a draw, so for devnets only |
| `wardens_module`, the Logos Core module | `module/` | To do |
| `wardens_ui`, the Basecamp app | `ui/` | To do |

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
cargo test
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
