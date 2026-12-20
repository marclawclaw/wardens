# wardens_ui

The [Basecamp](https://github.com/logos-co/logos-basecamp) app of [`wardens_module`](../module):

- **Warden:** its bond, its cohorts, and what its node did.
- **Secrets:** the latest requests, and for each secret its cohort, public key, policy and events. Anyone can audit one.
- **Release:** raises an event of a secret's policy, and opens a secret that was released to this node, into a file.
- **Settings:** the program and account, and the node's keys.

The backend ([`src/wardens_ui_backend.cpp`](src/wardens_ui_backend.cpp)) only relays to `wardens_module`. The app never has
a secret: the module writes it to a file.

## Build

```sh
nix build .#lgx                                                 # with the module on GitHub
nix build .#lgx --override-input wardens_module path:../module  # with the one next to it
nix run . --override-input wardens_module path:../module        # in Basecamp
```

## Test

[`tests/run.sh`](tests/run.sh) lints the view and runs it on a stand-in for its backend. It takes the QML of the
[design system](https://github.com/logos-co/logos-design-system), at the revision that Basecamp has:

```sh
tests/run.sh <logos-design-system>/src/qml
```
