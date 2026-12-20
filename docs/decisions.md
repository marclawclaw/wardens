# Decisions

Choices the design left open, and the few places where the code does more than the design asked. Newest last.

## Threshold engine

### The engine is its own crate, inside the module's

`module/rust-lib/threshold`. The module builder copies only `module/rust-lib`, so a crate elsewhere in the repository
would need a git pin to itself. The LEZ program depends on the same crate by path for its checks, which is why it is
`no_std`, does no I/O and hashes with SHA-256 (RISC Zero accelerates it).

### `frost-core` for types and arithmetic, not for its DKG and refresh

`frost-core` 3.0.0's DKG and refresh need every participant's message and stop at the first bad one. They have no
complaints, no `QUAL`, and a proof of knowledge that does not name the request. The engine takes `frost-core`'s key
packages, public key packages, Lagrange coefficients and repair functions, and does its own dealing. A test signs with
the resulting key packages through `frost-core`, to show that they are ordinary ones.

The version is pinned exactly, because the `internals` feature is outside semver.

### Every ephemeral key is proven

A complaint reveals the Diffie-Hellman point `r·K`, which opens everything encrypted to the recipient under `K`. A
warden could therefore copy an honest warden's `K`, send garbage with it, and have the complaint against it decrypt the
honest share for everyone to see. Each bad contribution would leak one more share of the secret.

So every `K` comes with a Schnorr proof that its sender knows `k`, bound to the operation, cohort, run and sender, and
for a release to the secret too. A contribution without one is refused when it is posted, and the recipient never
complains about it. It costs 64 bytes per message and one proof check on LEZ.

**The `wardens` program must check this proof when a contribution is posted.**

### A release share is checked by its recipient only

Nobody else can tell whether a contribution holds `s_i`: proving it publicly needs a proof about a hash. The design's
complaint covers a wrong one. A public proof is the same work as the dealers' zk proofs and belongs with them.

### A dealer at fault is out for the whole batch

There is one ephemeral key per dealer and run, so a complaint about one secret opens everything that dealer sent the
complaining seat. Keeping the dealer for the batch's other secrets would leave those shares public.

### `QUAL` needs `t` dealers

With fewer, `t - 1` colluders could be all of it and know the secret. The same holds for a refresh: they would know
every update, and old shares would still combine with new ones.

### Runs are numbered

Every message is bound to `(operation, cohort, run)`. Each attempt takes a new run number, so a message from an aborted
run cannot be used in the next. The program hands the numbers out.

### `t` is at least 2, `n` at most 255

With `t = 1` every warden would hold the secret.

## Cohort draw

### The pool is one Merkle sum tree, and its hashes cover both children's sums

A node that committed only to the total would let whoever builds the tree move stake between two siblings from one
proof to the next, and so choose who is drawn.

### The beacon comes after the pool is fixed

A draw uses a root recorded before its beacon value existed. Otherwise a warden that knows the beacon could move stake
until it was drawn. **The `wardens` program must enforce this order.**

### Splitting stake

Splitting stake over several wardens changes nothing about the odds at each candidate, but it does give more seats than
one large warden can take, because a warden takes at most one seat. At best its owner gets what independent draws would
give, which is what the odds for choosing `n` and `t` assume. So "a warden cannot change its draw odds by splitting
stake" holds for each candidate, and for a cohort up to that bound.

## Known limits

- **A dealer can withdraw to influence `P`.** In a Pedersen DKG, the last dealer to speak sees the others' commitments
  and can choose between dealing and not, so it picks among a few public keys. It learns nothing about the secret, and
  `P` is not used as randomness. A commit round before the deals would close it, at the cost of one more message each.
- **A reshare restarts if one dealer fails**, because the constant terms `λ_i·s_i` depend on who deals. With old wardens
  dealing `s_i` and the successor applying `λ_i`, it could drop a bad dealer and go on. That matters most when a cohort
  is at `t + 1` and has one warden to spare. Not done: it departs from the design.
- **Secrecy is argued, not proven.** The tests check the structure the arguments rest on. The engine has had no external
  review.
