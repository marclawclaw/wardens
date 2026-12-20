# What the engine's checks cost on LEZ

A LEZ v0.4.1 transaction may use 10,000,000 cycles. These are the threshold engine's checks, and the cohort draw's, in the RISC Zero 3.1.0
executor, with RISC Zero's accelerated field arithmetic and SHA-256. `cargo run --release` in
[`program/cycles`](../program/cycles) measures them again; the counts depend on the build, not on the machine.

| Check | 11 of 16 | 22 of 32 |
| --- | ---: | ---: |
| Decode a point | 1,024,737 | 1,024,737 |
| The same without the prime-order check | 60,357 | 60,357 |
| The same, given `Q` with `8·Q` the point | 66,219 | 66,219 |
| Decode a secret's public data (`P` and `n` shares) | 17,545,912 | 34,073,912 |
| Decode a contribution | 1,031,617 | 1,031,617 |
| Check a contribution (proof of its ephemeral key) | 759,813 | 759,157 |
| Judge a release complaint | 2,688,875 | 2,705,099 |
| Check a derived part | 1,575,168 | 1,568,004 |
| Combine `t` derived parts, checks included | 29,613,641 | 59,911,190 |
| Interpolate `P` from `t` public shares | 12,250,284 | 25,061,406 |
| Check a cohort's draw from a pool of up to 65,536 wardens, decoding included | 965,770 | 1,949,514 |

## What follows for the `wardens` program

- **The prime-order check is the largest cost, and avoidable.** Decoding multiplies by the group order, which costs more
  than verifying a proof. If the sender also gives `Q = P/8`, the program computes `8·Q`, which is in the prime-order
  subgroup whatever `Q` is, and compares. That is 15 times cheaper. Messages to the program should carry `Q`. Points the
  program stored itself need neither.
- **The program never loads all of a secret's public shares.** It keeps their Merkle root and opens the one it needs.
- **Posting a contribution fits a public transaction:** about 0.8M cycles with the cheap decoding. So does a release
  complaint, at under 3M.
- **Combining a derived value does not**, even without checking the parts: `t` multiplications by Lagrange coefficients
  are 12M cycles at 11 of 16. It belongs in a private transaction, where the sender proves the arithmetic. The same goes
  for checking that public shares interpolate to `P`.
- **A whole cohort is drawn in one public transaction,** with room for the records it creates.
