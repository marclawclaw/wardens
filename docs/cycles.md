# What the engine's checks cost on LEZ

A LEZ v0.4.1 transaction may use 10,000,000 cycles. These are the threshold engine's checks in the RISC Zero 3.1.0
executor, with RISC Zero's accelerated field arithmetic and SHA-256. `cargo run --release` in
[`program/cycles`](../program/cycles) measures them again; the counts do not depend on the machine.

| Check | 11 of 16 | 22 of 32 |
| --- | ---: | ---: |
| Decode a point | 1,024,740 | 1,024,740 |
| The same without the prime-order check | 60,357 | 60,357 |
| The same, given `Q` with `8·Q` the point | 66,219 | 66,219 |
| Decode a secret's public data (`P` and `n` shares) | 17,545,694 | 34,073,400 |
| Decode a contribution | 1,031,554 | 1,031,554 |
| Check a contribution (proof of its ephemeral key) | 759,712 | 759,056 |
| Judge a release complaint | 2,688,525 | 2,704,749 |
| Check a derived part | 1,575,047 | 1,567,883 |
| Combine `t` derived parts, checks included | 29,612,174 | 59,908,251 |
| Interpolate `P` from `t` public shares | 12,250,329 | 25,061,518 |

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
