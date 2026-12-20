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
| Interpolate `P` from `t` public shares | 12,747,638 | 26,078,759 |
| Check a cohort's draw from a pool of up to 65,536 wardens, decoding included | 969,346 | 1,956,748 |

Challenges to the anchor of a full batch of 64 secrets, reading the records included:

| What is wrong | 11 of 16 | 22 of 32 | Message, 22 of 32 |
| --- | ---: | ---: | ---: |
| A leaf is malformed | 158,061 | 215,641 | 2.2 KB |
| A point is outside the subgroup | 1,182,774 | 1,240,354 | 2.2 KB |
| An ephemeral key is not proven | 909,886 | 922,770 | 0.5 KB |
| A dealer did not sign its deal | 1,051,652 | 1,107,382 | 2.6 KB |
| A constant term is not proven | 951,143 | 1,013,868 | 2.2 KB |
| A sum over the dealers | 2,312,996 | 5,769,123 | 73 KB |
| `P` is not the sum | 118,506 | 144,525 | 1.1 KB |
| A public share | 935,134 | 1,728,607 | 1.5 KB |
| An encrypted share | 4,822,389 | 5,675,787 | 2.8 KB |

## Whole transactions

On a local LEZ v0.4.1 sequencer (`program/smoke`), with every record's account included. A batch is 64 secrets. The
bond rows are at 3 of 5 with a native bond; the others were measured just before bonds were added, which costs each
transaction about 10,000 cycles more.

| Transaction | 11 of 16 | 22 of 32 | Bytes, 22 of 32 |
| --- | ---: | ---: | ---: |
| Request a secret | 171,729 | 171,729 | 1,057 |
| Assign a secret | 117,632 | 117,608 | 1,160 |
| Start a run over a batch | 2,311,453 | 2,369,579 | 23,171 |
| Accept an anchor | 468,895 | 513,476 | 9,691 |
| Challenge a wrong `P` | 387,560 | 460,608 | 8,209 |
| Challenge a wrong encrypted share | 4,420,500 | 5,459,279 | 10,171 |
| Activate a batch | 2,829,261 | 2,903,202 | 25,154 |
| Register as a warden | 885,176 | 885,176 | 1,000 |
| Unbond, then collect | 111,072 | 111,072 | 1,594 |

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
- **Anything wrong in a DKG can be shown in one public transaction,** because the transcript carries sums that split the
  one check that would be too large.
- **A whole cohort is drawn in one public transaction,** with room for the records it creates.
