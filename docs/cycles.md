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
| Take a summons from a full list of 2,048, on top of answering it | 1,514,976 | 1,514,976 |
| Open the 8 bids of an auction, [an example application](../examples/auction) | 5,908,919 | 5,879,015 |

Challenges to the anchor of a full batch of 64 secrets, reading the records included:

| What is wrong | 11 of 16 | 22 of 32 | Message, 22 of 32 |
| --- | ---: | ---: | ---: |
| A leaf is malformed | 158,061 | 215,641 | 2.3 KB |
| A point is outside the subgroup | 1,182,774 | 1,240,354 | 2.3 KB |
| An ephemeral key is not proven | 909,886 | 922,770 | 0.5 KB |
| A dealer did not sign its deal | 1,051,652 | 1,107,382 | 2.8 KB |
| A constant term is not proven | 951,143 | 1,013,868 | 2.3 KB |
| A sum over the dealers | 2,312,996 | 5,769,123 | 73 KB |
| `P` is not the sum | 118,506 | 144,525 | 1.1 KB |
| A public share | 935,134 | 1,728,607 | 1.5 KB |
| An encrypted share | 4,822,389 | 5,675,787 | 2.8 KB |

## Whole transactions

On a local LEZ v0.4.1 sequencer (`program/smoke`), with every record's account included, a native bond and batches of 64
secrets. Each is the largest of its kind in the run. With a bond in a token of `lez-programs`, a transaction that moves it
costs some 65,000 to 90,000 cycles more.

| Transaction | 11 of 16 | 22 of 32 | Bytes, 22 of 32 |
| --- | ---: | ---: | ---: |
| Register as a warden | 1,050,294 | 1,055,856 | 2,220 |
| Add to a bond | 215,785 | 215,785 | 1,896 |
| Ask for a bond back | 205,282 | 205,282 | 1,766 |
| Collect it | 82,451 | 82,451 | 940 |
| Rejoin after being away | 203,070 | 203,146 | 1,897 |
| Start a draw | 96,606 | 96,606 | 830 |
| Post a beacon value | 79,666 | 79,666 | 794 |
| Post the draw | 2,044,791 | 4,678,460 | 32,989 |
| Say READY | 129,813 | 183,875 | 3,663 |
| Form the cohort | 2,754,764 | 5,394,734 | 38,595 |
| Request a secret | 194,466 | 194,466 | 1,219 |
| Assign a secret | 233,119 | 285,911 | 4,084 |
| Find no cohort with room | 144,621 | 144,621 | 1,259 |
| Take a secret back from a closed cohort | 279,136 | 332,906 | 5,939 |
| Start a run over a batch | 2,789,606 | 2,863,382 | 24,337 |
| Accept an anchor | 484,171 | 534,075 | 10,275 |
| Activate a batch | 2,956,298 | 3,052,709 | 26,893 |
| Challenge a wrong `P` | 403,169 | 498,991 | 8,990 |
| Challenge a wrong encrypted share | 5,245,502 | 6,330,585 | 10,949 |
| Summon a warden over four secrets | 283,543 | 337,313 | 5,034 |
| Answer it | 2,773,235 | 2,830,360 | 11,259 |
| Take the seat of one that did not answer | 346,863 | 420,444 | 4,853 |

### Lifecycle

The same run then hands a closed cohort's 63 remaining secrets over to an heir, first in a move whose dealers do not deal
their shares, which closes the heir that accepted it, then to the next heir. A share of the old batch gets out, a warden
leaves the heir, another is drawn for its seat, and the cohort deals the 63 secrets anew.

| Transaction | 11 of 16 | 22 of 32 | Bytes, 22 of 32 |
| --- | ---: | ---: | ---: |
| Leave a cohort | 142,439 | 226,243 | 3,937 |
| Start the draw for a seat | 170,038 | 230,844 | 3,925 |
| Post the draw for a seat | 476,119 | 645,842 | 6,885 |
| Say READY for a seat | 149,017 | 207,536 | 4,228 |
| Start a move of 63 secrets | 2,896,027 | 3,059,195 | 33,058 |
| Accept a move's anchor | 644,146 | 720,545 | 13,311 |
| Activate a move of 63 secrets | 3,633,618 | 3,822,394 | 37,701 |
| Challenge a dealer that did not deal its share | 3,317,620 | 5,354,602 | 19,972 |
| Have a closed cohort wait for an heir | 286,690 | 431,623 | 7,176 |
| Find the heir | 392,468 | 538,526 | 7,573 |
| Take a closed cohort off the list | 166,235 | 224,654 | 3,932 |
| Show a share that got out | 1,945,791 | 2,027,379 | 9,366 |
| Ask for a seat's bond back | 158,466 | 238,498 | 4,864 |
| Take it back | 363,188 | 415,898 | 5,247 |

The largest is the challenge, for the same reason as the wrong encrypted share: it decodes and checks points.

A wrong sum was not sent to a sequencer. Its check is the largest above, 5.8M cycles, and the records around it cost some
0.4M to 0.7M more, as for the other challenges.

### An application's program, and misuse

At 3 of 6 (the smoke test's default). A call through `lockbox`, the example application, costs what the call costs when
sent straight, and some 30K to 60K cycles for the lockbox's own state.

| Transaction | Cycles |
| --- | ---: |
| Request a secret, straight | 199,465 |
| Open a box, which requests one through the lockbox | 226,084 |
| Read a box's key from Wardens (`Message::Read`) | 59,840 |
| Raise a release, straight | 178,432 |
| Release a box through the lockbox | 213,903 |
| Ask for a tag (a derivation) through the lockbox | 285,943 |
| Hand a box to another key | 285,843 |
| Cancel a box (retire its secret) | 303,380 |
| Show a secret that got out (`ReportMisuse`) | 1,623,304 |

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
- **A whole cohort is drawn in one public transaction, and formed in another.** Forming it changes every warden's place in
  the pool, the most expensive step for a cohort of 32 after a challenge.
