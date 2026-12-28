# Post-quantum status

**UniGroth has no post-quantum security.** Groth16 relies on pairings, which a large quantum computer would break.

The experimental `pq_inner` module does not change that. It is a SHA-256 commitment scaffold whose schemes are named after systems they do not implement:

- There is no Reed-Solomon encoding, FRI, sumcheck or recursion behind the names "Binius", "Plonky3" and "Hybrid".
- Anyone can build an accepted "proof" for any statement (`UniGroth/tests/experimental.rs`).
- No Groth16 circuit wraps its output, so "Hybrid" is not a Groth16 proof and nothing can be verified on-chain.

Do not use it to protect anything.

## What real support would take

1. A sound hash-based inner proof system, preferably an existing audited one rather than a new implementation.
2. A hash-based outer proof as well. Wrapping the inner proof in Groth16 keeps it small but brings the pairing assumption back.

This is not planned; see the [roadmap](../UniGroth/ROADMAP.md).

References: [Binius](https://eprint.iacr.org/2023/1784), [Plonky3](https://github.com/Plonky3/Plonky3), [NIST post-quantum standards](https://csrc.nist.gov/projects/post-quantum-cryptography).
