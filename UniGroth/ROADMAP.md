# Roadmap

UniGroth is a hardened Groth16 library. The order below is deliberate: installable first, audited second, new features last. Known defects are tracked in [GitHub issues](https://github.com/MeridianAlgo/UniGroth/issues).

1. **Installable.** Done in v0.10.0, except publishing to crates.io.
2. **Smaller.** Keep only modules that do what they say.
3. **Usable setup.** The `.ptau` import and ceremony tool shipped in v0.10.0 and work with any BN254 circuit since v0.11.0. Next: run a real ceremony with independent people.
4. **Reviewed.** Fuzzing runs in CI. Next: an external audit of the core.

Not planned until those are done: GPU proving, a zkVM, post-quantum proofs, and logarithmic-size (SnarkPack) aggregation. None of these exist in the code today.
