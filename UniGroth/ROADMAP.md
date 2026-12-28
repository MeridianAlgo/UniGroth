# Roadmap

UniGroth is a hardened Groth16 library. The order below is deliberate: installable first, audited second, new features last. Known defects are tracked in [ISSUES.md](../ISSUES.md).

1. **Installable.** Move to the arkworks 0.6 releases on crates.io, test a fresh consumer project in CI, publish the crate.
2. **Smaller.** Remove research stubs from the main crate, or move them to their own crate.
3. **Usable setup.** Import snarkjs `.ptau` files and ship a command-line tool for multi-party ceremonies.
4. **Reviewed.** Fuzz the deserializers and verifiers, then get an external audit of the core.

Not planned until those are done: GPU proving, a zkVM, post-quantum proofs, and logarithmic-size (SnarkPack) aggregation. None of these exist in the code today.
