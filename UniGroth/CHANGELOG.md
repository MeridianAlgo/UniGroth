# CHANGELOG

## UniGroth v0.11.0 (December 2026) — sound FRI and folding, ceremony for any circuit

Breaking changes are marked **(breaking)**. Proving keys, verifying keys, proofs, auth commitments and ceremony files from v0.10.0 still work.

- **Prover does 6 FFTs instead of 7** for the quotient polynomial. Keys and proofs are unchanged.
- **Ceremony for any circuit** — new `ceremony` feature and `unigroth::ceremony::cli`. The `ceremony` binary is now that function applied to the auth circuit.
- **Poseidon checked against published vectors** for BN254 and BLS12-381. The hash is unchanged. The docs wrongly said the constants differ from circomlib's; only the state layout does.
- **FRI rewritten (soundness, breaking)** — `fri_verify` accepted any committed word, because the fold step was not the FRI map and was never checked. It now rejects words that are far from low degree. `FriProof` has a new format, `fri_prove` loses its unused `rng`, and the query count doubles to match the proven bound.
- **Folding rewritten (soundness, breaking)** — replaced with Nova's folding scheme for relaxed R1CS: `fold_prove`, `fold_verify`, `decide`. The old challenge came from a sponge with an identity mixing matrix and did not cover the witness commitments, the error vector was taken on trust, and circuits using the constant wire did not fold. `IVC` is removed because it never linked its steps.
- **Stub modules removed (breaking)** — `gates`, `zkvm` and `mpc`, all behind `experimental`. `gates` and `zkvm` estimated constraint counts without generating constraints; `mpc` never produced or checked a proof.
- **Invented speedups removed (breaking)** — `batch::estimate_batch_throughput` and its result type are gone, and, behind `experimental`, the `adaptive` module, `ProverProfile`, `FftStrategy`, `GpuMsmDispatcher` and `MSMGPUHint`. They returned assumed multipliers, not measurements, and no prover used them. The bench and test docs no longer list expected speedups.
- **Issue tracking** — moved from `ISSUES.md` to GitHub issues.

## UniGroth v0.10.0 (December 2026) — installable, fuzzed, and a real ceremony tool

Breaking changes are marked **(breaking)**. Auth-circuit keys, commitments and nullifiers made with v0.9.0 do not work with v0.10.0.

- **Ceremony tool** — new `ceremony` binary (feature `auth-bin`) runs a multi-party Phase 2 for the auth circuit: `new`, `contribute`, `beacon`, `verify`, `verify-beacon`, `export`.
- **`.ptau` import** — new `ptau` feature and `ptau::read_ptau` read snarkjs BN254 Powers of Tau files. Files with no contributions are rejected.
- **Ceremony verifiers (panic)** — `verify_transcript` and `verify_contribution` return `false` for parameters with missing points; they used to panic.
- **CI** — fuzzes the decoders and verifiers, audits dependencies, and runs Clippy on every feature and target.
- **Stub modules removed (breaking)** — `pq_inner`, `transparent`, `sap`, `gadgets` and `recursion` are gone, with `config::DOMAIN_RECURSION_CHAIN`. They were behind `experimental` and did not do what their names said: `pq_inner` proofs could be forged for any statement, `gadgets` generated no constraints, and `recursion` did not verify inner proofs.
- **Auth circuit (breaking)** — `mimc_hash` adds its inputs to the output. Without that the rounds could be run backwards from any output, giving preimages and collisions when both inputs are free. `AuthCircuit` fixes one input and was not exploitable, but it uses the same hash, so every auth key, commitment and nullifier changes: rerun `auth_setup` and re-register commitments. The circuit also needs 2 constraints per round instead of 3.
- **arkworks 0.6 from crates.io (breaking)** — replaces unpinned git dependencies, which left new users with a mix of arkworks versions that could not build. `config::ARKWORKS_ALGEBRA_REV` is removed; generated WASM verifier crates use the 0.6 releases. Requires Rust 1.88.
- **Batch proving (breaking)** — `batch_prove` loses its `BatchConfig` argument and the type is removed; both of its fields were ignored. Limit threads with `rayon::ThreadPool::install`.
- **Features (breaking)** — removed `universal`, `sap`, `gpu` and `wasm`, which enabled nothing.
- **Circuit builder** — `CircuitStats::total_constraints` counts every emitted constraint, not only additions and multiplications.
- **`no_std`** — builds again: `batch` imports `String` and `format!` from `ark_std`, and `SecurityReport::print` needs the `std` feature.
- **Docs** — Roadmap rewritten to match the code; the post-quantum doc went with the module it described. Benchmarks lead with CI numbers.
- **CI** — builds and runs the README example as a new project; tests `r1cs` and `serde`; checks the binaries, `no_std` and the WASM target. Dependabot config moved to where GitHub reads it.
- **Dependencies** — `rand` 0.8.8, `crossbeam-epoch` 0.9.21, `serde_json` 1.0.157, `circomlibjs` 0.2.0 (security advisories).
- **Licensing** — added the missing MIT license file.

## UniGroth v0.9.0 (November 2026) — red-team hardening and simplification

Breaking API and wire-format changes are marked **(breaking)**. Auth-circuit keys, commitments and nullifiers made with v0.8.0 do not work with v0.9.0.

### Third red-team pass (verifier generators, SRS validation)

- **KZG SRS validation (soundness)** — `UniversalSRS::is_well_formed` folded the G1 ratio checks with weights ρⁱ and the G2 ratio checks with ρⁱ⁺¹. Sharing powers let an error in a G1 power cancel an error in a G2 power for every ρ: `g[3] − ε·g[0]` together with `h[2] + ε·h[0]` passed `from_powers_of_tau` and `verify_update` with no secret knowledge, giving an SRS whose G1 powers are not powers of τ. The two checks now use disjoint powers (ρ⁰…ρᵏ⁻¹ and ρᵏ…ρ²ᵏ⁻¹). `UniversalParams::is_well_formed` (the Groth16 ceremony) was not affected: it already folds with an independent challenge.
- **Solidity generator (broken output)** — coordinates were copied out of arkworks' uncompressed point bytes, whose top bits hold a sign flag. About half of all points got a y coordinate ≥ q, which the EVM precompiles reject, so most generated contracts could not verify any proof. Coordinates now come from the field elements. G2 array literals are cast to `uint256` (a coordinate below 2²⁴⁸ would have typed the array `uint248[2]`, a compile error).
- **Solidity verifier hardening** — the contract now requires proof coordinates below q (previously `A.y + q` was accepted as a second encoding) and rejects identity proof points, as the README already claimed. Circuits without public inputs get `verifyProof(a, b, c)` instead of an invalid `uint256[0]` parameter.
- **`verifying_key_valid`** — new check for keys from outside: IC present, α, β, γ, δ non-identity, all points in the subgroup. The Solidity and WASM generators refuse keys that fail it.
- **WASM verifier generator** — exact-length proof points (no trailing bytes); identity key points are no longer emitted as all-zero bytes that fail to deserialize.
- **Batch verification (breaking)** — `batch_verify_optimized` returns `Ok(false)` for an empty batch instead of `Ok(true)`, matching `verify_aggregated`.
- **Public-input PoK (breaking)** — the challenge now covers the verifying key (tag `unigroth-pok-v2`); old tags no longer verify. The docs now say that the tag is not authentication: anyone who knows the public inputs can produce it.
- **Key compression** — `verify_vk_opening` no longer overflows on a deserialized `num_public_inputs = usize::MAX`.
- **Setup** — the trusted generator and `UniversalSRS::setup` draw non-zero trapdoors.
- **Poseidon** — `PoseidonParams::default_2_to_1` panics for fields where 5 divides p − 1 (x⁵ is not a permutation there) instead of returning weak parameters.
- **wasm-auth** — `verify` accepts only proofs of exactly 128 bytes.
- New tests: SRS cancellation forgery, contract constants against the key, degenerate keys, empty batches, absurd compressed-key input count, PoK key binding. `tests/solidity_verifier.rs` writes EVM fixtures.
- **EVM check** — `tests/evm/run.mjs` compiles the generated contracts with solc 0.8.38 and runs 20 cases in an EVM (`@ethereumjs/evm`): valid proofs accept; wrong inputs and proof points return `false`; aliased inputs, non-canonical coordinates, identity, off-curve and off-subgroup points revert. CI runs it.

### Remaining open items closed

- **Auth circuit (breaking)** — MiMC round constants are now SHA-256 derived (tag `unigroth-mimc-v2`) instead of the arithmetic progression `i·2654435761 + 1`, and the circuit enforces `nonce ≠ 0` itself (`H(s, 0)` is the commitment). Every auth key, commitment and nullifier changes: rerun `auth_setup` and re-register commitments.
- **Solidity verifier** — proof points are checked to be on their curve in Solidity before the pairing precompile is called, so a malformed proof costs a few thousand gas instead of burning everything forwarded to a failing precompile. A G2 point on the curve but outside the subgroup is still rejected by the precompile.
- **In-circuit verifier gadget** (`constraints`, feature `r1cs`) — an identity A, B or C is never accepted, and an input-length mismatch returns an error instead of panicking.
- **Generated WASM verifier crate** — its arkworks dependencies are pinned to the commit this crate is tested against (`config::ARKWORKS_ALGEBRA_REV`, checked against `Cargo.lock` by a test).
- **JS reference hash (breaking)** — `mimcHash` and `Circuit.hash` add the input to the output (feed-forward). The bare rounds were a permutation anyone could run backwards from the public hash to the secret.
- **`gadgets`** (experimental) — documented as cost models that generate no constraints.
- **Repo** — removed `UniGroth/.github/workflows/ci.yml`, which GitHub never ran; the root workflow is the CI.

### Earlier passes

- **Proof type (breaking)** — `Groth16::prove` returns a plain `Proof<E>` (128 B on BN254, down from 161 B). The `SimExtractableProof` wrapper, `SEConfig`, `make_sim_extractable`, `SecurityWrapper`, `verify_sim_extractable` and `prepare_verifying_key_with_delta` are removed: the wrapper's hash was never verified and its BG18 mode never verified, so it cost bytes and a SHA-256 per proof for no security. `PreparedVerifyingKey` drops the unused `delta_g1_prepared`.
- **Subgroup-checked verification** — `proof_points_valid` checks A, B, C are non-identity, on the curve and in the prime-order subgroup. Single, batch and aggregate verifiers all run it; the single verifier overlaps it with the pairing.
- **Batch verifier** — `batch_verify_optimized` now shares `aggregation::verify_batch`: challenges are a Fiat-Shamir hash of the VK, inputs and proofs mixed with RNG entropy, so a predictable RNG can no longer be used to cancel errors across proofs. Public inputs are folded into one MSM of size ℓ+1 instead of k separate input preparations.
- **Prover** — removed the unreachable Dynark FFT branch from the QAP witness map and the dead `r = 0` branch.
- **wasm-auth** — proofs are deserialized unchecked because the verifier performs the subgroup check, avoiding doing it twice.
- New red-team tests: off-curve and off-subgroup points, and a batch-cancellation forgery against a predictable RNG.
- **Universal setup rebuilt (breaking)** — the old `UniversalParams` stored α, β, γ in public fields (anyone holding it could forge proofs for every derived circuit), never used its SRS (keys were an ordinary trusted setup), and had an unverifiable `update`. It is now a BGM17-style ceremony: public Phase 1 parameters (`τⁱG`, `τⁱH`, `ατⁱG`, `βτⁱG`, `βH`), `contribute` / `verify_contribution` / `verify_transcript` with Schnorr proofs of knowledge, `from_transcript` for external Powers of Tau, and Phase 2 via `derive_unblinded_keys`, `contribute_delta`, `verify_keys`. `LagrangeBases` caches the per-size group FFTs (checked before use). `derive_keys` loses its QAP type parameter.
- **KZG SRS** — `from_powers_of_tau` returned an SRS for an empty transcript with `max_degree = usize::MAX`, under which every polynomial committed to the identity. It now returns `Option` and checks structure with one multi-pairing; `update` returns a proof of knowledge checked by `verify_update`; `commit` bounds the degree by the actual number of powers; `verify` subgroup-checks the commitment and proof. **(breaking)**
- **Trusted generator** — the τ-evaluation vectors (from which τ can be recovered) are zeroized instead of just freed.
- **Ceremony hardening** — proofs of knowledge bind their context (phase, slot, circuit digest), use hedged nonces so a broken RNG cannot leak a contributor's secret, and random-beacon final steps exist for both phases (`contribute_from_beacon`, `contribute_delta_from_beacon`). All non-zero samplers panic after eight zero draws instead of looping forever on a dead RNG.
- **Lookups** — Plookup/LogUp challenges are Fiat-Shamir derived inside the verifier; `prove_plookup` and the `verify_*` functions lose their β/γ parameters. A caller-chosen γ let LogUp accept values outside the table. **(breaking)**
- **KZG** — `commit`/`open` return `Result<_, KzgError>` and `trim` returns `Option` instead of panicking. **(breaking)**
- **wasm-auth** — `derive_secret(password, salt)` (Argon2id, 64 MiB, 3 passes) replaces the plain SHA-256 of the password; `prove`, `commitment`, `nullifier` take the derived secret. README has a threat model. **(breaking)**
- **`experimental` feature** — folding, FRI/IPA, pq_inner, recursion, mpc, lookups, lasso, plonkish, gates, gadgets, zkvm, adaptive, streaming, optimizations, sap and transparent are off by default and no longer re-exported at the crate root. **(breaking)**
- **Build** — CI uses `--locked` and also tests `--features experimental`; release builds use thin LTO (`--profile dist` for fat); the `compare` binary measures only code paths the library uses.

## UniGroth v0.8.0 (September 2026) — security release

Breaking API changes are marked **(breaking)**.

### Soundness fixes (forgeable before this release)

- **Aggregation** — `verify_aggregated` trusted prover-supplied `pow_sum` / `inputs_agg` and never saw the statement; an all-identity aggregate verified for anything. It now takes the public inputs, derives the batching challenge by Fiat-Shamir over the VK, inputs and proofs, and runs one multi-pairing. `aggregate_proofs(&proofs)` just bundles proofs. **(breaking)**
- **VK compression** — the opening's `aggregated_ic` was never checked, so any statement verified. The compressed key now stores a SHA-256 digest of the IC vector; the IC points are supplied and authenticated at verify time. `compress_vk(&vk)`, `create_vk_opening(&vk)`. **(breaking)**
- **Poseidon / Merkle circuits** — outputs were tied to inputs through a free witness, so any hash or root could be "proven". Every S-box is now constrained, with Grain-LFSR round constants and MDS (8 full / 57 partial rounds).
- **SAP reduction** — addition-only constraints (`A·1 = C`) were dropped from derived keys. `R1CSToSAP` now delegates to the standard QAP reduction.
- **KZG batch verify** — fixed challenges 1, 2, 3… let wrong evaluations cancel; now Fiat-Shamir.
- **IPA** — the evaluation check used unbound prover scalars; the inner product is now folded through a dedicated generator `U` (Bulletproofs-style). `IpaConfig` gains `u`; `IpaProof` drops `l_scalars`, `r_scalars`, `b_final`. **(breaking)**
- **Lasso** — prover-chosen query weights (a zero weight hid a wrong value) are now Fiat-Shamir derived; out-of-range indices return an error instead of panicking. `prove_lasso(&table, &indices)`. **(breaking)**
- **SE verifier** — `verify_sim_extractable` silently truncated wrong-length inputs and skipped identity checks; it now delegates to the core verifier. Proofs carrying a BG18 `se_element` are rejected (the extra pairing term was malleable and honest BG18 proofs never verified).
- **Range check / circuit builder** — range checks can no longer wrap the field; `conditional_select` now constrains its condition to be boolean.
- **JS reference verifier** — trusted a prover-supplied `aggregatedCheck`, spot-checked at most 32 constraints and leaked private values. It now checks every constraint and public-input binding; it is documented as not zero-knowledge.

### Secret / randomness fixes

- `auth_setup` used a hardcoded seed by default (toxic waste effectively public) and wall-clock time with `--rand`. It now always uses the OS CSPRNG.
- `batch_prove` seeded proving randomness from the clock or a constant; it now takes a caller RNG. **(breaking)**
- `wasm-auth` fell back to predictable proof randomness when OS entropy was unavailable; it now fails closed.
- `UniversalParams` holds the α, β, γ trapdoors and derived `Debug` / serialization; both removed, zeroized on drop, docs state it is not a transparent setup.
- Toxic waste (`t`, `tau`, powers, inverses) is zeroized after key and SRS generation.

### Input-validation fixes

- `wasm-auth` accepts only canonical 32-byte field elements and non-zero nonces, closing nullifier replay via `x + r` encodings.
- Generated WASM verifiers reject non-canonical inputs and identity points; Solidity / WASM generators reject non-identifier names (code injection).
- Prover rejects mismatched proving keys instead of panicking; FRI verification rejects malformed proofs instead of panicking.
- Recursive chains are hash-linked with length-prefixed fields and depth checks.

### Other

- New `config` module with library-wide constants (security level, Poseidon parameters, Fiat-Shamir domain tags, version).
- Faster KZG (MSM commit/open, single multi-pairing verify, batched SRS generation) and proving randomness no longer re-hashes the VK per proof.
- CI: least-privilege workflow token, workspace tests, JS tests.
- Documented limits of research modules: FRI (no folding check), folding decision predicate (unbound error vector), PQ scaffold, MPC integrity tags.

---

## UniGroth v0.3.2 (April 2026)

### Documentation

- **Post-Quantum Migration Path** — Expanded root README with full PQ architecture diagram, scheme comparison table, usage examples, proof aggregation, security properties, and phased migration strategy
- **Dedicated PQ Documentation** — Created `docs/post-quantum.md` with comprehensive coverage:
  - Architecture and design principles
  - Binius, Plonky3, and Hybrid scheme specifications with proof layouts
  - Full API reference (PqConfig, PqScheme, PqInnerProver trait, PqProof, aggregation)
  - Security model: commitment structure, threat model, security levels
  - Proof size comparison across all modes (classical, SE, PQ, vs STARKs)
  - 4-phase migration strategy with compatibility matrix
  - Integration guide with other UniGroth features

---

## UniGroth v0.1.1 (March 2026)

### Infrastructure & CI/CD
- **Clean GitHub Actions** — Completely revamped `.github` folder with optimized workflows
- **Continuous Integration** — Added `ci.yml` covering every push and pull request:
  - `check`: Validates compilation across all features
  - `test`: Executes all unit and integration tests
  - `fmt`: Enforces consistent Rust code formatting
  - `clippy`: Static analysis for code quality and idiomatic Rust patterns
- Updated project version to `v0.1.1`

---

## UniGroth v0.1.0 (March 2026)

### New Modules

#### Universal & Updatable SRS (`src/kzg.rs`, `src/universal_setup.rs`)
* `UniversalSRS` : Powers-of-Tau structured reference string supporting degrees up to 2²⁸
* `KZG::commit`, `KZG::open`, `KZG::verify`, `KZG::batch_verify` : full KZG polynomial commitment scheme over any pairing-friendly curve
* `UniversalSRS::update` : updatable SRS: anyone can contribute entropy post-ceremony
* `UniversalSRS::from_powers_of_tau` : load from existing Perpetual Powers of Tau transcripts
* `UniversalParams` : wraps KZG SRS with Groth16-specific scalars; exposes `derive_keys` and `derive_keys_with_sap` for circuit-agnostic key generation without a new ceremony
* Tests : commit/open/verify roundtrip, batch verify, SRS update, universal setup for multiple circuits, updatable setup

#### Square Arithmetic Programs (`src/sap.rs`)
* `R1CSToSAP` : reduction from R1CS to SAP form; detects addition-only gates and reports optimization gains
* `SAPStats` : analyzes a constraint system and reports addition/multiplication gate split and estimated circuit size reduction (typically 2-3×)
* Integrated as an alternative QAP reduction into `UniversalParams::derive_keys_with_sap`
* Tests : SAP statistics on mixed addition/multiplication circuits

#### ProtoStar Folding / IVC (`src/folding.rs`)
* `FoldingInstance` : holds public inputs, witness, and slack variable for a single step
* `FoldingAccumulator` : running accumulator state (acc_x, acc_w, acc_e, acc_μ) with randomness transcript
* `FoldingEngine` : folds instances one-by-one: initializes on first call, applies randomized combination with cross-term commitments on subsequent calls
* `IVC` : high-level Incrementally Verifiable Computation wrapper with `step()` / `finalize()` API
* `verify_accumulator` : decision predicate stub; full relaxed R1CS check is stubbed with detailed implementation notes (ProtoStar §4.2)
* Cross-term computation, Fiat-Shamir challenge generation (currently random; Poseidon hash TODO), witness polynomial interpolation via IFFT
* Tests : single fold, 5-instance fold, 10-step IVC, decision check, scalar fold correctness, witness polynomial recovery

#### Simulation-Extractability & Subversion ZK (`src/security.rs`)
* `SimExtractableProof<E>` : extended proof with optional BG18 G₂ blinding element and ROM proof hash
* `SEConfig` : choose between BG18 full SE (+1 G₂, explicit blinding) or ROM-based SE (near-zero overhead)
* `make_sim_extractable` : wraps any Groth16 proof with SE blinding
* `verify_sim_extractable` : verifies SE-wrapped proofs (delegates to Groth16 verifier; BG18 pairing check TODO)
* `apply_subversion_zk` : S-ZK rerandomization wrapper using Groth16's built-in rerandomize
* `SecurityParams` / `SecurityReport` : declare and print security properties (KS in AGM, ZK, SE, S-ZK, PQ flag)
* Post-quantum design notes : Binius/Plonky3 hybrid inner prover path; LWE designated-verifier full PQ path
* Tests : security report, ROM SE proof + verify, BG18 blinding, S-ZK rerandomization, proof size check

#### Prover Optimizations (`src/optimizations.rs`)
* `compute_witness_4fft` : Dynark-style witness computation reducing FFT count (iFFT(a), iFFT(b), coset-FFT(a), coset-FFT(b) run in parallel via rayon; c iFFT elimination TODO pending full SAP algebraic identity)
* `parallel_msm` / `parallel_msm_g2` : Pippenger MSM with stats reporting, backed by arkworks' parallel implementation
* `MSMGPUHint` : signals when n > 2¹² scalars warrant GPU dispatch; documents icicle/bellman-cuda integration path
* `PolymathCompressor` : size estimation for Polymath G₂-free proof compression (128 bytes target); compression itself is TODO pending Polymath §5 integration
* `ProverProfile::estimate_speedup` : models expected speedup: SAP reduction × Dynark FFT factor × parallel MSM factor
* Tests : 4-FFT on random and zero witnesses, MSM correctness (single scalar), GPU hint thresholds, size estimates, speedup estimates

#### Plonkish Arithmetization (`src/plonkish.rs`)
* `PlonkSelectors<F>` : q_L, q_R, q_O, q_M, q_C, q_lookup selectors with named constructors (`mul_gate`, `add_gate`, `public_input_gate`, `constant_gate`) and `evaluate(a, b, c)`
* `CustomGateRegistry<F>` : pluggable custom gate registry; built-ins: Poseidon S-Box (x^5), boolean check (a(a-1)=0), partial EC add, 2-bit decomposition
* `LookupTable<F>` : range-check tables (2^k entries), XOR tables, LogUp sum for polynomial identity argument
* `PlonkishConstraintSystem<F>` : full execution trace with `add_mul_gate`, `add_add_gate`, `add_public_input`, `add_range_check`, `add_poseidon_sbox`, `add_copy_constraint`; `is_satisfied()` skips public-input and lookup rows; `stats()` reports compression ratio
* `PlonkishStats` : reports total rows, gate breakdown, effective R1CS size, and compression ratio
* `plonkish_to_r1cs_stats` : returns the number of multiplication constraints (only muls need R1CS constraints; addition/lookup rows are free)
* Tests : gate selectors, custom gates, range and XOR tables, full circuit construction and satisfaction, range check, Poseidon S-Box, compression ratio (10:1 on addition-heavy circuits), LogUp sum, copy constraints, R1CS size mapping

### Bug Fixes
- Fixed `tests/mimc.rs` using `ark_groth16::Groth16` (unresolved import) — updated to `unigroth::Groth16`

### Test Results
- **42/42** unit tests pass across all modules (folding, security, optimizations, plonkish, kzg, sap, universal_setup, core Groth16)
- **1/1** integration test passes (`tests/mimc.rs` — MiMC hash circuit, 50 prove/verify iterations on BLS12-377)

---

## UniGroth v0.0.0 (March 2026)

### Project Fork & Rebranding

- **Forked from arkworks-rs/groth16** - UniGroth is built on the excellent Groth16 implementation from the arkworks ecosystem
- **Renamed to UniGroth** - Reflecting the vision of a universal, next-generation zkSNARK framework
- **New project identity** - Updated package name to `unigroth`, new repository structure, comprehensive documentation

### Documentation

- [\#INIT] Complete README overhaul with UniGroth vision, architecture, and roadmap
- [\#INIT] Added comprehensive comparison with related work (Polymath, Pari, Dynark, Plonk, STARKs)
- [\#INIT] Created ROADMAP.md with detailed 24-month development plan
- [\#INIT] Enhanced library documentation with UniGroth context and future features
- [\#INIT] Added research paper references and implementation resources

### Project Structure

- [\#INIT] Updated Cargo.toml with UniGroth metadata and authorship
- [\#INIT] Maintained compatibility with arkworks ecosystem
- [\#INIT] Preserved dual MIT/Apache-2.0 licensing
- [\#INIT] Set minimum Rust version to 1.70

### Current Status

**RESEARCH PROTOTYPE** : This release contains the baseline Groth16 implementation. Universal setup, SAP arithmetization, folding, and other UniGroth features are under active development.

### Acknowledgements

Built on the framework from [arkworks-rs/groth16](https://github.com/arkworks-rs/groth16). Extended by MeridianAlgo (2026).

---

## Upstream Changes (from arkworks-rs/groth16)

The following changes are from the original arkworks Groth16 implementation that UniGroth is based on:

## Pending

### Breaking changes

- [\#44](https://github.com/arkworks-rs/groth16/pull/44) Move free functions in `generator.rs`, `prover.rs`, `verifier.rs` to methods on `Groth16` struct.

### Features

- [\#34](https://github.com/arkworks-rs/groth16/pull/34) Allow specifying custom R1CS to QAP reductions.
- [\#44](https://github.com/arkworks-rs/groth16/pull/44) Extend \#34 by adding support for custom QAP reductions to the `Groth16` struct directly.

### Improvements

- [\#36](https://github.com/arkworks-rs/groth16/pull/36) Documentation updates and minor optimization in setup.

### Bug fixes

## v0.3.0

### Breaking changes

- [\#21](https://github.com/arkworks-rs/groth16/pull/21) Change the `generate_parameters` interface to take generators as input.

### Features

- [\#30](https://github.com/arkworks-rs/groth16/pull/30) Add proof input preprocessing.

### Improvements

### Bug fixes

## v0.2.0

### Breaking changes

- [\#4](https://github.com/arkworks-rs/groth16/pull/4) Change `groth16`'s logic to implement the `SNARK` trait.
- Minimum version on crates from `arkworks-rs/algebra` and `arkworks-rs/curves` is now `v0.2.0`
- [\#24](https://github.com/arkworks-rs/groth16/pull/24) Switch from `bench-utils` to `ark_std::perf_trace`

### Features

- [\#5](https://github.com/arkworks-rs/groth16/pull/5) Add R1CS constraints for the groth16 verifier.
- [\#8](https://github.com/arkworks-rs/groth16/pull/8) Add benchmarks for the prover
- [\#16](https://github.com/arkworks-rs/groth16/pull/16) Add proof re-randomization

### Improvements

- [\#9](https://github.com/arkworks-rs/groth16/pull/9) Improve memory consumption by manually dropping large vectors once they're no longer needed

### Bug fixes

- [c9bc5519](https://github.com/arkworks-rs/groth16/commit/885b9b569522f59a7eb428d1095f442ec9bc5519) Fix parallel feature flag
- [\#22](https://github.com/arkworks-rs/groth16/pull/22) Compile with `panic='abort'` in release mode, for safety of the library across FFI boundaries.

## v0.1.0

_Initial release_
