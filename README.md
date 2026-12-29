<h1 align="center">UniGroth</h1>

<p align="center">
  <strong>A hardened Groth16 in Rust, with fast batch verification and a lab of research extensions.</strong>
</p>

<p align="center">
  <img src="https://github.com/MeridianAlgo/UniGroth/actions/workflows/rust.yml/badge.svg?branch=main" alt="CI">
  <img src="https://img.shields.io/badge/clippy-0%20warnings-brightgreen" alt="Clippy">
  <img src="https://img.shields.io/badge/rust-stable%201.88%2B-orange" alt="Rust">
  <img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/proof-128%20B%20(BN254)-blue" alt="Proof Size">
</p>

---

## What it is

UniGroth is an extension of [`ark-groth16`](https://github.com/arkworks-rs/groth16). The core is standard Groth16 (3-pairing verification, 2 G1 + 1 G2 proofs: 128 bytes on BN254, 192 bytes on BLS12-381) with a modestly faster prover, stricter verifier checks, and Fiat-Shamir batch verification. Around the core sit research modules (lookups, folding, polynomial commitments, a post-quantum scaffold), each documented with its current limits.

**Research software. Audit before production or mainnet use.**

## Why use it over plain Groth16

| | ark-groth16 | **UniGroth** |
|---|---|---|
| Prove, 2^12 constraints (BLS12-381), CI runner | 57.7 ms | **50.1 ms (1.15× faster)** |
| Prove, 2^16 constraints, CI runner | 557 ms | **540 ms (1.03× faster)** |
| Single verify (BLS12-381), CI runner | **1.75 ms**, no point checks on in-memory proofs | 1.85 ms (6% slower), always subgroup-checked |
| Verify (BN254, 12 threads) | 0.95 ms, no point checks on in-memory proofs | 1.01–1.03 ms, always subgroup-checked |
| Batch-verify 32 proofs | 24.9 ms (one by one) | **7.6 ms (3.3× faster)** |
| Rejects identity, off-curve and wrong-subgroup proof points in every verifier | only via validated deserialization | ✓ |
| Batch-verify challenges bound to the proofs (Fiat-Shamir), not just the caller's RNG | ✗ | ✓ |
| Proof size (BN254, compressed) | 128 B | 128 B |
| Toxic waste zeroized after setup | ✗ | ✓ |
| Solidity / WASM verifier generation | ✗ | ✓ |
| Circuit library (Poseidon, Merkle, range, MiMC auth) | ✗ | ✓ |

CI rows are from the [Benchmarks workflow](.github/workflows/bench.yml) for v0.9.0. The other timings are from a 12-thread ARM64 Windows machine (`cargo bench --bench groth16-benches`, `cargo run --release --features compare --bin compare`), where the prover speedup was larger: 1.33–1.47× at 2^12 and 1.08–1.19× at 2^16. Results depend heavily on hardware; rerun on yours.

Where the speed comes from:

| Optimization | Effect (measured) |
|---|---|
| Quotient polynomial with 6 FFTs instead of 7 | 1.20–1.23× faster quotient step, a small part of proving |
| `h_query` scalars by running product instead of `pow` | 13–22× faster (setup only) |
| Batch affine normalization, parallel MSMs | fewer inversions, multicore |
| Small-input verifier uses direct scalar multiplication | removes Pippenger overhead for < 16 inputs |

## Quick start

```bash
git clone https://github.com/MeridianAlgo/UniGroth.git
cd UniGroth/UniGroth
cargo test --workspace
```

```toml
[dependencies]
# Not on crates.io yet.
unigroth = { git = "https://github.com/MeridianAlgo/UniGroth.git", tag = "v0.11.0" }
```

```rust
use unigroth::Groth16;
use ark_bn254::Bn254;
use ark_snark::SNARK;
use ark_std::rand::rngs::OsRng;

let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut OsRng)?;
let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut OsRng)?;
let ok = Groth16::<Bn254>::verify(&vk, &public_inputs, &proof)?;
```

Always pass a cryptographically secure RNG (e.g. `OsRng`): predictable proving randomness breaks zero-knowledge, and predictable setup randomness lets anyone forge proofs.

## Configuration

Library-wide constants live in one module, `unigroth::config`:

| Constant | Value | Meaning |
|---|---|---|
| `VERSION` | crate version | tag stored proofs and keys |
| `SECURITY_BITS` | 128 | target for hashes and challenges; the curve may give less (BN254 is about 100 bits, so prefer BLS12-381 unless you need Ethereum precompiles) |
| `POSEIDON_WIDTH` / `POSEIDON_FULL_ROUNDS` / `POSEIDON_PARTIAL_ROUNDS` | 3 / 8 / 57 | Poseidon 2-to-1 parameters |
| `VERIFIER_MSM_THRESHOLD` | 16 | inputs at which the verifier switches to MSM |
| `DOMAIN_*` | byte strings | Fiat-Shamir / digest domain tags (part of the wire format) |

## Features

### Batch verification

Verify many proofs for one verifying key with a single multi-pairing. The batching challenge is derived by Fiat-Shamir over the key, every statement and every proof, so a bad proof cannot hide in the batch.

```rust
use unigroth::{aggregate_proofs, verify_aggregated};

let agg = aggregate_proofs(&proofs);
let ok = verify_aggregated(&vk, &public_inputs_per_proof, &agg);
```

The bundle is O(N): it stores all N proofs. It saves verifier time, not proof size.

`batch_verify_optimized(&pvk, &proofs_and_inputs, &mut rng)` does the same with verifier-chosen randomness. Both reject an empty batch: "nothing was checked" never reads as "all verified".

### Batch proving

```rust
use unigroth::{batch_prove, r1cs_to_qap::LibsnarkReduction};

let result = batch_prove::<Bn254, LibsnarkReduction, _, _>(&pk, circuits, &mut OsRng);
```

Each proof gets its own seed drawn from your RNG.

### Verifying-key compression

Store a 32-byte SHA-256 digest instead of the O(n) input-commitment vector. The vector is supplied at verification time and checked against the digest; the verifier always recomputes the public-input term itself.

```rust
use unigroth::{compress_vk, create_vk_opening, verify_with_compressed_vk};

let cvk = compress_vk(&vk);            // store this
let opening = create_vk_opening(&vk);  // ship alongside proofs
let ok = verify_with_compressed_vk(&cvk, &opening, &proof, &public_inputs);
```

### Circuit library

- `PoseidonHashCircuit`, `MerkleProofCircuit`: Poseidon with every S-box constrained, Grain-LFSR round constants and MDS matrix.
- `RangeCheckCircuit`: bit decomposition, limited below the field size so it cannot wrap.
- `AuthCircuit`: MiMC commitment + nullifier for login / anti-replay, with hash-derived round constants and `nonce ≠ 0` enforced in the circuit (see [`wasm-auth`](UniGroth/wasm-auth/README.md) for browser proving).
- `CircuitBuilder`: add / mul / assert / boolean / conditional select without writing raw R1CS.

### On-chain and browser verifiers

`generate_solidity_verifier(&vk, "MyVerifier")` emits a BN254 contract using the EIP-196/197 precompiles; `generate_wasm_verifier(&vk, "my_circuit")` emits a wasm-bindgen crate (feature `solidity`). Both check the classical Groth16 proof only.

- Names must be plain identifiers, and the key must pass `verifying_key_valid` (the generators panic otherwise).
- The contract requires public inputs below the scalar modulus, proof coordinates below the base-field modulus (one encoding per proof), non-identity proof points and points on their curve; the pairing precompile rejects G2 points outside the subgroup. Malformed calldata reverts, a wrong proof returns `false`.
- `verifyProof(a, b, c, input)` takes `b` as `[[x.c1, x.c0], [y.c1, y.c0]]` (EIP-197 order, as in snarkjs calldata).
- The WASM verifier takes exact-length compressed points and canonical 32-byte inputs.

The generated contract is compiled with solc and executed in an EVM by `UniGroth/tests/evm/run.mjs` (also a CI job). It checks that real proofs are accepted, that a wrong input or a wrong proof point returns `false`, and that aliased inputs (`x + r`), non-canonical coordinates (`y + q`), identity points, off-curve points and off-subgroup G2 points revert:

```bash
cd UniGroth
UNIGROTH_EVM_FIXTURE_DIR=tests/evm/fixture cargo test --features solidity --test solidity_verifier
cd tests/evm && npm ci && node run.mjs fixture
```

Verification costs about 207k gas with two public inputs (solc 0.8.38, optimizer on, execution gas only). A malformed proof (non-canonical, identity or off-curve point) reverts for under 10k gas. A G2 point that is on the curve but outside the subgroup makes the pairing precompile fail, which burns the gas forwarded to it; that cost falls on whoever submits it.

### Checking a verifying key

Validated deserialization checks that key points are on the curve and in the subgroup, but it accepts the identity. A key with `δ·H = 0` or `γ·H = 0` drops a term from the verification equation. Call `verifying_key_valid(&vk)` once when a key arrives from outside (a registry, a config file, another party).

### Public-input proof of knowledge

`prove_public_input_pok` / `verify_public_input_pok`: a Schnorr tag bound by Fiat-Shamir to one verifying key, one input vector and one Groth16 proof. It is a consistency check, **not authentication**: the "witness" is the public inputs, so anyone who can see a proof and its inputs can compute a valid tag. Groth16 itself already binds a proof to its inputs.

### KZG and IPA polynomial commitments

`KZG` supports commit, open, verify and Fiat-Shamir batch verify. The IPA (`ipa_commit` / `ipa_prove` / `ipa_verify`) is Bulletproofs-style, with the inner product bound through a dedicated generator.

## Research modules and their limits

These compile, are tested, and are useful for experiments. **Do not rely on them for security** until the listed gaps are closed.

| Module | Status |
|---|---|
| `universal_setup` | BGM17-style Phase 1 (powers of τ with α, β) plus a per-circuit Phase 2 for δ, with proofs of knowledge and full transcript checks. Holds no secrets. The `ceremony` tool runs Phase 2 for the auth circuit, or for yours in a few lines (`src/ceremony.rs`), on a snarkjs `.ptau` file (see `UniGroth/wasm-auth/README.md`). Nobody has run a real ceremony yet: `setup()` and `derive_keys()` are single-party conveniences whose caller knows the trapdoor. Derived keys match the trusted generator element for element (`tests/red_team_universal.rs`). Not audited. |
| `security` | Subversion-ZK rerandomization and a security report. Groth16 proofs are rerandomizable, so simulation-extractability is not provided; put the context (sender, nonce) in a public input if replay matters. |
| `folding` | Nova-style folding for relaxed R1CS. Not zero-knowledge, and not IVC: nothing links one step to the next. |
| `commitment` FRI | A low-degree test, not a polynomial commitment: it does not open the polynomial at a point. Not zero-knowledge. |
| `lookup`, `lasso` | Lookup arguments; challenges must come from Fiat-Shamir or the verifier. |

Nothing here is post-quantum: Groth16 relies on pairings, which a large quantum computer would break.

## Security

v0.11.0 rewrites the experimental FRI and folding verifiers. The old FRI verifier accepted any committed data, and the old folding check could be passed with a false witness. It also removes four stub modules and tests Poseidon against published vectors. Keys, proofs and commitments from v0.10.0 still work.

v0.10.0 fixes two panics on malformed ceremony files, makes `mimc_hash` one-way when both inputs are free, removes five stub modules (one produced forgeable proofs), and adds fuzzing and dependency audits in CI. Auth-circuit keys and commitments from v0.9.0 must be regenerated.

v0.9.0 follows three red-team passes. On top of v0.8.0 it fixes a KZG SRS check that accepted tampered transcripts, a Solidity generator that emitted unusable keys, and the remaining items in the [CHANGELOG](UniGroth/CHANGELOG.md); auth-circuit keys and commitments from v0.8.0 must be regenerated.

v0.8.0 was a security release. It fixed forgeable verifiers (aggregation, VK compression, the Poseidon and Merkle circuits, the SAP reduction, KZG batching, IPA, Lasso), a hardcoded setup seed in `auth_setup`, clock-seeded batch proving, and replay via non-canonical nullifier encodings in `wasm-auth`. Full list: [CHANGELOG](UniGroth/CHANGELOG.md).

Guarantees the core relies on:

- Knowledge soundness and zero-knowledge of Groth16 (AGM), given a trusted setup and a CSPRNG.
- Deserialization with validation enforces on-curve and subgroup checks.
- Universal setup: Phase 1 and Phase 2 contributions carry Schnorr proofs of knowledge and are checked by `verify_transcript` / `verify_keys`; secure if one contributor per phase was honest.
- Every verifier (single, batch, aggregate) rejects wrong input counts and identity, off-curve or wrong-subgroup proof points, even for proofs built in memory.
- Verifying keys are trusted input to the verifiers. Check keys from outside with `verifying_key_valid`.
- KZG / powers-of-τ transcripts are accepted only if every consecutive pair in G1 and in G2 has the same ratio τ (`UniversalSRS::is_well_formed`, `UniversalParams::is_well_formed`).
- Setup trapdoors are zeroized on a best-effort basis; Rust does not guarantee that no copies remain.

Report vulnerabilities privately through a GitHub security advisory on this repository.

## JavaScript reference implementation

`src/` contains a small JavaScript R1CS toolkit (MiMC7 circuit builder with a feed-forward hash, prover, verifier). **It is not zero-knowledge:** proofs carry the full witness, and the verifier re-checks every constraint. Use it to learn or debug circuits; use the Rust library, or `phrase.circom` with snarkjs, for private proofs. Run `npm test`.

## Supported curves

BN254 (Ethereum precompiles), BLS12-381, BLS12-377 and BW6-761 (recursion pair), MNT4-298.

## Project layout

```
UniGroth/                 Rust workspace
  src/                    library modules (config.rs holds global constants)
  src/bin/                compare (vs ark-groth16), auth_setup, ceremony
  tests/ benches/         integration tests and benchmarks
  wasm-auth/              browser prover / server verifier for the auth circuit
src/ test/                JavaScript reference implementation and tests
phrase.circom verifier.sol  Circom / snarkjs demo circuit and verifier
site/                     demo site
```

## CI

Every push and PR runs `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo build`, `cargo test --workspace`, the feature-gated tests, `no_std` and WASM checks, and `npm test`, with a read-only workflow token.

## Research foundation

[Groth16](https://eprint.iacr.org/2016/260) · [BKSV20 rerandomization](https://eprint.iacr.org/2020/811) · [SnarkPack](https://eprint.iacr.org/2021/529) · [Nova](https://eprint.iacr.org/2021/370) · [ProtoStar](https://eprint.iacr.org/2023/620) · [Poseidon](https://eprint.iacr.org/2019/458) · [Lasso](https://eprint.iacr.org/2023/1216) · [Bulletproofs](https://eprint.iacr.org/2017/1066)

## License

Dual-licensed under [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE), except `verifier.sol`, which snarkjs generated under GPL-3.0. Built on [arkworks-rs/groth16](https://github.com/arkworks-rs/groth16) by **MeridianAlgo**.
