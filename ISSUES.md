# Known issues

From a review of v0.9.0 on 2026-12-27. Within each table, order is rough priority. "Done, needs CI" means the change is made but no Rust build has checked it yet.

## Critical and high

| # | Issue | Fix | Status |
|---|---|---|---|
| H1 | **The README install snippet probably does not build.** arkworks comes from unpinned git links; upstream is now 0.6.0. A fresh consumer resolves a mix of 0.5 and 0.6 with up to three copies of `ark-ff`, because `Cargo.lock` and `[patch]` do not reach dependents. | Move to the 0.6 crates.io releases, delete `[patch]`, set `rust-version` to 1.89, build a fresh consumer in CI | Open |
| H2 | **`mimc_hash` is not collision-resistant for two free inputs.** It has no feed-forward, so the rounds run backwards from any output. `AuthCircuit` is not affected: it fixes the second input. | Add the inputs to the output, in the function and the circuit. Breaks auth keys, commitments and nullifiers | Open; warning added to the docs |
| H3 | **Private vulnerability reporting is off**, though the README tells people to use it. | GitHub → Settings → Security | Open; needs the owner |
| H4 | No MIT license file; GitHub detects no license; `verifier.sol` is GPL-3.0 and `package.json` said ISC. | Add the files, state the exception | Done |

## Medium

| # | Issue | Fix | Status |
|---|---|---|---|
| M1 | Setup for the auth circuit relies on one machine. The ceremony code exists, but there is no `.ptau` parser and no command-line tool. | Build both | Open |
| M2 | No external audit. | After M4 | Open |
| M3 | No fuzzing of deserializers or verifiers, and no scheduled dependency audit. | `cargo-fuzz`, `cargo-audit` | Open |
| M4 | Experimental modules are 11,400 of 19,600 lines in `src`; several are stubs (`pq_inner`, `transparent`, `sap`, `gadgets`, `recursion`). | Delete or move to another crate | Open; needs a decision |
| M5 | CI never built `r1cs`, `serde`, `compare`, `auth-bin`, `no_std` or the WASM target, so the in-circuit verifier test never ran. | Add steps | Done, needs CI |
| M6 | `no_std` was broken: `batch.rs` used `String` without importing it. There may be more behind it. | Import it, check in CI | Done, needs CI |
| M7 | Clippy covers default features only. | Lint all targets and features | Open |
| M8 | Speed claims led with the best laptop run (1.47×, 1.19×). CI shows 1.12–1.15× and 1.03–1.05×, with single verification 6–10% slower. | Lead with CI numbers in the README and site | Done |
| M9 | The roadmap and post-quantum doc claimed features and security that do not exist. | Rewrite | Done |
| M10 | 128-bit security is claimed whatever the curve; BN254 is about 100 bits. | Document it; make `SecurityReport` curve-aware | Docs done; report open |
| M11 | `rand` 0.8.5 and `crossbeam-epoch` 0.9.18 have security advisories. | Update the lockfile | Done, needs CI |
| M12 | `main` has no classic branch protection. | Require CI to pass | Open; needs the owner |

## Low

| # | Issue | Fix | Status |
|---|---|---|---|
| L1 | `rust-version = "1.70"` is wrong; locked dependencies need up to 1.88. | Set with H1; README badge corrected | Partly done |
| L2 | `derivative` is unmaintained (through arkworks). | Recheck after H1 | Open |
| L3 | Dependabot config was in a folder GitHub ignores. | Move it | Done |
| L4 | GitHub Actions versions are old (`actions/cache@v3`, Node 20). | Dependabot will now propose updates | Open |
| L5 | `CircuitStats.total_constraints` left out equality, boolean, select and constant-multiply constraints. | Count all, with a test against the real count | Done, needs CI |
| L6 | `BatchConfig` was ignored. | Remove it (breaking) | Done, needs CI |
| L7 | Features `universal`, `sap`, `gpu` and `wasm` did nothing useful. | Remove them (breaking) | Done, needs CI |
| L8 | `circomlibjs` 0.1.7 brought 16 npm advisories. | Update to 0.2.0 | Done |
| L9 | The phrase demo's secret was larger than the field. | Reduce it; the public hash is unchanged | Done |
| L10 | `wasm-auth` had a build profile and lockfile that cargo ignores. | Remove both | Done |
| L11 | `auth.rs` said 2 constraints per MiMC round; it emits 3. | Correct the docs. Saving the third is possible but changes the keys, so do it with H2 | Docs done |
| L12 | `CONTRIBUTING.md` described the arkworks repository. | Rewrite | Done |
