# Source layout

Each module's documentation is in the file itself; [`lib.rs`](lib.rs) lists them all, grouped by purpose.

- **Core and helpers** are always compiled.
- **Experimental** modules need the `experimental` feature. Several have known soundness gaps, listed in the [project README](../../README.md#research-modules-and-their-limits). Do not rely on them for security.

`bin/compare.rs` (feature `compare`) benchmarks against ark-groth16. `bin/auth_setup.rs` (feature `auth-bin`) generates keys for the auth circuit.
