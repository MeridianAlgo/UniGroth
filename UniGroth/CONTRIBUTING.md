# Contributing

1. Pick a [GitHub issue](https://github.com/MeridianAlgo/UniGroth/issues) or open one, and comment on it before you start so nobody does the same work. Discuss large changes before writing them.
2. Branch from `main` and open a pull request against `main`.
3. Run what CI runs, from this directory: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `cargo test --features experimental`.
4. Add a `CHANGELOG.md` entry. Mark API, key or proof-format breaks **(breaking)**.
5. Back performance claims with a benchmark, and state the machine.

Report vulnerabilities privately, as described in the [README](../README.md#security), not in a public issue.
