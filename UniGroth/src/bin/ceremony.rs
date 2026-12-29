//! Trusted setup ceremony for the auth circuit. See `unigroth::ceremony` for
//! the commands, and for how to run one for another circuit.

use unigroth::auth::{mimc_round_constants, AuthCircuit};

fn main() -> std::process::ExitCode {
    unigroth::ceremony::cli(|| AuthCircuit::empty(mimc_round_constants()))
}
