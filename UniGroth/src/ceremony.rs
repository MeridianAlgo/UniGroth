//! Command-line tool for a multi-party trusted setup (Phase 2) of any BN254
//! circuit, on top of a public Powers of Tau file. The keys are safe if one
//! contributor was honest.
//!
//! The `ceremony` binary runs it for the auth circuit. For your own circuit,
//! enable the `ceremony` feature and write a binary like `src/bin/ceremony.rs`:
//!
//! ```rust,ignore
//! fn main() -> std::process::ExitCode {
//!     unigroth::ceremony::cli(|| MyCircuit { x: None, y: None })
//! }
//! ```
//!
//! The circuit must have the same constraints with and without a witness, and
//! every participant must build the same version of it.
//!
//! ```bash
//! ceremony new pot12.ptau 0.bin              # coordinator
//! ceremony contribute 0.bin 1.bin            # each participant, in turn
//! ceremony beacon 1.bin final.bin <hex> 1024 # public randomness, last
//! ceremony verify pot12.ptau final.bin       # anyone
//! ceremony export pot12.ptau final.bin keys  # writes pk.bin and vk.bin
//! ```
//!
//! Ceremony files hold no secrets. No command overwrites an existing file.

use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{BufReader, Write},
    path::Path,
    process::ExitCode,
};

use crate::{
    ptau::read_ptau,
    universal_setup::{
        contribute_delta, contribute_delta_from_beacon, verify_delta_beacon, DeltaContribution,
    },
    ProvingKey, UniversalParams,
};
use ark_bn254::{Bn254, Fr};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisMode};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::rngs::OsRng;
use sha2::{Digest, Sha256};

/// The current key and every contribution so far.
type State = (ProvingKey<Bn254>, Vec<DeltaContribution<Bn254>>);
type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage:
  ceremony new <ptau> <out>
  ceremony contribute <in> <out>
  ceremony beacon <in> <out> <beacon-hex> <hash-iterations>
  ceremony verify <ptau> <in>
  ceremony verify-beacon <before> <after> <beacon-hex> <hash-iterations>
  ceremony export <ptau> <in> <out-dir>";

fn load_params(
    path: &str,
    circuit: impl ConstraintSynthesizer<Fr>,
) -> Result<UniversalParams<Bn254>> {
    let cs = ConstraintSystem::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    circuit.generate_constraints(cs.clone())?;
    let size = cs.num_constraints() + cs.num_instance_variables();
    Ok(read_ptau(&mut File::open(path)?, size)?)
}

fn load(path: &str) -> Result<State> {
    Ok(State::deserialize_compressed(BufReader::new(File::open(
        path,
    )?))?)
}

fn save(path: impl AsRef<Path>, value: &impl CanonicalSerialize) -> Result<()> {
    let mut bytes = Vec::new();
    value.serialize_compressed(&mut bytes)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.as_ref().display()))?
        .write_all(&bytes)?;
    println!("wrote {}", path.as_ref().display());
    Ok(())
}

/// Print the hash a participant publishes so others can find their step.
fn print_step(number: usize, step: &DeltaContribution<Bn254>) -> Result<()> {
    let mut bytes = Vec::new();
    step.serialize_compressed(&mut bytes)?;
    let hash: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("contribution {number}: {hash}");
    Ok(())
}

fn from_hex(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() || s.len() % 2 == 1 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the beacon must be an even number of hex digits".into());
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<std::result::Result<_, _>>()?)
}

fn load_verified<C: ConstraintSynthesizer<Fr>>(
    circuit: impl Fn() -> C,
    ptau: &str,
    path: &str,
) -> Result<ProvingKey<Bn254>> {
    let (pk, steps) = load(path)?;
    if !load_params(ptau, circuit())?.verify_keys(circuit(), &pk, &steps)? {
        return Err("INVALID: these keys do not follow from this .ptau and transcript".into());
    }
    for (i, step) in steps.iter().enumerate() {
        print_step(i + 1, step)?;
    }
    println!("OK: valid after {} contribution(s)", steps.len());
    Ok(pk)
}

/// Run the command in the process arguments. `circuit` returns the circuit
/// without a witness.
pub fn cli<C: ConstraintSynthesizer<Fr>>(circuit: impl Fn() -> C) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(
        circuit,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        },
    }
}

fn run<C: ConstraintSynthesizer<Fr>>(circuit: impl Fn() -> C, args: &[&str]) -> Result<()> {
    match *args {
        ["new", ptau, out] => {
            let pk = load_params(ptau, circuit())?.derive_unblinded_keys(circuit())?;
            let state: State = (pk, Vec::new());
            save(out, &state)
        },
        ["contribute", input, out] => {
            let (mut pk, mut steps) = load(input)?;
            steps.push(contribute_delta(&mut pk, &mut OsRng));
            print_step(steps.len(), &steps[steps.len() - 1])?;
            save(out, &(pk, steps))
        },
        ["beacon", input, out, beacon, iterations] => {
            let (mut pk, mut steps) = load(input)?;
            let step =
                contribute_delta_from_beacon(&mut pk, &from_hex(beacon)?, iterations.parse()?);
            steps.push(step);
            print_step(steps.len(), &steps[steps.len() - 1])?;
            save(out, &(pk, steps))
        },
        ["verify", ptau, input] => load_verified(circuit, ptau, input).map(|_| ()),
        ["verify-beacon", before, after, beacon, iterations] => {
            let (prev, prev_steps) = load(before)?;
            let (next, steps) = load(after)?;
            let valid = steps.split_last().is_some_and(|(last, rest)| {
                rest == prev_steps
                    && from_hex(beacon).is_ok_and(|b| {
                        iterations
                            .parse()
                            .is_ok_and(|n| verify_delta_beacon(&prev, &next, last, &b, n))
                    })
            });
            if !valid {
                return Err("INVALID: the last contribution is not this beacon".into());
            }
            println!("OK: the last contribution is this beacon");
            Ok(())
        },
        ["export", ptau, input, dir] => {
            let pk = load_verified(circuit, ptau, input)?;
            fs::create_dir_all(dir)?;
            save(Path::new(dir).join("pk.bin"), &pk)?;
            save(Path::new(dir).join("vk.bin"), &pk.vk)
        },
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptau::tests::write_ptau;
    use ark_relations::{
        gr1cs::{ConstraintSystemRef, SynthesisError},
        lc,
    };
    use ark_std::rand::{rngs::StdRng, SeedableRng};

    /// `x^(2^squarings) = y` with public `y`.
    #[derive(Clone)]
    struct Squares(usize);

    impl ConstraintSynthesizer<Fr> for Squares {
        fn generate_constraints(
            self,
            cs: ConstraintSystemRef<Fr>,
        ) -> std::result::Result<(), SynthesisError> {
            let missing = || Err(SynthesisError::AssignmentMissing);
            let y = cs.new_input_variable(missing)?;
            let mut x = cs.new_witness_variable(missing)?;
            for i in 0..self.0 {
                let next = if i + 1 == self.0 {
                    y
                } else {
                    cs.new_witness_variable(missing)?
                };
                cs.enforce_r1cs_constraint(|| lc!() + x, || lc!() + x, || lc!() + next)?;
                x = next;
            }
            Ok(())
        }
    }

    #[test]
    fn runs_for_another_circuit() {
        let dir = std::env::temp_dir().join(format!("unigroth-ceremony-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let (ptau, first, second, keys) = (path("pot"), path("0"), path("1"), path("keys"));
        let params = UniversalParams::<Bn254>::setup(8, &mut StdRng::seed_from_u64(1));
        fs::write(&ptau, write_ptau(&params)).unwrap();

        let circuit = || Squares(3);
        run(circuit, &["new", &ptau, &first]).unwrap();
        run(circuit, &["export", &ptau, &first, &keys]).unwrap_err();
        run(circuit, &["contribute", &first, &second]).unwrap();
        run(circuit, &["contribute", &first, &second]).unwrap_err();
        run(|| Squares(2), &["verify", &ptau, &second]).unwrap_err();
        run(circuit, &["export", &ptau, &second, &keys]).unwrap();
        assert!(Path::new(&keys).join("vk.bin").exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}
