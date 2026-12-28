//! Multi-party trusted setup for the auth circuit, on top of a public
//! Powers of Tau file. The keys are safe if one contributor was honest.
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
};

use ark_bn254::{Bn254, Fr};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisMode};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use unigroth::{
    auth::{mimc_round_constants, AuthCircuit},
    ptau::read_ptau,
    universal_setup::{
        contribute_delta, contribute_delta_from_beacon, verify_delta_beacon, DeltaContribution,
    },
    ProvingKey, UniversalParams,
};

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

fn circuit() -> AuthCircuit<Fr> {
    AuthCircuit::empty(mimc_round_constants())
}

fn load_params(path: &str) -> Result<UniversalParams<Bn254>> {
    let cs = ConstraintSystem::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    circuit().generate_constraints(cs.clone())?;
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

fn load_verified(ptau: &str, path: &str) -> Result<ProvingKey<Bn254>> {
    let (pk, steps) = load(path)?;
    if !load_params(ptau)?.verify_keys(circuit(), &pk, &steps)? {
        return Err("INVALID: these keys do not follow from this .ptau and transcript".into());
    }
    for (i, step) in steps.iter().enumerate() {
        print_step(i + 1, step)?;
    }
    println!("OK: valid after {} contribution(s)", steps.len());
    Ok(pk)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new", ptau, out] => {
            let pk = load_params(ptau)?.derive_unblinded_keys(circuit())?;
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
        ["verify", ptau, input] => load_verified(ptau, input).map(|_| ()),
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
            let pk = load_verified(ptau, input)?;
            fs::create_dir_all(dir)?;
            save(Path::new(dir).join("pk.bin"), &pk)?;
            save(Path::new(dir).join("vk.bin"), &pk.vk)
        },
        _ => Err(USAGE.into()),
    }
}
