//! The README quick start as a complete program. CI builds it as a separate
//! project to check that the crate works for a new user.

use ark_bn254::{Bn254, Fr};
use ark_relations::{
    gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError},
    lc,
};
use ark_snark::SNARK;
use ark_std::rand::rngs::OsRng;
use unigroth::Groth16;

/// Proves knowledge of `x` with `x * x = y`, where `y` is public.
#[derive(Clone)]
struct Square {
    x: Fr,
}

impl ConstraintSynthesizer<Fr> for Square {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let x = cs.new_witness_variable(|| Ok(self.x))?;
        let y = cs.new_input_variable(|| Ok(self.x * self.x))?;
        cs.enforce_r1cs_constraint(|| lc!() + x, || lc!() + x, || lc!() + y)
    }
}

fn main() -> Result<(), SynthesisError> {
    let circuit = Square { x: Fr::from(7u64) };
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut OsRng)?;
    let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut OsRng)?;
    assert!(Groth16::<Bn254>::verify(&vk, &[Fr::from(49u64)], &proof)?);
    assert!(!Groth16::<Bn254>::verify(&vk, &[Fr::from(50u64)], &proof)?);
    println!("proof verified");
    Ok(())
}
