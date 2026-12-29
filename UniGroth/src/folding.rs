//! # Folding for relaxed R1CS
//!
//! Combines many instances of one circuit into a single instance of the same
//! size, following [Nova](https://eprint.iacr.org/2021/370) (section 4). The
//! verifier does two scalar multiplications per fold and checks one witness at
//! the end, instead of checking every witness.
//!
//! A *relaxed* instance satisfies `Az ∘ Bz = u·Cz + E` with `z = (u, x, w)`.
//! A fresh instance has `u = 1` and `E = 0`.
//!
//! ```text
//! prover:   (acc, acc_witness, T) = fold_prove(acc, acc_witness, instance, w)
//! verifier: acc = fold_verify(acc, instance, T)     for every instance
//! at last:  decide(acc, acc_witness)
//! ```
//!
//! ## Limits
//!
//! - **Not zero-knowledge.** Commitments are not hiding, and [`decide`] sees
//!   the folded witness.
//! - **Not IVC.** Nothing links one instance's output to the next one's input.
//!   Compare public inputs yourself, or put the fold verifier in a circuit,
//!   which this crate does not do.
//! - Commitments are binding only if nobody knows the SRS trapdoor.

use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{One, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use ark_std::{vec, vec::Vec};
use sha2::{Digest, Sha256};

use crate::kzg::UniversalSRS;

/// A sparse matrix: for each row, its `(coefficient, column)` entries.
pub type SparseMatrix<F> = Vec<Vec<(F, usize)>>;

/// Errors from the folding prover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldingError {
    /// A vector's length does not match the circuit.
    WrongLength,
    /// The SRS has fewer powers than the witness or constraint count.
    SrsTooSmall,
}

/// The circuit being folded: `Az ∘ Bz = Cz` with `z = (1, x, w)`.
#[derive(Clone, Debug)]
pub struct R1CSShape<F: PrimeField> {
    matrices: [SparseMatrix<F>; 3],
    num_public: usize,
    num_witness: usize,
    digest: [u8; 32],
}

impl<F: PrimeField> R1CSShape<F> {
    /// Column 0 is the constant 1, then the public inputs, then the witness.
    /// Returns `None` if the matrices differ in height or refer to a column
    /// that does not exist.
    pub fn new(
        a: SparseMatrix<F>,
        b: SparseMatrix<F>,
        c: SparseMatrix<F>,
        num_public: usize,
        num_witness: usize,
    ) -> Option<Self> {
        let columns = num_public.checked_add(num_witness)?.checked_add(1)?;
        let matrices = [a, b, c];
        let valid = matrices.iter().all(|m| {
            m.len() == matrices[0].len() && m.iter().flatten().all(|(_, col)| *col < columns)
        });
        if !valid {
            return None;
        }
        let mut bytes = Vec::new();
        (&matrices[0], &matrices[1], &matrices[2])
            .serialize_compressed(&mut bytes)
            .expect("serializing to a Vec cannot fail");
        (num_public as u64, num_witness as u64)
            .serialize_compressed(&mut bytes)
            .expect("serializing to a Vec cannot fail");
        Some(Self {
            matrices,
            num_public,
            num_witness,
            digest: Sha256::digest(&bytes).into(),
        })
    }

    fn num_constraints(&self) -> usize {
        self.matrices[0].len()
    }

    /// `(Az, Bz, Cz)` for `z = (u, x, w)`.
    fn products(&self, u: F, x: &[F], w: &[F]) -> [Vec<F>; 3] {
        let z = [&[u][..], x, w].concat();
        [0, 1, 2].map(|m| {
            self.matrices[m]
                .iter()
                .map(|row| row.iter().map(|(coeff, col)| *coeff * z[*col]).sum())
                .collect()
        })
    }
}

/// One statement to fold: public inputs and a commitment to the witness.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Instance<E: Pairing> {
    /// Commitment to the witness.
    pub w: E::G1Affine,
    /// Public inputs.
    pub x: Vec<E::ScalarField>,
}

impl<E: Pairing> Instance<E> {
    /// Commit to `witness` for a statement with public inputs `x`.
    pub fn new(
        srs: &UniversalSRS<E>,
        x: Vec<E::ScalarField>,
        witness: &[E::ScalarField],
    ) -> Result<Self, FoldingError> {
        Ok(Self {
            w: commit(srs, witness)?,
            x,
        })
    }
}

/// The folded instance that stands for every instance so far.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Accumulator<E: Pairing> {
    /// Commitment to the folded witness.
    pub w: E::G1Affine,
    /// Commitment to the error vector.
    pub e: E::G1Affine,
    /// Folded constant wire.
    pub u: E::ScalarField,
    /// Folded public inputs.
    pub x: Vec<E::ScalarField>,
}

impl<E: Pairing> From<Instance<E>> for Accumulator<E> {
    fn from(instance: Instance<E>) -> Self {
        Self {
            w: instance.w,
            e: E::G1Affine::zero(),
            u: E::ScalarField::one(),
            x: instance.x,
        }
    }
}

/// The prover's opening of an [`Accumulator`].
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct AccumulatorWitness<F: PrimeField> {
    /// Folded witness.
    pub w: Vec<F>,
    /// Error vector, one entry per constraint.
    pub e: Vec<F>,
}

impl<F: PrimeField> AccumulatorWitness<F> {
    /// Opening of a fresh instance: its witness and no error.
    pub fn new(shape: &R1CSShape<F>, witness: Vec<F>) -> Self {
        Self {
            w: witness,
            e: vec![F::zero(); shape.num_constraints()],
        }
    }
}

fn commit<E: Pairing>(
    srs: &UniversalSRS<E>,
    v: &[E::ScalarField],
) -> Result<E::G1Affine, FoldingError> {
    let bases = srs
        .powers_of_g
        .get(..v.len())
        .ok_or(FoldingError::SrsTooSmall)?;
    Ok(E::G1::msm_unchecked(bases, v).into_affine())
}

/// Fiat-Shamir challenge over everything both sides know.
fn challenge<E: Pairing>(
    shape: &R1CSShape<E::ScalarField>,
    acc: &Accumulator<E>,
    instance: &Instance<E>,
    cross_term: &E::G1Affine,
) -> E::ScalarField {
    let mut bytes = Vec::new();
    (acc, instance, cross_term)
        .serialize_compressed(&mut bytes)
        .expect("serializing to a Vec cannot fail");
    let hash = Sha256::new()
        .chain_update(crate::config::DOMAIN_FOLDING)
        .chain_update(shape.digest)
        .chain_update(&bytes);
    // 64 bytes, so the reduction is close to uniform.
    let lo: [u8; 32] = hash.clone().chain_update([0]).finalize().into();
    let hi: [u8; 32] = hash.chain_update([1]).finalize().into();
    E::ScalarField::from_le_bytes_mod_order(&[lo, hi].concat())
}

fn add_scaled<F: PrimeField>(a: &[F], b: &[F], r: F) -> Vec<F> {
    a.iter().zip(b).map(|(a, b)| *a + r * b).collect()
}

fn fold_instance<E: Pairing>(
    acc: &Accumulator<E>,
    instance: &Instance<E>,
    cross_term: &E::G1Affine,
    r: E::ScalarField,
) -> Accumulator<E> {
    Accumulator {
        w: (instance.w * r + acc.w).into_affine(),
        e: (*cross_term * r + acc.e).into_affine(),
        u: acc.u + r,
        x: add_scaled(&acc.x, &instance.x, r),
    }
}

/// Fold `instance` into `acc`. Returns the new accumulator, its opening, and
/// the cross-term commitment the verifier needs for [`fold_verify`].
///
/// Does not check that `witness` satisfies the circuit; if it does not,
/// [`decide`] rejects the result.
pub fn fold_prove<E: Pairing>(
    srs: &UniversalSRS<E>,
    shape: &R1CSShape<E::ScalarField>,
    acc: &Accumulator<E>,
    acc_witness: &AccumulatorWitness<E::ScalarField>,
    instance: &Instance<E>,
    witness: &[E::ScalarField],
) -> Result<
    (
        Accumulator<E>,
        AccumulatorWitness<E::ScalarField>,
        E::G1Affine,
    ),
    FoldingError,
> {
    if acc.x.len() != shape.num_public
        || instance.x.len() != shape.num_public
        || acc_witness.w.len() != shape.num_witness
        || witness.len() != shape.num_witness
        || acc_witness.e.len() != shape.num_constraints()
    {
        return Err(FoldingError::WrongLength);
    }
    let [a1, b1, c1] = shape.products(acc.u, &acc.x, &acc_witness.w);
    let [a2, b2, c2] = shape.products(E::ScalarField::one(), &instance.x, witness);
    // T = Az₁∘Bz₂ + Az₂∘Bz₁ − u₁·Cz₂ − Cz₁
    let t: Vec<E::ScalarField> = (0..shape.num_constraints())
        .map(|i| a1[i] * b2[i] + a2[i] * b1[i] - acc.u * c2[i] - c1[i])
        .collect();
    let cross_term = commit(srs, &t)?;
    let r = challenge(shape, acc, instance, &cross_term);
    Ok((
        fold_instance(acc, instance, &cross_term, r),
        AccumulatorWitness {
            w: add_scaled(&acc_witness.w, witness, r),
            e: add_scaled(&acc_witness.e, &t, r),
        },
        cross_term,
    ))
}

/// The verifier's side of [`fold_prove`]: recompute the accumulator without
/// any witness. Returns `None` for malformed input.
///
/// The verifier must run this for every instance itself. An accumulator that
/// arrives from the prover says nothing about which instances went into it.
pub fn fold_verify<E: Pairing>(
    shape: &R1CSShape<E::ScalarField>,
    acc: &Accumulator<E>,
    instance: &Instance<E>,
    cross_term: &E::G1Affine,
) -> Option<Accumulator<E>> {
    if acc.x.len() != shape.num_public
        || instance.x.len() != shape.num_public
        || instance.w.check().is_err()
        || cross_term.check().is_err()
    {
        return None;
    }
    let r = challenge(shape, acc, instance, cross_term);
    Some(fold_instance(acc, instance, cross_term, r))
}

/// Check the final accumulator. If this passes and the verifier computed `acc`
/// with [`fold_verify`], every folded instance has a valid witness.
///
/// Both commitments are recomputed, so the prover cannot pick an error vector
/// to suit a false witness.
pub fn decide<E: Pairing>(
    srs: &UniversalSRS<E>,
    shape: &R1CSShape<E::ScalarField>,
    acc: &Accumulator<E>,
    witness: &AccumulatorWitness<E::ScalarField>,
) -> bool {
    if acc.x.len() != shape.num_public
        || witness.w.len() != shape.num_witness
        || witness.e.len() != shape.num_constraints()
        || commit(srs, &witness.w) != Ok(acc.w)
        || commit(srs, &witness.e) != Ok(acc.e)
    {
        return false;
    }
    let [a, b, c] = shape.products(acc.u, &acc.x, &witness.w);
    (0..shape.num_constraints()).all(|i| (a[i] * b[i] - acc.u * c[i] - witness.e[i]).is_zero())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{Bn254, Fr, G1Affine};
    use ark_std::rand::{rngs::StdRng, SeedableRng};

    fn f(x: u64) -> Fr {
        Fr::from(x)
    }

    /// `y = x³ + x + 5`, which uses the constant wire.
    /// Columns: 1, y, x, x², x³.
    fn cubic() -> R1CSShape<Fr> {
        R1CSShape::new(
            vec![
                vec![(f(1), 2)],
                vec![(f(1), 3)],
                vec![(f(1), 4), (f(1), 2), (f(5), 0)],
            ],
            vec![vec![(f(1), 2)], vec![(f(1), 2)], vec![(f(1), 0)]],
            vec![vec![(f(1), 3)], vec![(f(1), 4)], vec![(f(1), 1)]],
            1,
            3,
        )
        .unwrap()
    }

    fn srs() -> UniversalSRS<Bn254> {
        UniversalSRS::setup(8, &mut StdRng::seed_from_u64(1))
    }

    fn statement(srs: &UniversalSRS<Bn254>, x: u64, y: u64) -> (Instance<Bn254>, Vec<Fr>) {
        let w = vec![f(x), f(x * x), f(x * x * x)];
        (Instance::new(srs, vec![f(y)], &w).unwrap(), w)
    }

    /// Fold statements as the prover, replay as the verifier, and decide.
    fn fold_all(statements: &[(u64, u64)]) -> bool {
        let (srs, shape) = (srs(), cubic());
        let (first, w) = statement(&srs, statements[0].0, statements[0].1);
        let mut acc = Accumulator::from(first);
        let mut verifier = acc.clone();
        let mut witness = AccumulatorWitness::new(&shape, w);
        for (x, y) in &statements[1..] {
            let (instance, w) = statement(&srs, *x, *y);
            let (next, next_witness, t) =
                fold_prove(&srs, &shape, &acc, &witness, &instance, &w).unwrap();
            verifier = fold_verify(&shape, &verifier, &instance, &t).unwrap();
            (acc, witness) = (next, next_witness);
            assert_eq!(acc, verifier);
        }
        decide(&srs, &shape, &verifier, &witness)
    }

    #[test]
    fn accepts_true_statements() {
        assert!(fold_all(&[(3, 35)]));
        assert!(fold_all(&[(3, 35), (2, 15), (4, 73), (1, 7)]));
    }

    #[test]
    fn rejects_one_false_statement_anywhere() {
        assert!(!fold_all(&[(3, 36)]));
        assert!(!fold_all(&[(3, 36), (2, 15), (4, 73)]));
        assert!(!fold_all(&[(3, 35), (2, 16), (4, 73)]));
        assert!(!fold_all(&[(3, 35), (2, 15), (4, 74)]));
    }

    /// The error vector used to be taken on trust: solving for it made any
    /// witness pass.
    #[test]
    fn rejects_an_error_vector_solved_for() {
        let (srs, shape) = (srs(), cubic());
        let (instance, w) = statement(&srs, 3, 36);
        let acc = Accumulator::from(instance);
        let [a, b, c] = shape.products(acc.u, &acc.x, &w);
        let e = (0..3).map(|i| a[i] * b[i] - acc.u * c[i]).collect();
        let forged = AccumulatorWitness { w, e };
        assert!(!decide(&srs, &shape, &acc, &forged));
        // The equation itself holds; only the commitment check stops it.
        let mut trusting = acc;
        trusting.e = commit(&srs, &forged.e).unwrap();
        assert!(decide(&srs, &shape, &trusting, &forged));
    }

    #[test]
    fn a_changed_cross_term_or_instance_fails() {
        let (srs, shape) = (srs(), cubic());
        let (first, w) = statement(&srs, 3, 35);
        let (second, w2) = statement(&srs, 2, 15);
        let acc = Accumulator::from(first);
        let witness = AccumulatorWitness::new(&shape, w);
        let (_, folded, t) = fold_prove(&srs, &shape, &acc, &witness, &second, &w2).unwrap();
        let replay = |instance: &Instance<Bn254>, t: &G1Affine| {
            decide(
                &srs,
                &shape,
                &fold_verify(&shape, &acc, instance, t).unwrap(),
                &folded,
            )
        };
        assert!(replay(&second, &t));
        assert!(!replay(&second, &G1Affine::generator()));
        let (other, _) = statement(&srs, 2, 16);
        assert!(!replay(&other, &t));
    }

    #[test]
    fn malformed_input_is_rejected() {
        let (srs, shape) = (srs(), cubic());
        let (instance, w) = statement(&srs, 3, 35);
        let acc = Accumulator::from(instance.clone());
        let mut long = instance.clone();
        long.x.push(f(1));
        let t = G1Affine::zero();
        assert!(fold_verify(&shape, &acc, &long, &t).is_none());
        let off_curve = G1Affine::new_unchecked(1u64.into(), 1u64.into());
        assert!(fold_verify(&shape, &acc, &instance, &off_curve).is_none());

        let mut witness = AccumulatorWitness::new(&shape, w.clone());
        assert_eq!(
            fold_prove(&srs, &shape, &acc, &witness, &instance, &w[..2]).unwrap_err(),
            FoldingError::WrongLength
        );
        witness.e.pop();
        assert!(!decide(&srs, &shape, &acc, &witness));
        assert_eq!(
            Instance::new(&srs, vec![], &[f(1); 64]).unwrap_err(),
            FoldingError::SrsTooSmall
        );

        // A column out of range, and matrices of different heights.
        let row = |col| vec![vec![(f(1), col)]];
        assert!(R1CSShape::new(row(3), row(0), row(0), 1, 1).is_none());
        assert!(R1CSShape::new(row(2), row(0), vec![], 1, 1).is_none());
    }
}
