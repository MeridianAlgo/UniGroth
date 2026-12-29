//! # Polynomial Commitment Schemes
//!
//! Implements two transparent (no trusted setup) polynomial commitment schemes:
//!
//! - **FRI** (Fast Reed-Solomon IOP of Proximity): Hash-based, plausibly
//!   post-quantum, O(log² n) proofs.  Uses Merkle trees over SHA-256. This is
//!   a low-degree test only: it does not open the polynomial at a point.
//! - **IPA** (Inner Product Argument): Pedersen-commitment based (Halo2 /
//!   Bulletproofs style), O(log n) rounds, no pairing.
//!
//! A [`CommitmentScheme`] enum provides a unified metadata API, which also
//! documents KZG (implemented in [`crate::kzg`]).
//!
//! ## Example — FRI
//! ```rust,ignore
//! use unigroth::commitment::{FriConfig, fri_commit, fri_prove, fri_verify};
//! use ark_bn254::Fr;
//! use ark_std::{rand::SeedableRng, rand::rngs::StdRng};
//!
//! let mut rng = StdRng::seed_from_u64(42);
//! let cfg  = FriConfig::new(128, 4);
//! // Degree below 4, evaluated on 16 points (blowup 4).
//! let coeffs: Vec<Fr> = (0..4).map(|_| Fr::rand(&mut rng)).collect();
//! let evals = Radix2EvaluationDomain::<Fr>::new(16).unwrap().fft(&coeffs);
//! let comm  = fri_commit(&evals, &cfg);
//! let proof = fri_prove(&evals, &cfg);
//! assert!(fri_verify(&comm, &proof, &cfg));
//! ```
//!
//! ## Example — IPA
//! ```rust,ignore
//! use unigroth::commitment::{IpaConfig, ipa_commit, ipa_prove, ipa_verify};
//! use ark_bn254::{Fr, G1Projective as G};
//! use ark_std::{rand::SeedableRng, rand::rngs::StdRng, UniformRand};
//!
//! let mut rng = StdRng::seed_from_u64(99);
//! let n = 8;
//! let cfg      = IpaConfig::<G>::setup(n, &mut rng);
//! let coeffs: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
//! let blinding = Fr::rand(&mut rng);
//! let comm     = ipa_commit(&coeffs, blinding, &cfg);
//! let z        = Fr::rand(&mut rng);
//! // eval  = Σ coeffs[i] * z^i
//! let eval     = coeffs.iter().enumerate()
//!     .map(|(i, c)| *c * z.pow([i as u64]))
//!     .sum::<Fr>();
//! let proof    = ipa_prove(&coeffs, z, blinding, &cfg, &mut rng);
//! assert!(ipa_verify(&comm, &proof, z, eval, &cfg));
//! ```

use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField, UniformRand};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::CanonicalSerialize;
use ark_std::{rand::RngCore, vec, vec::Vec};
use sha2::{Digest, Sha256};

// ─── Internal helpers ────────────────────────────────────────────────────────

/// Serialize a field element to a fixed-length byte vector (compressed).
fn field_to_bytes<F: PrimeField>(f: &F) -> Vec<u8> {
    let mut buf = Vec::new();
    f.serialize_compressed(&mut buf)
        .expect("serialize field elem");
    buf
}

/// Serialize a group element to a fixed-length byte vector (compressed).
fn group_to_bytes<G: CurveGroup>(g: &G) -> Vec<u8> {
    let aff = g.into_affine();
    let mut buf = Vec::new();
    aff.serialize_compressed(&mut buf)
        .expect("serialize group elem");
    buf
}

/// SHA-256 of arbitrary bytes, returned as a 32-byte array.
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

// ─── Part 1: FRI ─────────────────────────────────────────────────────────────

/// Configuration for FRI.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FriConfig {
    /// Target security level in bits (typically 128).
    pub security_bits: usize,
    /// Domain size divided by the degree bound; a power of two ≥ 2.
    pub blowup_factor: usize,
    /// Number of positions checked per proof.
    pub num_queries: usize,
}

impl FriConfig {
    /// Choose the query count for `security_bits`.
    ///
    /// Each query catches a word far from every low-degree one with
    /// probability about `1 − √ρ`, where `ρ = 1/blowup_factor`: the proven
    /// Johnson-bound regime ([BCIKS20](https://eprint.iacr.org/2020/654)). That
    /// needs twice the queries of the unproven "capacity" estimate.
    ///
    /// # Panics
    /// If `blowup_factor` is not a power of two ≥ 2.
    pub fn new(security_bits: usize, blowup_factor: usize) -> Self {
        assert!(
            blowup_factor >= 2 && blowup_factor.is_power_of_two(),
            "blowup_factor must be a power of two of at least 2"
        );
        let log2_blowup = blowup_factor.trailing_zeros() as usize;
        Self {
            security_bits,
            blowup_factor,
            num_queries: (2 * security_bits).div_ceil(log2_blowup),
        }
    }

    /// Proof size in bytes for polynomials of degree below `degree_bound`,
    /// with 32-byte field elements.
    pub fn proof_size_estimate(&self, degree_bound: usize) -> usize {
        let mut size = degree_bound.next_power_of_two() * self.blowup_factor;
        let (mut per_query, mut roots) = (0, 0);
        while size > self.blowup_factor {
            let depth = (size / 2).trailing_zeros() as usize;
            per_query += 2 * 32 + depth * 32;
            roots += 32;
            size /= 2;
        }
        self.num_queries * per_query + roots + 32
    }
}

/// Commitment to a word: the evaluations of a polynomial over the subgroup of
/// size `domain_size`, in natural order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriCommitment {
    /// Merkle root over the pairs `(f(x), f(−x))`.
    pub merkle_root: [u8; 32],
    /// Number of evaluation points.
    pub domain_size: usize,
    /// The claim: the polynomial has degree below this.
    pub degree_bound: usize,
}

/// The two values that fold together at one position, with their Merkle path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriOpening<F: PrimeField> {
    /// `f(x)` and `f(−x)`.
    pub values: [F; 2],
    /// Sibling hashes from the leaf up.
    pub path: Vec<[u8; 32]>,
}

/// Proof that a committed word is close to a low-degree polynomial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriProof<F: PrimeField> {
    /// Merkle root of each layer, starting with the commitment's.
    pub roots: Vec<[u8; 32]>,
    /// The constant that the last layer folds to.
    pub final_value: F,
    /// For each query, one opening per layer.
    pub queries: Vec<Vec<FriOpening<F>>>,
}

fn fri_leaf<F: PrimeField>(values: &[F; 2]) -> [u8; 32] {
    let mut data = vec![0u8];
    data.extend(field_to_bytes(&values[0]));
    data.extend(field_to_bytes(&values[1]));
    sha256(&data)
}

fn fri_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = [1u8; 65];
    data[1..33].copy_from_slice(left);
    data[33..].copy_from_slice(right);
    sha256(&data)
}

/// The pair at `index`: `f(x)` and `f(−x)` sit half a domain apart.
fn fri_pair<F: PrimeField>(evals: &[F], index: usize) -> [F; 2] {
    [evals[index], evals[index + evals.len() / 2]]
}

/// Merkle tree over the pairs of a layer, as a heap: the root is at index 1.
fn fri_tree<F: PrimeField>(evals: &[F]) -> Vec<[u8; 32]> {
    let n = evals.len() / 2;
    let mut tree = vec![[0u8; 32]; 2 * n];
    for i in 0..n {
        tree[n + i] = fri_leaf(&fri_pair(evals, i));
    }
    for i in (1..n).rev() {
        tree[i] = fri_node(&tree[2 * i], &tree[2 * i + 1]);
    }
    tree
}

/// Fold `f(x) = g(x²) + x·h(x²)` to `g + r·h` at one point, given `1/x`.
fn fri_fold<F: PrimeField>([pos, neg]: [F; 2], r: F, x_inv: F, half: F) -> F {
    (pos + neg + r * (pos - neg) * x_inv) * half
}

/// The evaluation domain, if the sizes make sense: at least one fold, and
/// supported by the field.
fn fri_domain<F: PrimeField>(size: usize, blowup: usize) -> Option<Radix2EvaluationDomain<F>> {
    let valid = blowup >= 2 && blowup.is_power_of_two() && size.is_power_of_two() && size > blowup;
    Radix2EvaluationDomain::new(size).filter(|d| valid && d.size() == size)
}

/// Running hash of everything the prover has sent.
struct FriTranscript([u8; 32]);

impl FriTranscript {
    fn new<F: PrimeField>(domain_size: usize, config: &FriConfig) -> Self {
        let mut data = crate::config::DOMAIN_FRI.to_vec();
        for n in [domain_size, config.blowup_factor, config.num_queries] {
            data.extend((n as u64).to_le_bytes());
        }
        data.extend(F::MODULUS.to_bytes_le());
        Self(sha256(&data))
    }

    fn absorb(&mut self, bytes: &[u8]) {
        self.0 = sha256(&[&self.0[..], bytes].concat());
    }

    /// Fold challenge from 64 hash bytes, so it is close to uniform.
    fn challenge<F: PrimeField>(&self) -> F {
        let lo = sha256(&[&self.0[..], b"fold0"].concat());
        let hi = sha256(&[&self.0[..], b"fold1"].concat());
        F::from_le_bytes_mod_order(&[lo, hi].concat())
    }

    /// Position of query `q` among `n` pairs; `n` is a power of two.
    fn query(&self, q: usize, n: usize) -> usize {
        let hash = sha256(&[&self.0[..], b"query", &(q as u64).to_le_bytes()].concat());
        let mut word = [0u8; 8];
        word.copy_from_slice(&hash[..8]);
        (u64::from_le_bytes(word) & (n as u64 - 1)) as usize
    }
}

/// Commit to the evaluations of a polynomial over the subgroup of size
/// `evals.len()`, claiming degree below `evals.len() / blowup_factor`.
///
/// # Panics
/// If `evals.len()` is not a power of two larger than the blowup factor, or is
/// larger than the field's two-adic subgroup.
pub fn fri_commit<F: PrimeField>(evals: &[F], config: &FriConfig) -> FriCommitment {
    assert!(
        fri_domain::<F>(evals.len(), config.blowup_factor).is_some(),
        "unsupported FRI domain size"
    );
    FriCommitment {
        merkle_root: fri_tree(evals)[1],
        domain_size: evals.len(),
        degree_bound: evals.len() / config.blowup_factor,
    }
}

/// Prove that `evals` is close to a polynomial of degree below
/// `evals.len() / blowup_factor`. If it is not, the proof does not verify.
///
/// Not zero-knowledge: queries reveal evaluations.
///
/// # Panics
/// As [`fri_commit`].
pub fn fri_prove<F: PrimeField>(evals: &[F], config: &FriConfig) -> FriProof<F> {
    let domain =
        fri_domain::<F>(evals.len(), config.blowup_factor).expect("unsupported FRI domain size");
    let half = F::from(2u64).inverse().expect("odd characteristic");
    let mut transcript = FriTranscript::new::<F>(evals.len(), config);
    let mut generator_inv = domain.group_gen_inv();
    let mut evals = evals.to_vec();
    let mut layers = Vec::new();

    while evals.len() > config.blowup_factor {
        let tree = fri_tree(&evals);
        transcript.absorb(&tree[1]);
        let r: F = transcript.challenge();
        let mut x_inv = F::one();
        let folded = (0..evals.len() / 2)
            .map(|i| {
                let value = fri_fold(fri_pair(&evals, i), r, x_inv, half);
                x_inv *= generator_inv;
                value
            })
            .collect();
        generator_inv.square_in_place();
        layers.push((core::mem::replace(&mut evals, folded), tree));
    }
    let final_value = evals[0];
    transcript.absorb(&field_to_bytes(&final_value));

    let queries = (0..config.num_queries)
        .map(|q| {
            let mut index = transcript.query(q, domain.size() / 2);
            layers
                .iter()
                .map(|(evals, tree)| {
                    let n = evals.len() / 2;
                    index %= n;
                    let mut path = Vec::new();
                    let mut node = n + index;
                    while node > 1 {
                        path.push(tree[node ^ 1]);
                        node /= 2;
                    }
                    FriOpening {
                        values: fri_pair(evals, index),
                        path,
                    }
                })
                .collect()
        })
        .collect();

    FriProof {
        roots: layers.iter().map(|(_, tree)| tree[1]).collect(),
        final_value,
        queries,
    }
}

/// Check that the committed word is close to a polynomial of degree below
/// `commitment.degree_bound`.
///
/// Every query checks the Merkle path and the fold into the next layer, down
/// to the final constant. `config` must be the verifier's own choice, not the
/// prover's. Malformed input returns `false`.
pub fn fri_verify<F: PrimeField>(
    commitment: &FriCommitment,
    proof: &FriProof<F>,
    config: &FriConfig,
) -> bool {
    let size = commitment.domain_size;
    let Some(domain) = fri_domain::<F>(size, config.blowup_factor) else {
        return false;
    };
    let num_layers = (size / config.blowup_factor).trailing_zeros() as usize;
    if config.num_queries == 0
        || commitment.degree_bound != size / config.blowup_factor
        || proof.roots.len() != num_layers
        || proof.roots[0] != commitment.merkle_root
        || proof.queries.len() != config.num_queries
    {
        return false;
    }

    let mut transcript = FriTranscript::new::<F>(size, config);
    let mut generator_inv = domain.group_gen_inv();
    // Challenge and inverse domain generator of each layer.
    let layers: Vec<(F, F)> = proof
        .roots
        .iter()
        .map(|root| {
            transcript.absorb(root);
            let layer = (transcript.challenge(), generator_inv);
            generator_inv.square_in_place();
            layer
        })
        .collect();
    transcript.absorb(&field_to_bytes(&proof.final_value));
    let half = F::from(2u64).inverse().expect("odd characteristic");

    proof.queries.iter().enumerate().all(|(q, openings)| {
        if openings.len() != num_layers {
            return false;
        }
        let mut index = transcript.query(q, size / 2);
        let mut folded = None;
        for (i, opening) in openings.iter().enumerate() {
            let n = size >> (i + 1);
            // The previous fold landed on one half of this layer.
            let side = index / n;
            index %= n;
            if folded.is_some_and(|value| value != opening.values[side])
                || opening.path.len() != n.trailing_zeros() as usize
            {
                return false;
            }
            let mut hash = fri_leaf(&opening.values);
            for (level, sibling) in opening.path.iter().enumerate() {
                hash = if (index >> level) & 1 == 0 {
                    fri_node(&hash, sibling)
                } else {
                    fri_node(sibling, &hash)
                };
            }
            if hash != proof.roots[i] {
                return false;
            }
            let (r, generator_inv) = layers[i];
            let x_inv = generator_inv.pow([index as u64]);
            folded = Some(fri_fold(opening.values, r, x_inv, half));
        }
        folded == Some(proof.final_value)
    })
}

// ─── Part 2: IPA ─────────────────────────────────────────────────────────────

/// Configuration for the IPA (Inner Product Argument) commitment scheme.
///
/// Stores the Pedersen generator vectors sampled during setup.
#[derive(Clone, Debug)]
pub struct IpaConfig<G: CurveGroup> {
    /// Independent random generators `G_0, ..., G_{n-1}` used for the commitment.
    pub generators: Vec<G::Affine>,
    /// Blinding generator `H` (independent from `generators`).
    pub h: G::Affine,
    /// Generator `U` that carries the inner product `<a, b>` inside the argument.
    pub u: G::Affine,
    /// Number of coefficients (and generators) `n`.
    pub domain_size: usize,
}

impl<G: CurveGroup> IpaConfig<G>
where
    G::ScalarField: UniformRand,
{
    /// Sample `n + 2` independent random generators and return an `IpaConfig`.
    ///
    /// The first `n` generators become `generators`, then `h`, then `u`.
    pub fn setup(n: usize, rng: &mut impl RngCore) -> Self {
        let all: Vec<G> = (0..n + 2).map(|_| G::rand(rng)).collect();
        let mut all = G::normalize_batch(&all);
        let u = all.pop().expect("n + 2 >= 2");
        let h = all.pop().expect("n + 1 >= 1");
        Self {
            generators: all,
            h,
            u,
            domain_size: n,
        }
    }

    /// Estimate proof size in bytes.
    ///
    /// An IPA proof contains `2 * log2(n)` group elements plus 2 field elements.
    /// Using 32 bytes per compressed group element and 32 bytes per field element.
    pub fn proof_size_bytes(&self) -> usize {
        let log2_n = (self.domain_size.next_power_of_two()).trailing_zeros() as usize;
        2 * log2_n * 32 + 2 * 32
    }
}

/// A Pedersen commitment to a coefficient vector.
///
/// `C = <a, G> + r * H = Σ aᵢ Gᵢ + r H`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpaCommitment<G: CurveGroup> {
    /// The committed group element.
    pub commitment: G,
}

/// An IPA proof of evaluation (Bulletproofs / Halo2 style).
///
/// Proves that a committed polynomial `f` satisfies `f(z) = v`. The claimed
/// value is folded into the commitment through the generator `U`, so the
/// cross terms `<a_lo, b_hi>` and `<a_hi, b_lo>` are bound by `L` and `R`
/// rather than sent as free scalars.
#[derive(Clone, Debug)]
pub struct IpaProof<G: CurveGroup> {
    /// Left cross-term `L = <a_lo, G_hi> + <a_lo, b_hi>·U + r_L·H` per round.
    pub l_vec: Vec<G>,
    /// Right cross-term `R = <a_hi, G_lo> + <a_hi, b_lo>·U + r_R·H` per round.
    pub r_vec: Vec<G>,
    /// Final single coefficient `a` after all rounds.
    pub a_final: G::ScalarField,
    /// Final blinding scalar.
    pub blinding_final: G::ScalarField,
}

// ─── IPA helpers ─────────────────────────────────────────────────────────────

/// Compute a multi-scalar multiplication (MSM) of scalars against affine points.
fn msm<G: CurveGroup>(points: &[G::Affine], scalars: &[G::ScalarField]) -> G {
    assert_eq!(points.len(), scalars.len());
    G::msm(points, scalars).unwrap_or(G::zero())
}

/// Derive a Fiat-Shamir challenge for IPA from a transcript hash.
fn ipa_challenge<G: CurveGroup>(transcript: &mut Vec<u8>, l: &G, r: &G) -> G::ScalarField {
    let mut data = transcript.clone();
    data.extend_from_slice(&group_to_bytes(l));
    data.extend_from_slice(&group_to_bytes(r));
    let hash = sha256(&data);
    // extend transcript
    transcript.extend_from_slice(&hash);
    G::ScalarField::from_le_bytes_mod_order(&hash)
}

/// Transcript prefix binding the commitment, evaluation point and claimed value.
fn ipa_transcript<G: CurveGroup>(
    commitment: &G,
    eval_point: &G::ScalarField,
    eval_value: &G::ScalarField,
) -> Vec<u8> {
    let mut transcript = crate::config::DOMAIN_IPA.to_vec();
    transcript.extend_from_slice(&group_to_bytes(commitment));
    transcript.extend_from_slice(&field_to_bytes(eval_point));
    transcript.extend_from_slice(&field_to_bytes(eval_value));
    transcript
}

/// Compute `b` vector for evaluation at point `z` of length `n`.
///
/// The IPA evaluation trick uses basis `b = [1, z, z², ..., z^{n-1}]`
/// so that `<a, b> = f(z)` when `a` holds the polynomial coefficients.
fn powers_of_z<F: PrimeField>(z: F, n: usize) -> Vec<F> {
    let mut b = Vec::with_capacity(n);
    let mut cur = F::one();
    for _ in 0..n {
        b.push(cur);
        cur *= z;
    }
    b
}

/// Inner product of two scalar vectors.
fn inner_product<F: PrimeField>(a: &[F], b: &[F]) -> F {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(x, y)| *x * y).sum()
}

// ─── IPA operations ───────────────────────────────────────────────────────────

/// Commit to a coefficient vector using Pedersen commitments.
///
/// `C = Σ coeffs[i] * G[i] + blinding * H`
pub fn ipa_commit<G: CurveGroup>(
    coeffs: &[G::ScalarField],
    blinding: G::ScalarField,
    config: &IpaConfig<G>,
) -> IpaCommitment<G> {
    assert_eq!(coeffs.len(), config.domain_size);
    let commitment = msm::<G>(&config.generators, coeffs) + config.h.into_group() * blinding;
    IpaCommitment { commitment }
}

/// Prove that the committed polynomial evaluates to `f(eval_point)`.
///
/// Recursive halving: each round sends `L`, `R`, derives a Fiat-Shamir
/// challenge `u`, and folds `a' = a_lo + u·a_hi`, `b' = b_lo + u⁻¹·b_hi`,
/// `G' = G_lo + u⁻¹·G_hi` until one element remains.
pub fn ipa_prove<G: CurveGroup>(
    coeffs: &[G::ScalarField],
    eval_point: G::ScalarField,
    blinding: G::ScalarField,
    config: &IpaConfig<G>,
    rng: &mut impl RngCore,
) -> IpaProof<G>
where
    G::ScalarField: UniformRand,
{
    let n = config.domain_size;
    assert!(n.is_power_of_two(), "domain_size must be a power of two");
    assert_eq!(coeffs.len(), n);

    let mut a = coeffs.to_vec();
    let mut b = powers_of_z(eval_point, n);
    let mut generators: Vec<G::Affine> = config.generators.clone();
    let mut blind = blinding;
    let u_gen = config.u.into_group();
    let h_gen = config.h.into_group();

    let mut l_vec: Vec<G> = Vec::new();
    let mut r_vec: Vec<G> = Vec::new();

    let comm = ipa_commit::<G>(coeffs, blinding, config);
    let eval_value = inner_product(&a, &b);
    let mut transcript = ipa_transcript(&comm.commitment, &eval_point, &eval_value);

    let mut cur_n = n;
    while cur_n > 1 {
        let half = cur_n / 2;

        let (a_lo, a_hi) = a.split_at(half);
        let (b_lo, b_hi) = b.split_at(half);
        let (g_lo, g_hi) = generators.split_at(half);

        let r_l = G::ScalarField::rand(rng);
        let r_r = G::ScalarField::rand(rng);

        let l: G = msm::<G>(g_hi, a_lo) + u_gen * inner_product(a_lo, b_hi) + h_gen * r_l;
        let r: G = msm::<G>(g_lo, a_hi) + u_gen * inner_product(a_hi, b_lo) + h_gen * r_r;

        l_vec.push(l);
        r_vec.push(r);

        let u: G::ScalarField = ipa_challenge::<G>(&mut transcript, &l, &r);
        let u_inv = u.inverse().unwrap_or(G::ScalarField::from(1u64));

        let new_a: Vec<G::ScalarField> = a_lo
            .iter()
            .zip(a_hi.iter())
            .map(|(lo, hi)| *lo + u * hi)
            .collect();
        let new_b: Vec<G::ScalarField> = b_lo
            .iter()
            .zip(b_hi.iter())
            .map(|(lo, hi)| *lo + u_inv * hi)
            .collect();
        let new_g: Vec<G> = g_lo
            .iter()
            .zip(g_hi.iter())
            .map(|(lo, hi)| lo.into_group() + *hi * u_inv)
            .collect();

        // P' = P + u⁻¹·L + u·R, so the blinding folds the same way.
        blind = r_l * u_inv + blind + r_r * u;

        a = new_a;
        b = new_b;
        generators = G::normalize_batch(&new_g);
        cur_n = half;
    }

    IpaProof {
        l_vec,
        r_vec,
        a_final: a[0],
        blinding_final: blind,
    }
}

/// Verify an IPA proof.
///
/// With `P = C + v·U`, checks
/// `P + Σ (u_k⁻¹·L_k + u_k·R_k) == a·G_final + (a·b_final)·U + blinding·H`,
/// where `G_final = <s, G>` and `b_final = <s, (1, z, …, z^{n-1})>` for the
/// folding coefficients `s` derived from the challenges.
pub fn ipa_verify<G: CurveGroup>(
    commitment: &IpaCommitment<G>,
    proof: &IpaProof<G>,
    eval_point: G::ScalarField,
    eval_value: G::ScalarField,
    config: &IpaConfig<G>,
) -> bool {
    let n = config.domain_size;
    if !n.is_power_of_two() || config.generators.len() != n {
        return false;
    }
    let num_rounds = n.trailing_zeros() as usize;
    if proof.l_vec.len() != num_rounds || proof.r_vec.len() != num_rounds {
        return false;
    }

    // Recompute Fiat-Shamir challenges and fold the commitment.
    let mut transcript = ipa_transcript(&commitment.commitment, &eval_point, &eval_value);
    let u_gen = config.u.into_group();
    let mut p = commitment.commitment + u_gen * eval_value;
    // s[i] = Π_k u_k^{-bit_k(i)}, where round k fixes the k-th most significant bit.
    let mut s = vec![G::ScalarField::from(1u64)];
    for (l, r) in proof.l_vec.iter().zip(proof.r_vec.iter()) {
        let u = ipa_challenge::<G>(&mut transcript, l, r);
        let Some(u_inv) = u.inverse() else {
            return false;
        };
        p += *l * u_inv + *r * u;
        s = s.iter().flat_map(|x| [*x, *x * u_inv]).collect();
    }

    let g_final = msm::<G>(&config.generators, &s);
    let b_final = inner_product(&s, &powers_of_z(eval_point, n));

    let expected = g_final * proof.a_final
        + u_gen * (proof.a_final * b_final)
        + config.h.into_group() * proof.blinding_final;

    p == expected
}

// ─── Part 3: CommitmentScheme enum ───────────────────────────────────────────

/// Unified metadata API for polynomial commitment schemes used in UniGroth.
///
/// Provides scheme-level properties without generic parameters, useful for
/// configuration, logging, and benchmarking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitmentScheme {
    /// KZG polynomial commitment (requires trusted setup).
    /// Implementation lives in [`crate::kzg`].
    Kzg,
    /// FRI polynomial commitment (transparent, hash-based).
    Fri(FriConfig),
    /// IPA polynomial commitment (transparent, discrete-log-based).
    Ipa,
}

impl CommitmentScheme {
    /// Human-readable scheme name.
    pub fn name(&self) -> &'static str {
        match self {
            CommitmentScheme::Kzg => "KZG",
            CommitmentScheme::Fri(_) => "FRI",
            CommitmentScheme::Ipa => "IPA",
        }
    }

    /// Whether this scheme requires a trusted setup ceremony.
    ///
    /// Returns `true` only for KZG, which requires a Powers-of-Tau ceremony.
    pub fn requires_trusted_setup(&self) -> bool {
        matches!(self, CommitmentScheme::Kzg)
    }

    /// Whether this scheme is transparent (no trusted setup).
    pub fn is_transparent(&self) -> bool {
        !self.requires_trusted_setup()
    }

    /// Estimate the proof size in bytes for a given polynomial degree.
    pub fn proof_size_estimate(&self, degree: usize) -> usize {
        match self {
            CommitmentScheme::Kzg => {
                // KZG proof is a single G1 point (48 bytes BLS12-381, 32 bytes BN254)
                48
            },
            CommitmentScheme::Fri(cfg) => cfg.proof_size_estimate(degree),
            CommitmentScheme::Ipa => {
                // 2 * log2(n) group elements + 3 scalars
                let log2_n = (degree.next_power_of_two()).trailing_zeros() as usize;
                2 * log2_n * 32 + 3 * 32
            },
        }
    }

    /// Security level in bits provided by this scheme.
    pub fn security_level(&self) -> usize {
        match self {
            CommitmentScheme::Kzg => 128,
            CommitmentScheme::Fri(cfg) => cfg.security_bits,
            CommitmentScheme::Ipa => 128,
        }
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{Fr, G1Projective as G};
    use ark_std::{rand::rngs::StdRng, rand::SeedableRng, UniformRand};

    fn test_rng() -> StdRng {
        StdRng::seed_from_u64(0xdeadbeef_u64)
    }

    // ── FRI tests ──────────────────────────────────────────────────────────

    /// Evaluations over a domain of `n` points of a random polynomial with
    /// `coeffs` coefficients.
    fn fri_word(coeffs: usize, n: usize) -> Vec<Fr> {
        let mut rng = test_rng();
        let coeffs: Vec<Fr> = (0..coeffs).map(|_| Fr::rand(&mut rng)).collect();
        Radix2EvaluationDomain::<Fr>::new(n).unwrap().fft(&coeffs)
    }

    fn fri_accepts(evals: &[Fr], config: &FriConfig) -> bool {
        fri_verify(
            &fri_commit(evals, config),
            &fri_prove(evals, config),
            config,
        )
    }

    #[test]
    fn test_fri_config_creation() {
        assert_eq!(FriConfig::new(128, 4).num_queries, 128);
        assert_eq!(FriConfig::new(128, 8).num_queries, 86);
    }

    #[test]
    fn fri_accepts_low_degree() {
        for (blowup, n) in [(2, 4), (2, 64), (4, 8), (4, 64), (8, 256)] {
            let config = FriConfig::new(40, blowup);
            assert!(
                fri_accepts(&fri_word(n / blowup, n), &config),
                "{blowup} {n}"
            );
        }
        assert!(fri_accepts(&[Fr::from(0u64); 16], &FriConfig::new(40, 4)));
    }

    #[test]
    fn fri_rejects_high_degree() {
        let config = FriConfig::new(40, 4);
        // Random word, and a polynomial exactly one degree over the bound.
        assert!(!fri_accepts(&fri_word(64, 64), &config));
        assert!(!fri_accepts(&fri_word(17, 64), &config));
    }

    #[test]
    fn fri_rejects_tampering() {
        let config = FriConfig::new(40, 4);
        let word = fri_word(16, 64);
        let commitment = fri_commit(&word, &config);
        let proof = fri_prove(&word, &config);
        assert!(fri_verify(&commitment, &proof, &config));
        let one = Fr::from(1u64);

        let tampered: [fn(&mut FriProof<Fr>, Fr); 8] = [
            |p, one| p.final_value += one,
            |p, one| p.queries[0][0].values[0] += one,
            |p, one| p.queries[3][1].values[1] += one,
            |p, _| p.queries[0][0].path[0][0] ^= 1,
            |p, _| p.roots[1][0] ^= 1,
            |p, _| p.queries.truncate(1),
            |p, _| p.queries[0].clear(),
            |p, _| p.roots.clear(),
        ];
        for (i, tamper) in tampered.iter().enumerate() {
            let mut bad = proof.clone();
            tamper(&mut bad, one);
            assert!(!fri_verify(&commitment, &bad, &config), "case {i}");
        }

        // A proof for another word, a false degree claim, silly sizes.
        let other = fri_commit(&fri_word(15, 64), &config);
        assert!(!fri_verify(&other, &proof, &config));
        for (domain_size, degree_bound) in [(64, 8), (0, 0), (4, 1), (63, 15), (1 << 62, 1 << 60)] {
            let bad = FriCommitment {
                domain_size,
                degree_bound,
                ..commitment.clone()
            };
            assert!(!fri_verify(&bad, &proof, &config));
        }
        let no_queries = FriConfig {
            num_queries: 0,
            ..config
        };
        assert!(!fri_accepts(&word, &no_queries));
    }

    // ── IPA tests ──────────────────────────────────────────────────────────

    #[test]
    fn test_ipa_config_setup() {
        let mut rng = test_rng();
        let n = 8;
        let cfg = IpaConfig::<G>::setup(n, &mut rng);
        assert_eq!(cfg.generators.len(), n);
        assert_eq!(cfg.domain_size, n);
    }

    #[test]
    fn test_ipa_commit_deterministic() {
        let mut rng = test_rng();
        let n = 4;
        let cfg = IpaConfig::<G>::setup(n, &mut rng);
        let coeffs: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        let blinding = Fr::rand(&mut rng);

        let c1 = ipa_commit::<G>(&coeffs, blinding, &cfg);
        let c2 = ipa_commit::<G>(&coeffs, blinding, &cfg);

        assert_eq!(c1, c2, "IPA commitment must be deterministic");
    }

    #[test]
    fn test_ipa_prove_and_verify() {
        let mut rng = test_rng();
        let n = 8;
        let cfg = IpaConfig::<G>::setup(n, &mut rng);
        let coeffs: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        let blinding = Fr::rand(&mut rng);

        let comm = ipa_commit::<G>(&coeffs, blinding, &cfg);

        let z = Fr::rand(&mut rng);
        // Evaluate f(z) = Σ coeffs[i] * z^i
        let b = powers_of_z(z, n);
        let eval_value = inner_product(&coeffs, &b);

        let proof = ipa_prove::<G>(&coeffs, z, blinding, &cfg, &mut rng);
        assert!(
            ipa_verify::<G>(&comm, &proof, z, eval_value, &cfg),
            "valid IPA proof should verify"
        );
    }

    #[test]
    fn test_ipa_wrong_eval_fails() {
        let mut rng = test_rng();
        let n = 8;
        let cfg = IpaConfig::<G>::setup(n, &mut rng);
        let coeffs: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        let blinding = Fr::rand(&mut rng);

        let comm = ipa_commit::<G>(&coeffs, blinding, &cfg);

        let z = Fr::rand(&mut rng);
        let b = powers_of_z(z, n);
        let eval_value = inner_product(&coeffs, &b);
        let wrong_eval = eval_value + Fr::from(1u64);

        let proof = ipa_prove::<G>(&coeffs, z, blinding, &cfg, &mut rng);
        assert!(
            !ipa_verify::<G>(&comm, &proof, z, wrong_eval, &cfg),
            "IPA proof with wrong eval value must not verify"
        );
    }

    // ── CommitmentScheme enum tests ────────────────────────────────────────

    #[test]
    fn test_commitment_scheme_enum() {
        let kzg = CommitmentScheme::Kzg;
        assert_eq!(kzg.name(), "KZG");
        assert!(kzg.requires_trusted_setup());
        assert!(!kzg.is_transparent());
        assert_eq!(kzg.security_level(), 128);

        let fri = CommitmentScheme::Fri(FriConfig::new(128, 4));
        assert_eq!(fri.name(), "FRI");
        assert!(!fri.requires_trusted_setup());
        assert!(fri.is_transparent());
        assert_eq!(fri.security_level(), 128);

        let ipa = CommitmentScheme::Ipa;
        assert_eq!(ipa.name(), "IPA");
        assert!(!ipa.requires_trusted_setup());
        assert!(ipa.is_transparent());
        assert_eq!(ipa.security_level(), 128);
    }

    #[test]
    fn test_proof_size_estimates() {
        let cfg4 = FriConfig::new(128, 4);
        let cfg8 = FriConfig::new(128, 4);

        let size_small = CommitmentScheme::Fri(cfg4).proof_size_estimate(16);
        let size_large = CommitmentScheme::Fri(cfg8).proof_size_estimate(256);

        // Larger degree should produce a larger proof
        assert!(
            size_large > size_small,
            "FRI proof size should grow with degree: {} <= {}",
            size_large,
            size_small
        );
    }
}
