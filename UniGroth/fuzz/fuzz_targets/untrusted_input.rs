//! Untrusted bytes must never panic a decoder or a verifier, and must never
//! verify against a key whose trapdoor nobody knows.
//!
//! `cargo +nightly fuzz run untrusted_input`

#![no_main]

use std::{io::Cursor, sync::LazyLock};

use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use ark_std::{
    rand::{rngs::StdRng, SeedableRng},
    UniformRand,
};
use libfuzzer_sys::fuzz_target;
use unigroth::{
    aggregation::verify_batch,
    key_compression::{verify_with_compressed_vk, CompressedVerifyingKey, VKOpeningProof},
    prepare_verifying_key,
    ptau::read_ptau,
    universal_setup::{verify_delta_chain, DeltaContribution, Phase1Proof, UniversalParams},
    verify_public_input_pok, verifying_key_valid, Groth16, PreparedVerifyingKey, Proof, ProvingKey,
    PublicInputPoK, VerifyingKey,
};

type E = Bn254;

/// Random points, so no proof for this key can be produced.
static KEY: LazyLock<PreparedVerifyingKey<E>> = LazyLock::new(|| {
    let rng = &mut StdRng::seed_from_u64(0);
    prepare_verifying_key(&VerifyingKey {
        alpha_g1: G1Affine::rand(rng),
        beta_g2: G2Affine::rand(rng),
        gamma_g2: G2Affine::rand(rng),
        delta_g2: G2Affine::rand(rng),
        gamma_abc_g1: vec![G1Affine::rand(rng), G1Affine::rand(rng)],
    })
});

fn decode<T: CanonicalDeserialize>(
    data: &[u8],
    compress: Compress,
    validate: Validate,
) -> Option<T> {
    T::deserialize_with_mode(data, compress, validate).ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    let compress = if kind & 0x80 == 0 {
        Compress::No
    } else {
        Compress::Yes
    };
    let (yes, no) = (Validate::Yes, Validate::No);

    match kind & 0x7f {
        // Unvalidated points: the verifiers themselves must reject bad ones.
        0 => {
            if let Some((proof, x)) = decode::<(Proof<E>, Fr)>(data, compress, no) {
                assert!(!Groth16::<E>::verify_proof(&KEY, &proof, &[x]).unwrap());
                assert!(!verify_batch(&KEY.vk, &[vec![x]], &[proof], &[]));
            }
        },
        1 => {
            if let Some((vk, proof, xs)) =
                decode::<(VerifyingKey<E>, Proof<E>, Vec<Fr>)>(data, compress, no)
            {
                if verifying_key_valid(&vk) {
                    let _ = Groth16::<E>::verify_proof(&prepare_verifying_key(&vk), &proof, &xs);
                    let _ = verify_batch(&vk, &[xs], &[proof], &[]);
                }
            }
        },
        2 => {
            if let Some((cvk, opening, proof, xs)) = decode::<(
                CompressedVerifyingKey<E>,
                VKOpeningProof<E>,
                Proof<E>,
                Vec<Fr>,
            )>(data, compress, yes)
            {
                let _ = verify_with_compressed_vk(&cvk, &opening, &proof, &xs);
            }
        },
        3 => {
            if let Some((pok, proof, x)) =
                decode::<(PublicInputPoK<E>, Proof<E>, Fr)>(data, compress, yes)
            {
                let _ = verify_public_input_pok(&KEY.vk, &[x], &proof, &pok);
            }
        },
        4 => {
            if let Some((params, steps)) =
                decode::<(UniversalParams<E>, Vec<Phase1Proof<E>>)>(data, compress, no)
            {
                let _ = params.verify_transcript(&steps);
            }
        },
        5 => {
            if let Some((prev, next, step)) =
                decode::<(UniversalParams<E>, UniversalParams<E>, Phase1Proof<E>)>(
                    data, compress, no,
                )
            {
                let _ = UniversalParams::verify_contribution(&prev, &next, &step);
            }
        },
        6 => {
            if let Some((base, pk, steps)) =
                decode::<(ProvingKey<E>, ProvingKey<E>, Vec<DeltaContribution<E>>)>(
                    data, compress, yes,
                )
            {
                let _ = verify_delta_chain(&base, &pk, &steps);
            }
        },
        7 => {
            let _ = read_ptau(&mut Cursor::new(data), 2);
        },
        _ => {},
    }
});
