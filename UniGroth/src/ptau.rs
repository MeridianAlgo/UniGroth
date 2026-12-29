//! Reader for snarkjs `.ptau` files (BN254 Powers of Tau), so a circuit can
//! build on a public Phase 1 ceremony instead of running its own.
//!
//! The powers are checked to be consistent, which proves they come from *some*
//! τ, α and β. It does not prove that nobody knows them: that depends on who
//! took part. Compare the file's hash with the one its ceremony published, or
//! run `snarkjs powersoftau verify`.

use crate::UniversalParams;
use ark_bn254::{Bn254, Fq, Fq2, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInt, Field, PrimeField};
use std::io::{BufReader, Error, ErrorKind, Read, Result, Seek, SeekFrom, Take};

/// snarkjs supports at most 2^28 powers, the 2-adicity of BN254's scalar field.
const MAX_POWER: u32 = 28;

fn bad(msg: &str) -> Error {
    Error::new(ErrorKind::InvalidData, format!("ptau: {msg}"))
}

fn u32_le(r: &mut impl Read) -> Result<u32> {
    let mut b = [0; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn u64_le(r: &mut impl Read) -> Result<u64> {
    let mut b = [0; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn int(r: &mut impl Read) -> Result<BigInt<4>> {
    let mut limbs = [0; 4];
    for limb in &mut limbs {
        *limb = u64_le(r)?;
    }
    Ok(BigInt(limbs))
}

/// Coordinates are stored in Montgomery form, as `x·2²⁵⁶ mod q`.
struct Coordinates {
    r_inv: Fq,
}

impl Coordinates {
    fn fq(&self, r: &mut impl Read) -> Result<Fq> {
        let x = Fq::from_bigint(int(r)?).ok_or_else(|| bad("coordinate out of range"))?;
        Ok(x * self.r_inv)
    }

    // Curve and subgroup membership are checked by `from_transcript`.
    fn g1(&self, r: &mut impl Read) -> Result<G1Affine> {
        Ok(G1Affine::new_unchecked(self.fq(r)?, self.fq(r)?))
    }

    fn g2(&self, r: &mut impl Read) -> Result<G2Affine> {
        let x = Fq2::new(self.fq(r)?, self.fq(r)?);
        let y = Fq2::new(self.fq(r)?, self.fq(r)?);
        Ok(G2Affine::new_unchecked(x, y))
    }
}

/// A reader over one section, which must be `expected` bytes long.
fn open_section<R: Read + Seek>(
    r: &mut R,
    (start, size): (u64, u64),
    expected: u64,
) -> Result<BufReader<Take<&mut R>>> {
    if size != expected {
        return Err(bad("section has the wrong size"));
    }
    r.seek(SeekFrom::Start(start))?;
    Ok(BufReader::new(r.by_ref().take(size)))
}

/// Read the first `max_domain_size` powers (rounded up to a power of two) from
/// a `.ptau` file. Only the needed part of the file is read.
///
/// Fails if the file is malformed, too small, inconsistent, or has no
/// contributions. See the [module docs](self) for what this does not check.
pub fn read_ptau<R: Read + Seek>(
    r: &mut R,
    max_domain_size: usize,
) -> Result<UniversalParams<Bn254>> {
    let mut magic = [0; 4];
    r.read_exact(&mut magic)?;
    if &magic != b"ptau" || u32_le(r)? != 1 {
        return Err(bad("not a version 1 .ptau file"));
    }

    // Offset and size of sections 1 to 6; the rest are not needed.
    let mut sections = [None; 7];
    for _ in 0..u32_le(r)? {
        let (id, size) = (u32_le(r)?, u64_le(r)?);
        let start = r.stream_position()?;
        if let Some(slot) = sections.get_mut(id as usize) {
            if slot.replace((start, size)).is_some() {
                return Err(bad("duplicate section"));
            }
        }
        let end = start
            .checked_add(size)
            .ok_or_else(|| bad("bad section size"))?;
        r.seek(SeekFrom::Start(end))?;
    }
    let find = |id: usize| sections[id].ok_or_else(|| bad("missing section"));

    r.seek(SeekFrom::Start(find(1)?.0))?;
    if u32_le(r)? != 32 || int(r)? != Fq::MODULUS {
        return Err(bad("not a BN254 file"));
    }
    let power = u32_le(r)?;
    if power > MAX_POWER {
        return Err(bad("power out of range"));
    }
    let total = 1u64 << power;
    if max_domain_size as u64 > total {
        return Err(bad("too few powers for this circuit"));
    }
    let n = max_domain_size.max(2).next_power_of_two();

    let coords = Coordinates {
        r_inv: Fq::from(2u64)
            .pow([256])
            .inverse()
            .expect("2 is invertible"),
    };
    let mut g1s = |id: usize, count: u64, take: usize| -> Result<Vec<G1Affine>> {
        let mut section = open_section(r, find(id)?, count * 64)?;
        (0..take).map(|_| coords.g1(&mut section)).collect()
    };
    let tau_g1 = g1s(2, 2 * total - 1, 2 * n - 1)?;
    let alpha_tau_g1 = g1s(4, total, n)?;
    let beta_tau_g1 = g1s(5, total, n)?;
    let mut g2s = |id: usize, count: u64, take: usize| -> Result<Vec<G2Affine>> {
        let mut section = open_section(r, find(id)?, count * 128)?;
        (0..take).map(|_| coords.g2(&mut section)).collect()
    };
    let tau_g2 = g2s(3, total, n)?;
    let beta_g2 = g2s(6, 1, 1)?[0];

    let g = G1Affine::generator();
    if tau_g1[1] == g || alpha_tau_g1[0] == g || beta_tau_g1[0] == g {
        return Err(bad("no contributions: the secrets are all 1"));
    }
    UniversalParams::from_transcript(tau_g1, tau_g2, alpha_tau_g1, beta_tau_g1, beta_g2)
        .ok_or_else(|| bad("points are not consistent powers of one tau"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use std::io::Cursor;

    fn fq(out: &mut Vec<u8>, x: Fq) {
        let mont = (x * Fq::from(2u64).pow([256])).into_bigint();
        out.extend(mont.0.iter().flat_map(|limb| limb.to_le_bytes()));
    }

    pub(crate) fn write_ptau(p: &UniversalParams<Bn254>) -> Vec<u8> {
        let g1s = |points: &[G1Affine]| {
            let mut out = vec![];
            for p in points {
                fq(&mut out, p.x);
                fq(&mut out, p.y);
            }
            out
        };
        let g2s = |points: &[G2Affine]| {
            let mut out = vec![];
            for p in points {
                for c in [p.x.c0, p.x.c1, p.y.c0, p.y.c1] {
                    fq(&mut out, c);
                }
            }
            out
        };
        let power = p.max_domain_size().trailing_zeros();
        let mut header = 32u32.to_le_bytes().to_vec();
        header.extend(Fq::MODULUS.0.iter().flat_map(|limb| limb.to_le_bytes()));
        header.extend(power.to_le_bytes());
        header.extend(power.to_le_bytes());

        let sections = [
            (1u32, header),
            (2, g1s(&p.tau_g1)),
            (3, g2s(&p.tau_g2)),
            (4, g1s(&p.alpha_tau_g1)),
            (5, g1s(&p.beta_tau_g1)),
            (6, g2s(&[p.beta_g2])),
            (7, vec![0; 4]),
        ];
        let mut out = b"ptau".to_vec();
        out.extend(1u32.to_le_bytes());
        out.extend((sections.len() as u32).to_le_bytes());
        for (id, data) in sections {
            out.extend(id.to_le_bytes());
            out.extend((data.len() as u64).to_le_bytes());
            out.extend(data);
        }
        out
    }

    fn read(bytes: &[u8], n: usize) -> Result<UniversalParams<Bn254>> {
        read_ptau(&mut Cursor::new(bytes), n)
    }

    #[test]
    fn reads_whole_and_truncated_files() {
        let params = UniversalParams::<Bn254>::setup(8, &mut StdRng::seed_from_u64(1));
        let file = write_ptau(&params);
        assert_eq!(read(&file, 8).unwrap(), params);

        let small = read(&file, 3).unwrap();
        assert_eq!(small.max_domain_size(), 4);
        assert_eq!(small.tau_g1, params.tau_g1[..7]);
        assert!(read(&file, 9).is_err());
    }

    #[test]
    fn rejects_bad_files() {
        let mut params = UniversalParams::<Bn254>::setup(4, &mut StdRng::seed_from_u64(2));
        let file = write_ptau(&params);
        for len in (0..file.len()).step_by(37) {
            // Section 7 is skipped, not read, so only its header matters.
            assert!(read(&file[..len.min(file.len() - 5)], 4).is_err());
        }
        // One flipped bit in the first power's y coordinate.
        let mut flipped = file.clone();
        flipped[12 + 12 + 44 + 12 + 32] ^= 1;
        assert!(read(&flipped, 4).is_err());

        params.tau_g1[3] = params.tau_g1[2];
        assert!(read(&write_ptau(&params), 4).is_err());
        assert!(read(&write_ptau(&UniversalParams::identity(4)), 4).is_err());
    }
}
