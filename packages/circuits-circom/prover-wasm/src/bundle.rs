//! One file with what proving a circuit needs: the Groth16 proving key and the R1CS matrices.
//!
//! Layout, integers little-endian: magic `HWPB`, version, point encoding, wires, public words, constraints, domain
//! size; five fixed points (alpha, beta, delta in G1; beta, delta in G2); five point tables (A, B1, B2, L, H), each a
//! bitmap of the points that are not infinity followed by those points; the distinct coefficients, the most used
//! first; then the matrices A, B and C row by row as LEB128 numbers: term count, then per term the distance to the
//! previous wire and the coefficient's index. Points use the ZCash BLS12-381 encoding, compressed or not.
//!
//! Points are read without curve or subgroup checks, and a crafted key can make proofs leak the witness, so a bundle is
//! only accepted against the SHA-256 the caller pins.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_groth16::ProvingKey;
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{Compress, Valid, Validate};
use howl_circom_prover::circom::{FIELD_BYTES, Lc, R1cs, fr_from_le};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const MAGIC: &[u8; 4] = b"HWPB";
const VERSION: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encoding {
    Compressed,
    Uncompressed,
}

impl Encoding {
    fn code(self) -> u32 {
        match self {
            Encoding::Compressed => 0,
            Encoding::Uncompressed => 1,
        }
    }

    fn from_code(c: u32) -> Result<Self, String> {
        match c {
            0 => Ok(Encoding::Compressed),
            1 => Ok(Encoding::Uncompressed),
            _ => Err(format!("bundle: unknown point encoding {c}")),
        }
    }

    fn ark(self) -> Compress {
        match self {
            Encoding::Compressed => Compress::Yes,
            Encoding::Uncompressed => Compress::No,
        }
    }
}

/// A sparse matrix by rows; a coefficient is an index into `Bundle::coefficients`.
pub struct Matrix {
    pub row_ends: Vec<u32>,
    pub terms: Vec<(u32, u32)>,
}

impl Matrix {
    pub fn row(&self, i: usize) -> &[(u32, u32)] {
        let start = if i == 0 { 0 } else { self.row_ends[i - 1] as usize };
        &self.terms[start..self.row_ends[i] as usize]
    }
}

pub struct Bundle {
    pub n_wires: usize,
    pub n_public: usize,
    pub n_constraints: usize,
    pub domain: Radix2EvaluationDomain<Fr>,
    pub alpha_g1: G1Affine,
    pub beta_g1: G1Affine,
    pub delta_g1: G1Affine,
    pub beta_g2: G2Affine,
    pub delta_g2: G2Affine,
    pub a: Vec<G1Affine>,
    pub b_g1: Vec<G1Affine>,
    pub b_g2: Vec<G2Affine>,
    pub l: Vec<G1Affine>,
    pub h: Vec<G1Affine>,
    pub coefficients: Vec<Fr>,
    pub matrices: [Matrix; 3],
}

fn domain_for(n_constraints: usize, n_public: usize) -> Result<Radix2EvaluationDomain<Fr>, String> {
    Radix2EvaluationDomain::new(n_constraints + n_public + 1).ok_or_else(|| "bundle: no FFT domain is large enough".into())
}

fn put_u32(out: &mut Vec<u8>, x: usize) -> Result<(), String> {
    out.extend(u32::try_from(x).map_err(|_| format!("bundle: {x} does not fit in 32 bits"))?.to_le_bytes());
    Ok(())
}

fn put_leb(out: &mut Vec<u8>, mut x: u32) {
    while x >= 0x80 {
        out.push(x as u8 | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn put_point<G: AffineRepr>(out: &mut Vec<u8>, p: &G, e: Encoding) -> Result<(), String> {
    p.serialize_with_mode(out, e.ark()).map_err(|e| format!("bundle: {e}"))
}

fn put_table<G: AffineRepr>(out: &mut Vec<u8>, points: &[G], e: Encoding) -> Result<(), String> {
    put_u32(out, points.len())?;
    let mut bitmap = vec![0u8; points.len().div_ceil(8)];
    for (i, _) in points.iter().enumerate().filter(|(_, p)| !p.is_zero()) {
        bitmap[i / 8] |= 1 << (i % 8);
    }
    out.extend(bitmap);
    points.iter().filter(|p| !p.is_zero()).try_for_each(|p| put_point(out, p, e))
}

/// The terms of one side with every wire once and no zero coefficient, by wire.
fn canonical(lc: &Lc) -> Vec<(u32, Fr)> {
    let mut terms = lc.clone();
    terms.sort_by_key(|(wire, _)| *wire);
    let mut out: Vec<(u32, Fr)> = Vec::with_capacity(terms.len());
    for (wire, k) in terms {
        match out.last_mut() {
            Some((last, sum)) if *last == wire => *sum += k,
            _ => out.push((wire, k)),
        }
    }
    out.retain(|(_, k)| !k.is_zero());
    out
}

/// Writes the bundle of a proving key and the r1cs it was made for.
pub fn encode(pk: &ProvingKey<Bls12_381>, r: &R1cs, e: Encoding) -> Result<Vec<u8>, String> {
    let (n_wires, n_public) = (r.n_wires as usize, r.n_public());
    let domain_size = domain_for(r.constraints.len(), n_public)?.size();
    let want = [n_wires, n_wires, n_wires, n_wires - n_public - 1, domain_size - 1];
    let got = [pk.a_query.len(), pk.b_g1_query.len(), pk.b_g2_query.len(), pk.l_query.len(), pk.h_query.len()];
    if want != got || pk.vk.gamma_abc_g1.len() != n_public + 1 {
        return Err(format!("bundle: the key's tables have {got:?} points, the r1cs needs {want:?}: not the same circuit"));
    }
    let mut out = MAGIC.to_vec();
    for x in [VERSION as usize, e.code() as usize, n_wires, n_public, r.constraints.len(), domain_size] {
        put_u32(&mut out, x)?;
    }
    for p in [&pk.vk.alpha_g1, &pk.beta_g1, &pk.delta_g1] {
        put_point(&mut out, p, e)?;
    }
    for p in [&pk.vk.beta_g2, &pk.vk.delta_g2] {
        put_point(&mut out, p, e)?;
    }
    put_table(&mut out, &pk.a_query, e)?;
    put_table(&mut out, &pk.b_g1_query, e)?;
    put_table(&mut out, &pk.b_g2_query, e)?;
    put_table(&mut out, &pk.l_query, e)?;
    put_table(&mut out, &pk.h_query, e)?;

    let sides: [Vec<Vec<(u32, Fr)>>; 3] = [
        r.constraints.iter().map(|c| canonical(&c.a)).collect(),
        r.constraints.iter().map(|c| canonical(&c.b)).collect(),
        r.constraints.iter().map(|c| canonical(&c.c)).collect(),
    ];
    let mut uses: HashMap<Fr, usize> = HashMap::new();
    for (_, k) in sides.iter().flatten().flatten() {
        *uses.entry(*k).or_default() += 1;
    }
    let mut coefficients: Vec<(Fr, usize)> = uses.into_iter().collect();
    coefficients.sort_by(|(k, n), (l, m)| m.cmp(n).then_with(|| k.into_bigint().cmp(&l.into_bigint())));
    let index: HashMap<Fr, u32> = coefficients.iter().zip(0u32..).map(|((k, _), i)| (*k, i)).collect();
    put_u32(&mut out, coefficients.len())?;
    for (k, _) in &coefficients {
        let b = k.into_bigint().to_bytes_le();
        out.extend(&b[..FIELD_BYTES]);
    }
    for side in &sides {
        put_u32(&mut out, side.iter().map(Vec::len).sum())?;
        for row in side {
            put_leb(&mut out, row.len() as u32);
            let mut last = 0;
            for (wire, k) in row {
                put_leb(&mut out, wire - last);
                put_leb(&mut out, index[k]);
                last = *wire;
            }
        }
    }
    Ok(out)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.buf.len())
            .ok_or_else(|| format!("bundle: truncated at byte {} (need {n} more)", self.pos))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn usize(&mut self) -> Result<usize, String> {
        Ok(self.u32()? as usize)
    }

    fn leb(&mut self) -> Result<u32, String> {
        let mut x = 0u64;
        for shift in (0..35).step_by(7) {
            let b = self.take(1)?[0];
            x |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return u32::try_from(x).map_err(|_| "bundle: number above 32 bits".into());
            }
        }
        Err("bundle: number longer than 5 bytes".into())
    }

    fn point<G: AffineRepr>(&mut self, e: Encoding) -> Result<G, String> {
        point(self.take(G::generator().serialized_size(e.ark()))?, e)
    }

    fn table<G: AffineRepr>(&mut self, e: Encoding, want: usize) -> Result<Vec<G>, String> {
        let n = self.usize()?;
        if n != want {
            return Err(format!("bundle: a point table has {n} entries, expected {want}"));
        }
        let bitmap = self.take(n.div_ceil(8))?;
        let mut at = Vec::with_capacity(n);
        let mut present = 0usize;
        for i in 0..n {
            let set = bitmap[i / 8] >> (i % 8) & 1 == 1;
            at.push(set.then_some(present));
            present += usize::from(set);
        }
        let size = G::generator().serialized_size(e.ark());
        let body = self.take(present * size)?;
        at.par_iter()
            .map(|slot| match slot {
                Some(k) => point(&body[k * size..(k + 1) * size], e),
                None => Ok(G::zero()),
            })
            .collect()
    }

    fn matrix(&mut self, rows: usize, n_wires: usize, n_coefficients: usize) -> Result<Matrix, String> {
        let n_terms = self.usize()?;
        if n_terms > self.buf.len() - self.pos {
            return Err(format!("bundle: {n_terms} matrix terms do not fit in the file"));
        }
        let mut m = Matrix { row_ends: Vec::with_capacity(rows), terms: Vec::with_capacity(n_terms) };
        for _ in 0..rows {
            let mut wire = 0u32;
            for _ in 0..self.leb()? {
                wire = wire.checked_add(self.leb()?).ok_or("bundle: wire index overflow")?;
                let k = self.leb()?;
                if wire as usize >= n_wires || k as usize >= n_coefficients {
                    return Err(format!("bundle: matrix term (wire {wire}, coefficient {k}) out of range"));
                }
                m.terms.push((wire, k));
            }
            m.row_ends.push(m.terms.len() as u32);
        }
        if m.terms.len() != n_terms {
            return Err(format!("bundle: matrix holds {} terms, its header says {n_terms}", m.terms.len()));
        }
        Ok(m)
    }
}

fn point<G: AffineRepr>(b: &[u8], e: Encoding) -> Result<G, String> {
    G::deserialize_with_mode(b, e.ark(), Validate::No).map_err(|e| format!("bundle: bad point: {e}"))
}

/// Milliseconds spent in each step of `decode`.
pub type Timings = Vec<(&'static str, f64)>;

/// Reads a bundle whose SHA-256 is `pinned_sha256` (hex); any other bytes are refused.
pub fn decode(buf: &[u8], pinned_sha256: &str, now: &dyn Fn() -> f64) -> Result<(Bundle, Timings), String> {
    let mut timings = Timings::new();
    let mut at = now();
    let mut lap = |name| {
        let t = now();
        timings.push((name, t - at));
        at = t;
    };
    let got = hex::encode(Sha256::digest(buf));
    if got != pinned_sha256.to_ascii_lowercase() {
        return Err(format!("bundle: sha256 is {got}, the caller pinned {pinned_sha256}"));
    }
    lap("sha256");
    let mut r = Reader { buf, pos: 0 };
    if r.take(4)? != MAGIC {
        return Err("bundle: bad magic".into());
    }
    let version = r.u32()?;
    if version != VERSION {
        return Err(format!("bundle: version {version}, this prover reads {VERSION}"));
    }
    let e = Encoding::from_code(r.u32()?)?;
    let (n_wires, n_public, n_constraints, domain_size) = (r.usize()?, r.usize()?, r.usize()?, r.usize()?);
    let domain = domain_for(n_constraints, n_public)?;
    if n_wires <= n_public || domain.size() != domain_size {
        return Err("bundle: inconsistent sizes in the header".into());
    }
    let (alpha_g1, beta_g1, delta_g1) = (r.point(e)?, r.point(e)?, r.point(e)?);
    let (beta_g2, delta_g2) = (r.point(e)?, r.point(e)?);
    let a = r.table(e, n_wires)?;
    let b_g1 = r.table(e, n_wires)?;
    lap("points_a_b1");
    let b_g2 = r.table(e, n_wires)?;
    lap("points_b2");
    let l = r.table(e, n_wires - n_public - 1)?;
    let h = r.table(e, domain_size - 1)?;
    lap("points_l_h");
    let n_coefficients = r.usize()?;
    let coefficients = r
        .take(n_coefficients.checked_mul(FIELD_BYTES).ok_or("bundle: too many coefficients")?)?
        .chunks_exact(FIELD_BYTES)
        .map(|b| fr_from_le(b).ok_or("bundle: coefficient at or above the scalar order"))
        .collect::<Result<Vec<_>, _>>()?;
    let matrices = [
        r.matrix(n_constraints, n_wires, n_coefficients)?,
        r.matrix(n_constraints, n_wires, n_coefficients)?,
        r.matrix(n_constraints, n_wires, n_coefficients)?,
    ];
    lap("matrices");
    if r.pos != buf.len() {
        return Err(format!("bundle: {} bytes after the last matrix", buf.len() - r.pos));
    }
    let bundle = Bundle {
        n_wires,
        n_public,
        n_constraints,
        domain,
        alpha_g1,
        beta_g1,
        delta_g1,
        beta_g2,
        delta_g2,
        a,
        b_g1,
        b_g2,
        l,
        h,
        coefficients,
        matrices,
    };
    Ok((bundle, timings))
}

impl Bundle {
    /// Curve and subgroup membership of every point: for the tool that writes bundles, not for every load.
    pub fn check_points(&self) -> Result<(), String> {
        let g1 = [&self.a, &self.b_g1, &self.l, &self.h];
        let fixed = [self.alpha_g1, self.beta_g1, self.delta_g1];
        g1.into_iter()
            .try_for_each(|t| G1Affine::batch_check(t.iter()))
            .and_then(|()| G1Affine::batch_check(fixed.iter()))
            .and_then(|()| G2Affine::batch_check(self.b_g2.iter()))
            .and_then(|()| G2Affine::batch_check([self.beta_g2, self.delta_g2].iter()))
            .map_err(|e| format!("bundle: a point is off the curve or outside the subgroup: {e}"))
    }
}
