//! Readers for circom's binary outputs over the BLS12-381 scalar field.
//!
//! `.r1cs` is the iden3 R1CS binary format, version 1 (iden3/r1csfile, doc/r1cs_bin_format.md): magic, version,
//! a section table, a header section (field size, prime, wire and constraint counts), a constraint section (each
//! constraint is A, B, C; each side is a count then (wire, coefficient) pairs; A * B = C) and a wire-to-label map.
//! `.wtns` is the version 2 witness file circom's witness generators write: a header section (field size, prime,
//! value count) and a data section with one value per wire. Integers and field elements are little-endian and field
//! elements are canonical (below the order, not Montgomery form).
//!
//! Both readers fail closed: a wrong magic, version, field size or prime, a truncated, oversized or duplicated
//! section, a non-canonical element or an out-of-range wire is an error, never a default.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};

pub const FIELD_BYTES: usize = 32;
const R1CS_VERSION: u32 = 1;
const WTNS_VERSION: u32 = 2;
const SECTION_HEADER: u32 = 1;
const SECTION_CONSTRAINTS: u32 = 2;
const SECTION_WTNS_DATA: u32 = 2;
const SECTION_CUSTOM_GATES_LIST: u32 = 4;
const SECTION_CUSTOM_GATES_USES: u32 = 5;
/// Bytes of one (wire, coefficient) term.
const TERM_BYTES: usize = 4 + FIELD_BYTES;

/// (wire, coefficient) pairs; wire 0 is the constant one.
pub type Lc = Vec<(u32, Fr)>;

/// One constraint: A * B = C.
pub struct Constraint {
    pub a: Lc,
    pub b: Lc,
    pub c: Lc,
}

pub struct R1cs {
    /// Wire count including the constant-one wire 0.
    pub n_wires: u32,
    pub n_pub_out: u32,
    pub n_pub_in: u32,
    pub n_prv_in: u32,
    pub n_labels: u64,
    pub constraints: Vec<Constraint>,
}

impl R1cs {
    /// Public wires are 1..=n_public: the public outputs, then the public inputs (the Groth16 instance order).
    pub fn n_public(&self) -> usize {
        self.n_pub_out as usize + self.n_pub_in as usize
    }

    /// Index of the first constraint the witness does not satisfy. `w` must hold one value per wire.
    pub fn first_unsatisfied(&self, w: &[Fr]) -> Option<usize> {
        let eval = |lc: &Lc| lc.iter().fold(Fr::zero(), |acc, (wire, k)| acc + *k * w[*wire as usize]);
        self.constraints.iter().position(|c| eval(&c.a) * eval(&c.b) != eval(&c.c))
    }

    /// One value per wire, wire 0 equal to one, and every constraint satisfied.
    pub fn check_witness(&self, w: &[Fr]) -> Result<(), String> {
        if w.len() != self.n_wires as usize {
            return Err(format!(
                "witness has {} values but the r1cs has {} wires: they come from different compilations",
                w.len(),
                self.n_wires
            ));
        }
        if w[0] != Fr::from(1u64) {
            return Err("witness value 0 is not the constant one".into());
        }
        match self.first_unsatisfied(w) {
            Some(i) => Err(format!("witness does not satisfy constraint {i} of {}", self.constraints.len())),
            None => Ok(()),
        }
    }

    /// Values of the public wires, in instance order.
    pub fn public_values(&self, w: &[Fr]) -> Result<Vec<Fr>, String> {
        w.get(1..=self.n_public())
            .map(<[Fr]>::to_vec)
            .ok_or_else(|| format!("witness has {} values, fewer than the {} public wires", w.len(), self.n_public()))
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], what: &'static str) -> Self {
        Reader { buf, pos: 0, what }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len()).ok_or_else(|| {
            format!("{}: truncated at byte {} (need {n} bytes, {} left)", self.what, self.pos, self.buf.len() - self.pos)
        })?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn fr(&mut self) -> Result<Fr, String> {
        let at = self.pos;
        let b = self.take(FIELD_BYTES)?;
        fr_from_le(b).ok_or_else(|| {
            format!("{}: field element at byte {at} is not below the BLS12-381 scalar order", self.what)
        })
    }

    fn left(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn finish(&self) -> Result<(), String> {
        match self.left() {
            0 => Ok(()),
            n => Err(format!("{}: {n} unexpected bytes at byte {}", self.what, self.pos)),
        }
    }
}

/// A 32-byte little-endian canonical field element, or `None` at or above the order.
pub fn fr_from_le(b: &[u8]) -> Option<Fr> {
    if b.len() != FIELD_BYTES {
        return None;
    }
    let x = Fr::from_le_bytes_mod_order(b);
    (x.into_bigint().to_bytes_le() == b).then_some(x)
}

/// Magic, version and the section table: (type, body) in file order. The table must cover the file exactly.
fn sections<'a>(buf: &'a [u8], magic: &[u8; 4], version: u32, what: &'static str) -> Result<Vec<(u32, &'a [u8])>, String> {
    let mut r = Reader::new(buf, what);
    if r.take(4)? != magic {
        return Err(format!("{what}: bad magic, not a {} file", String::from_utf8_lossy(magic)));
    }
    let v = r.u32()?;
    if v != version {
        return Err(format!("{what}: format version {v}, this reader takes version {version}"));
    }
    let n = r.u32()?;
    let mut out = Vec::new();
    for _ in 0..n {
        let ty = r.u32()?;
        let len = usize::try_from(r.u64()?).map_err(|_| format!("{what}: section size does not fit in memory"))?;
        out.push((ty, r.take(len)?));
    }
    r.finish()?;
    Ok(out)
}

fn one_section<'a>(secs: &[(u32, &'a [u8])], ty: u32, what: &str) -> Result<&'a [u8], String> {
    let mut hits = secs.iter().filter(|(t, _)| *t == ty);
    let first = hits.next().ok_or_else(|| format!("{what}: section {ty} missing"))?;
    if hits.next().is_some() {
        return Err(format!("{what}: section {ty} appears more than once"));
    }
    Ok(first.1)
}

/// Field size then prime: they must name the BLS12-381 scalar field.
fn expect_bls12_381(r: &mut Reader) -> Result<(), String> {
    let fs = r.u32()?;
    if fs as usize != FIELD_BYTES {
        return Err(format!("{}: field size {fs} bytes, the BLS12-381 scalar field takes {FIELD_BYTES}", r.what));
    }
    if r.take(FIELD_BYTES)? != Fr::MODULUS.to_bytes_le().as_slice() {
        return Err(format!("{}: prime is not the BLS12-381 scalar order: compile with --prime bls12381", r.what));
    }
    Ok(())
}

fn read_lc(r: &mut Reader, n_wires: u32) -> Result<Lc, String> {
    let nnz = r.u32()? as usize;
    let mut out = Vec::with_capacity(nnz.min(r.left() / TERM_BYTES));
    for _ in 0..nnz {
        let wire = r.u32()?;
        if wire >= n_wires {
            return Err(format!("{}: wire {wire} out of range ({n_wires} wires)", r.what));
        }
        out.push((wire, r.fr()?));
    }
    Ok(out)
}

pub fn parse_r1cs(buf: &[u8]) -> Result<R1cs, String> {
    let secs = sections(buf, b"r1cs", R1CS_VERSION, "r1cs")?;
    if secs.iter().any(|(t, _)| *t == SECTION_CUSTOM_GATES_LIST || *t == SECTION_CUSTOM_GATES_USES) {
        return Err("r1cs: custom gate sections present; Groth16 needs plain R1CS (no pragma custom_templates)".into());
    }
    let mut h = Reader::new(one_section(&secs, SECTION_HEADER, "r1cs")?, "r1cs header");
    expect_bls12_381(&mut h)?;
    let (n_wires, n_pub_out, n_pub_in, n_prv_in) = (h.u32()?, h.u32()?, h.u32()?, h.u32()?);
    let n_labels = h.u64()?;
    let m = h.u32()? as usize;
    h.finish()?;
    // n_prv_in is no bound on the wires: circom counts private inputs it optimized out of the witness.
    if 1 + u64::from(n_pub_out) + u64::from(n_pub_in) > u64::from(n_wires) {
        return Err(format!(
            "r1cs header: {n_wires} wires cannot hold the one wire, {n_pub_out} public outputs and {n_pub_in} public inputs"
        ));
    }
    let mut c = Reader::new(one_section(&secs, SECTION_CONSTRAINTS, "r1cs")?, "r1cs constraints");
    let mut constraints = Vec::with_capacity(m.min(c.left() / 12));
    for _ in 0..m {
        let (a, b, cc) = (read_lc(&mut c, n_wires)?, read_lc(&mut c, n_wires)?, read_lc(&mut c, n_wires)?);
        constraints.push(Constraint { a, b, c: cc });
    }
    c.finish()?;
    Ok(R1cs { n_wires, n_pub_out, n_pub_in, n_prv_in, n_labels, constraints })
}

pub fn parse_wtns(buf: &[u8]) -> Result<Vec<Fr>, String> {
    parse_wtns_zeroizing(buf).map(|mut witness| std::mem::take(&mut *witness))
}

/// Clears partially decoded fields on error and the completed witness on drop.
pub fn parse_wtns_zeroizing(buf: &[u8]) -> Result<zeroize::Zeroizing<Vec<Fr>>, String> {
    let secs = sections(buf, b"wtns", WTNS_VERSION, "wtns")?;
    if let Some((t, _)) = secs.iter().find(|(t, _)| *t != SECTION_HEADER && *t != SECTION_WTNS_DATA) {
        return Err(format!("wtns: unexpected section type {t}"));
    }
    let mut h = Reader::new(one_section(&secs, SECTION_HEADER, "wtns")?, "wtns header");
    expect_bls12_381(&mut h)?;
    let n = h.u32()? as usize;
    h.finish()?;
    let data = one_section(&secs, SECTION_WTNS_DATA, "wtns")?;
    if Some(data.len()) != n.checked_mul(FIELD_BYTES) {
        return Err(format!("wtns: data section has {} bytes, the header promises {n} values", data.len()));
    }
    let mut d = Reader::new(data, "wtns values");
    let mut witness = zeroize::Zeroizing::new(Vec::with_capacity(n));
    for _ in 0..n {
        witness.push(d.fr()?);
    }
    Ok(witness)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const BN254_R_LE: [u8; 32] = [
        0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43, 0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8, 0x33, 0x28, 0x5d, 0x58,
        0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e, 0x64, 0x30,
    ];

    fn fe(x: u64) -> Vec<u8> {
        let mut b = x.to_le_bytes().to_vec();
        b.resize(32, 0);
        b
    }

    fn section(ty: u32, body: &[u8]) -> Vec<u8> {
        let mut out = ty.to_le_bytes().to_vec();
        out.extend((body.len() as u64).to_le_bytes());
        out.extend(body);
        out
    }

    fn file(magic: &[u8; 4], version: u32, secs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = magic.to_vec();
        out.extend(version.to_le_bytes());
        out.extend((secs.len() as u32).to_le_bytes());
        for s in secs {
            out.extend(s);
        }
        out
    }

    fn lc(terms: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = (terms.len() as u32).to_le_bytes().to_vec();
        for (w, k) in terms {
            out.extend(w.to_le_bytes());
            out.extend(k);
        }
        out
    }

    fn header(prime: &[u8], n_wires: u32, n_pub_out: u32, n_pub_in: u32, n_prv_in: u32, m: u32) -> Vec<u8> {
        let mut h = 32u32.to_le_bytes().to_vec();
        h.extend(prime);
        for v in [n_wires, n_pub_out, n_pub_in, n_prv_in] {
            h.extend(v.to_le_bytes());
        }
        h.extend(u64::from(n_wires).to_le_bytes());
        h.extend(m.to_le_bytes());
        h
    }

    /// x * x = y and (x + 1) * 1 = z: wires [one, y (public output), z (public output), x (private input)].
    pub(crate) fn square_r1cs(prime: &[u8], coeff_one: Vec<u8>) -> Vec<u8> {
        let mut cons = lc(&[(3, fe(1))]);
        cons.extend(lc(&[(3, fe(1))]));
        cons.extend(lc(&[(1, coeff_one)]));
        cons.extend(lc(&[(3, fe(1)), (0, fe(1))]));
        cons.extend(lc(&[(0, fe(1))]));
        cons.extend(lc(&[(2, fe(1))]));
        let map: Vec<u8> = (0u64..4).flat_map(|i| i.to_le_bytes()).collect();
        file(b"r1cs", 1, &[section(1, &header(prime, 4, 2, 0, 1, 2)), section(2, &cons), section(3, &map)])
    }

    pub(crate) fn wtns(prime: &[u8], values: &[u64]) -> Vec<u8> {
        let mut h = 32u32.to_le_bytes().to_vec();
        h.extend(prime);
        h.extend((values.len() as u32).to_le_bytes());
        let data: Vec<u8> = values.iter().flat_map(|v| fe(*v)).collect();
        file(b"wtns", 2, &[section(1, &h), section(2, &data)])
    }

    pub(crate) fn bls() -> Vec<u8> {
        Fr::MODULUS.to_bytes_le()
    }

    #[test]
    fn reads_a_satisfied_r1cs_and_witness() {
        let r = parse_r1cs(&square_r1cs(&bls(), fe(1))).expect("r1cs");
        assert_eq!((r.n_wires, r.n_public(), r.constraints.len()), (4, 2, 2));
        let w = parse_wtns(&wtns(&bls(), &[1, 9, 4, 3])).expect("wtns");
        r.check_witness(&w).expect("satisfied");
        assert_eq!(r.public_values(&w).expect("publics"), vec![Fr::from(9u64), Fr::from(4u64)]);
    }

    #[test]
    fn names_the_unsatisfied_constraint() {
        let r = parse_r1cs(&square_r1cs(&bls(), fe(1))).expect("r1cs");
        assert_eq!(r.first_unsatisfied(&parse_wtns(&wtns(&bls(), &[1, 10, 4, 3])).expect("wtns")), Some(0));
        assert_eq!(r.first_unsatisfied(&parse_wtns(&wtns(&bls(), &[1, 9, 5, 3])).expect("wtns")), Some(1));
        let short = parse_wtns(&wtns(&bls(), &[1, 9, 4])).expect("wtns");
        assert!(r.check_witness(&short).is_err());
        let not_one = parse_wtns(&wtns(&bls(), &[2, 9, 4, 3])).expect("wtns");
        assert!(r.check_witness(&not_one).is_err());
    }

    /// circom drops a private input no constraint uses from the witness and still counts it in the header.
    #[test]
    fn reads_an_r1cs_whose_private_inputs_were_optimized_away() {
        let constraint = [lc(&[(1, fe(1))]), lc(&[(0, fe(1))]), lc(&[(2, fe(1))])].concat();
        let r1cs = file(b"r1cs", 1, &[section(1, &header(&bls(), 3, 1, 0, 4, 1)), section(2, &constraint)]);
        let r = parse_r1cs(&r1cs).expect("r1cs");
        assert_eq!((r.n_wires, r.n_public(), r.n_prv_in), (3, 1, 4));
    }

    #[test]
    fn rejects_another_prime() {
        let e = parse_r1cs(&square_r1cs(&BN254_R_LE, fe(1))).err().expect("must fail");
        assert!(e.contains("--prime bls12381"), "{e}");
        assert!(parse_wtns(&wtns(&BN254_R_LE, &[1, 9, 4, 3])).is_err());
    }

    #[test]
    fn rejects_a_coefficient_at_the_order() {
        let e = parse_r1cs(&square_r1cs(&bls(), bls())).err().expect("must fail");
        assert!(e.contains("not below"), "{e}");
        let mut w = wtns(&bls(), &[1, 9, 4, 3]);
        let at = w.len() - 32;
        w[at..].copy_from_slice(&bls());
        assert!(parse_wtns(&w).is_err());
    }

    #[test]
    fn rejects_malformed_files() {
        let good = square_r1cs(&bls(), fe(1));
        assert!(parse_r1cs(&good[..good.len() - 1]).is_err(), "truncated");
        let mut long = good.clone();
        long.push(0);
        assert!(parse_r1cs(&long).is_err(), "trailing byte");
        let mut magic = good.clone();
        magic[0] = b'x';
        assert!(parse_r1cs(&magic).is_err(), "magic");
        let mut version = good.clone();
        version[4] = 2;
        assert!(parse_r1cs(&version).is_err(), "version");
        let mut wire = good.clone();
        // file head 12, header section 12 + 64, constraint section head 12, then nnz 4: the first term's wire (3)
        let first_term_wire = 12 + 12 + 64 + 12 + 4;
        assert_eq!(wire[first_term_wire], 3);
        wire[first_term_wire] = 4;
        assert!(parse_r1cs(&wire).err().expect("must fail").contains("out of range"));
        let twice = {
            let h = header(&bls(), 4, 2, 0, 1, 0);
            file(b"r1cs", 1, &[section(1, &h), section(1, &h), section(2, &[])])
        };
        assert!(parse_r1cs(&twice).err().expect("must fail").contains("more than once"));
        let gates = {
            let h = header(&bls(), 4, 2, 0, 1, 0);
            file(b"r1cs", 1, &[section(1, &h), section(2, &[]), section(4, &0u32.to_le_bytes())])
        };
        assert!(parse_r1cs(&gates).err().expect("must fail").contains("custom gate"));
        let overfull = file(b"r1cs", 1, &[section(1, &header(&bls(), 2, 2, 0, 1, 0)), section(2, &[])]);
        assert!(parse_r1cs(&overfull).is_err(), "more public signals than wires");
        let mut w = wtns(&bls(), &[1, 9, 4, 3]);
        let n_at = 12 + 12 + 4 + 32;
        w[n_at] = 5;
        assert!(parse_wtns(&w).is_err(), "value count does not match the data section");
    }
}
