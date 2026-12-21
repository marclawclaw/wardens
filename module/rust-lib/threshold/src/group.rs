//! Points and scalars on the wire, cohort parameters, and interpolation.
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use borsh::io::{Error as IoError, ErrorKind, Read, Result as IoResult, Write};
use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::traits::{Identity, IsIdentity};
use curve25519_dalek::Scalar;
use frost_core::keys::{SigningShare, VerifyingShare};
use frost_core::{Identifier, VerifyingKey};

use crate::{Error, KeyPackage, PublicKeyPackage, Seat, Suite};

pub const MAX_SEATS: u16 = 255;

/// A point of the prime-order subgroup, with its encoding. Decoding refuses every other point, so a small-order
/// component can never reach a Diffie-Hellman or a proof. The identity is a valid value (a refresh's constant term);
/// whoever needs another point checks.
#[derive(Clone, Copy)]
pub struct Point {
    element: EdwardsPoint,
    encoded: [u8; 32],
}

impl Point {
    pub(crate) fn new(element: EdwardsPoint) -> Self {
        Self { element, encoded: element.compress().to_bytes() }
    }

    pub(crate) fn base(scalar: &Scalar) -> Self {
        Self::new(EdwardsPoint::mul_base(scalar))
    }

    pub fn from_bytes(encoded: [u8; 32]) -> Option<Self> {
        Self::from_vetted(encoded).filter(|point| point.element.is_torsion_free())
    }

    /// The point that is 8 times the one encoded. Whatever that one is, the result is in the prime-order subgroup, so
    /// this takes the place of [`Self::from_bytes`]'s check, at a fifteenth of its cost in the zkVM.
    pub fn from_eighth(encoded: [u8; 32]) -> Option<Self> {
        Some(Self::new(CompressedEdwardsY(encoded).decompress()?.mul_by_cofactor()))
    }

    /// Decodes without the prime-order check, for bytes whose origin makes it needless: a point this program checked and
    /// stored, or one in a transcript, where a point outside the subgroup is a fault to prove on its own.
    pub fn from_vetted(encoded: [u8; 32]) -> Option<Self> {
        let element = CompressedEdwardsY(encoded).decompress()?;
        (element.compress().to_bytes() == encoded).then_some(Self { element, encoded })
    }

    /// What [`Self::from_eighth`] takes to give this point.
    pub fn eighth(&self) -> [u8; 32] {
        (self.element * Scalar::from(8u8).invert()).compress().to_bytes()
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.encoded
    }

    pub fn element(&self) -> &EdwardsPoint {
        &self.element
    }

    pub fn is_identity(&self) -> bool {
        self.element.is_identity()
    }
}

impl PartialEq for Point {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for Point {}

impl fmt::Debug for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.encoded.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl BorshSerialize for Point {
    fn serialize<W: Write>(&self, writer: &mut W) -> IoResult<()> {
        writer.write_all(&self.encoded)
    }
}

impl BorshDeserialize for Point {
    fn deserialize_reader<R: Read>(reader: &mut R) -> IoResult<Self> {
        Self::from_bytes(<[u8; 32]>::deserialize_reader(reader)?)
            .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "not a point of the prime-order subgroup"))
    }
}

/// A scalar that is public on the wire: a ciphertext or a proof's response, never a share in the clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireScalar(pub Scalar);

impl BorshSerialize for WireScalar {
    fn serialize<W: Write>(&self, writer: &mut W) -> IoResult<()> {
        writer.write_all(self.0.as_bytes())
    }
}

impl BorshDeserialize for WireScalar {
    fn deserialize_reader<R: Read>(reader: &mut R) -> IoResult<Self> {
        Option::from(Scalar::from_canonical_bytes(<[u8; 32]>::deserialize_reader(reader)?))
            .map(Self)
            .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "not a canonical scalar"))
    }
}

/// A cohort's size `n` and threshold `t`. A threshold of 1 would hand every warden the secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize)]
pub struct Params {
    n: u16,
    t: u16,
}

impl BorshDeserialize for Params {
    fn deserialize_reader<R: Read>(reader: &mut R) -> IoResult<Self> {
        let (n, t) = <(u16, u16)>::deserialize_reader(reader)?;
        Self::new(n, t).map_err(|_| IoError::new(ErrorKind::InvalidData, "not a cohort's size and threshold"))
    }
}

impl Params {
    pub fn new(n: u16, t: u16) -> Result<Self, Error> {
        if t < 2 || t > n || n > MAX_SEATS {
            return Err(Error::InvalidParams);
        }
        Ok(Self { n, t })
    }

    pub fn n(&self) -> usize {
        self.n.into()
    }

    pub fn t(&self) -> usize {
        self.t.into()
    }

    pub fn seats(&self) -> core::ops::RangeInclusive<Seat> {
        1..=self.n
    }

    pub(crate) fn check_seat(&self, seat: Seat) -> Result<(), Error> {
        self.seats().contains(&seat).then_some(()).ok_or(Error::InvalidSeat)
    }
}

pub(crate) fn identifier(seat: Seat) -> Result<Identifier<Suite>, Error> {
    Identifier::try_from(seat).map_err(|_| Error::InvalidSeat)
}

/// The Lagrange coefficients of `seats` at seat `at`, or at 0, where the secret is.
pub(crate) fn lagrange(seats: &[Seat], at: Option<Seat>) -> Result<Vec<Scalar>, Error> {
    let ids = seats.iter().map(|&seat| identifier(seat)).collect::<Result<Vec<_>, _>>()?;
    let set: BTreeSet<_> = ids.iter().copied().collect();
    if set.len() != ids.len() {
        return Err(Error::InvalidSeat);
    }
    let at = at.map(identifier).transpose()?;
    ids.iter()
        .map(|&id| frost_core::compute_lagrange_coefficient(&set, at, id).map_err(|_| Error::InvalidSeat))
        .collect()
}

/// The public share `Y_i`.
pub(crate) fn public_share(package: &PublicKeyPackage, seat: Seat) -> Result<Point, Error> {
    let share = package.verifying_shares().get(&identifier(seat)?).ok_or(Error::InvalidSeat)?;
    Ok(Point::new(share.to_element()))
}

pub(crate) fn params(package: &PublicKeyPackage) -> Result<Params, Error> {
    let n = u16::try_from(package.verifying_shares().len()).map_err(|_| Error::InvalidParams)?;
    let params = Params::new(n, package.min_signers().ok_or(Error::InvalidParams)?)?;
    for seat in params.seats() {
        public_share(package, seat)?;
    }
    Ok(params)
}

pub(crate) fn public_key(package: &PublicKeyPackage) -> Point {
    Point::new(package.verifying_key().to_element())
}

pub(crate) fn public_package(
    key: EdwardsPoint,
    shares: impl Iterator<Item = EdwardsPoint>,
    params: &Params,
) -> Result<PublicKeyPackage, Error> {
    if key.is_identity() {
        return Err(Error::Inconsistent);
    }
    let shares = params
        .seats()
        .zip(shares)
        .map(|(seat, share)| Ok((identifier(seat)?, VerifyingShare::new(share))))
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    Ok(PublicKeyPackage::new(shares, VerifyingKey::new(key), Some(params.t)))
}

/// A secret's public data, from its key `P` and each seat's public share, in seat order.
pub fn publics(key: &Point, shares: &[Point], params: &Params) -> Result<PublicKeyPackage, Error> {
    if shares.len() != params.n() {
        return Err(Error::InvalidBatch);
    }
    public_package(*key.element(), shares.iter().map(|share| *share.element()), params)
}

/// A seat's share with its public data, once it is the share behind `Y_i`.
pub(crate) fn key_package(package: &PublicKeyPackage, seat: Seat, share: &Scalar) -> Result<KeyPackage, Error> {
    let expected = public_share(package, seat)?;
    if Point::base(share) != expected {
        return Err(Error::Inconsistent);
    }
    let threshold = package.min_signers().ok_or(Error::InvalidParams)?;
    Ok(KeyPackage::new(
        identifier(seat)?,
        SigningShare::new(*share),
        VerifyingShare::new(*expected.element()),
        *package.verifying_key(),
        threshold,
    ))
}

/// The seat whose share of `package`'s secret this is.
pub(crate) fn seat_of(package: &PublicKeyPackage, key: &KeyPackage) -> Result<Seat, Error> {
    let seat = params(package)?.seats().find(|&seat| identifier(seat).is_ok_and(|id| id == *key.identifier()));
    let seat = seat.ok_or(Error::InvalidSeat)?;
    // The share itself, not the public share the package says it has: a warden whose store is damaged must find out
    // before it sends something it is blamed for.
    if Point::base(&key.signing_share().to_scalar()) != public_share(package, seat)? {
        return Err(Error::Inconsistent);
    }
    Ok(seat)
}

/// The public key that these seats' public shares interpolate to. It is `P` for any `t` seats or more of a sound
/// secret, and fewer are refused.
pub fn interpolate_public(package: &PublicKeyPackage, seats: &[Seat]) -> Result<Point, Error> {
    let needed = params(package)?.t();
    if seats.len() < needed {
        return Err(Error::NotEnough { needed, have: seats.len(), faults: Vec::new() });
    }
    let mut sum = EdwardsPoint::identity();
    for (&seat, coefficient) in seats.iter().zip(lagrange(seats, None)?) {
        sum += public_share(package, seat)?.element() * coefficient;
    }
    Ok(Point::new(sum))
}

/// `Σ x^k·C_k`, by Horner's rule. `x` is a seat, so each step is a few additions. Public data only: not constant time.
pub(crate) fn evaluate(commitments: &[EdwardsPoint], x: Seat) -> EdwardsPoint {
    commitments.iter().rev().fold(EdwardsPoint::identity(), |sum, commitment| {
        let mut scaled = EdwardsPoint::identity();
        for bit in (0..Seat::BITS - x.leading_zeros()).rev() {
            scaled += scaled;
            if x >> bit & 1 == 1 {
                scaled += sum;
            }
        }
        scaled + commitment
    })
}
